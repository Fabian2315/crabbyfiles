//! Stated-zone daemon tick (Leap-36): the daemon tick the
//! Leap-32 assessment was waiting for. Schedules are read as
//! local wall-clock templates in a *stated* zone (fixed
//! offset, US DST or EU DST rules — the host zone is never
//! guessed), and due jobs actually run through the same
//! `run_backup` + per-job lock + persisted failure-backoff
//! path as the UTC tick ([`crate::daemon::run_due_jobs`]).
//!
//! DST semantics come from [`crate::service`]: a wall time in
//! the spring-forward gap shifts forward by the gap (02:30
//! runs at 03:30 daylight), a wall time in the fall-back
//! overlap takes the earlier (daylight) occurrence, so a
//! daily job runs exactly once per local day — never zero
//! times on spring-forward day, never twice on fall-back
//! day. The jobs file itself stays zone-free; the zone is
//! stated by whoever invokes the tick (CLI `--tz`, GUI zone
//! picker, agent verb argument), exactly like the Leap-32
//! assessment. Retention is never run implicitly.

use crate::daemon::{
    load_daemon_state, run_candidate, JobOutcome, JobTickReport, DAEMON_GRACE_SECS,
};
use crate::planning::{last_success_from_history, CatchUpPolicy, DueAssessment, DueState};
use crate::service::{assess_job_local, local_schedule_label, TimeZone};
use crate::transfer_enforce::{window_gate, EnvState};
use crate::transfer_window::clock_label;
use crate::{load_history, BackupJob};

/// What one job would do in a stated-zone tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneDecision {
    /// Due (or overdue under RunOnceNow) and not backed off.
    Run,
    /// Not due / disabled / manual / overdue under SkipMissed.
    Skip { state: DueState },
    /// Due but inside the persisted failure-backoff window.
    BackedOff { until_unix: u64, failures: u32 },
    /// Daemon state file malformed: fail this job closed.
    StateError { error: String },
    /// Due, but the recorded transfer window gates it now
    /// (outside allowed hours, a pause policy, or an
    /// unreadable/mismatched policy file). Deferred, not
    /// failed: no backoff is recorded.
    WindowPaused {
        reason: String,
        next_allowed_minute: Option<u32>,
    },
}

impl ZoneDecision {
    pub fn token(&self) -> &'static str {
        match self {
            ZoneDecision::Run => "run",
            ZoneDecision::Skip { .. } => "skip",
            ZoneDecision::BackedOff { .. } => "backed-off",
            ZoneDecision::StateError { .. } => "state-error",
            ZoneDecision::WindowPaused { .. } => "window-paused",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneTickEntry {
    pub job_id: String,
    pub schedule_label: String,
    pub assessment: DueAssessment,
    pub decision: ZoneDecision,
}

impl ZoneTickEntry {
    pub fn line(&self, zone: TimeZone) -> String {
        let next = match self.assessment.next_run_unix {
            Some(at) => format!("next {}", zone.format_unix(at)),
            None => "no next run".to_string(),
        };
        let decision = match &self.decision {
            ZoneDecision::Run => format!(
                "RUN ({} missed occurrence(s))",
                self.assessment.missed_occurrences
            ),
            ZoneDecision::Skip { state } => format!("skip ({state:?})"),
            ZoneDecision::BackedOff {
                until_unix,
                failures,
            } => format!(
                "backed off after {failures} failure(s), retry at {}",
                zone.format_unix(*until_unix)
            ),
            ZoneDecision::StateError { error } => format!("FAILED: daemon state: {error}"),
            ZoneDecision::WindowPaused {
                reason,
                next_allowed_minute,
            } => match next_allowed_minute {
                Some(m) => format!(
                    "deferred by transfer window ({reason}); hours next allow {}",
                    clock_label(*m)
                ),
                None => format!("deferred by transfer window ({reason})"),
            },
        };
        format!(
            "{}: {} — {}; {}",
            self.job_id, self.schedule_label, decision, next
        )
    }
}

/// A stated-zone tick plan: exact jobs, exact zone, exact
/// decisions. Planning runs and writes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneTickPlan {
    pub zone: TimeZone,
    pub now_unix: u64,
    pub policy: CatchUpPolicy,
    pub entries: Vec<ZoneTickEntry>,
}

impl ZoneTickPlan {
    pub fn run_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.decision == ZoneDecision::Run)
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "zone tick in {} at {}: {} job(s), {} to run, {} skipped/backed off",
            self.zone.label(),
            self.zone.format_unix(self.now_unix),
            self.entries.len(),
            self.run_count(),
            self.entries.len() - self.run_count()
        )
    }
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![
            self.summary(),
            "Schedules read as local wall-clock in the stated zone (DST gap shifts forward, overlap takes the earlier occurrence); the host zone is never guessed.".into(),
        ];
        for entry in &self.entries {
            lines.push(entry.line(self.zone));
        }
        if self.entries.is_empty() {
            lines.push("No jobs in the jobs file.".into());
        }
        lines
    }
    /// Approver text naming the exact jobs that would run.
    pub fn confirm_text(&self) -> String {
        let run: Vec<&str> = self
            .entries
            .iter()
            .filter(|e| e.decision == ZoneDecision::Run)
            .map(|e| e.job_id.as_str())
            .collect();
        if run.is_empty() {
            format!(
                "Run a stated-zone daemon tick in {} now? No job is due; nothing would run.",
                self.zone.label()
            )
        } else {
            format!(
                "Run a stated-zone daemon tick in {} now, backing up exactly: {}? Other jobs are skipped; retention never runs implicitly.",
                self.zone.label(),
                run.join(", ")
            )
        }
    }
}

/// Plan one stated-zone tick. Pure decision: reads history +
/// daemon state, runs and writes nothing.
pub fn plan_zone_tick(
    jobs: &[BackupJob],
    zone: TimeZone,
    now_unix: u64,
    policy: CatchUpPolicy,
) -> ZoneTickPlan {
    let entries = jobs
        .iter()
        .map(|job| {
            let history = load_history(&job.job_dir());
            let last = last_success_from_history(&history, &job.id);
            let assessment = assess_job_local(job, last, zone, now_unix, DAEMON_GRACE_SECS);
            let decision = if !assessment.should_run_now(policy) {
                ZoneDecision::Skip {
                    state: assessment.state,
                }
            } else {
                match load_daemon_state(job) {
                    Ok(state) => match state.next_retry_unix {
                        Some(until) if now_unix < until && state.consecutive_failures > 0 => {
                            ZoneDecision::BackedOff {
                                until_unix: until,
                                failures: state.consecutive_failures,
                            }
                        }
                        _ => {
                            // Transfer-window gate (local
                            // wall-clock minute in the stated
                            // zone; metered/battery unknown
                            // until a host probe exists, which
                            // fails pause policies closed).
                            let (_, _, _, h, mi, _) = zone.local_civil(now_unix);
                            match window_gate(
                                &job.job_dir(),
                                &job.id,
                                h * 60 + mi,
                                EnvState::UNKNOWN,
                            ) {
                                Ok(None) => ZoneDecision::Run,
                                Ok(Some(a)) if a.allowed => ZoneDecision::Run,
                                Ok(Some(a)) => ZoneDecision::WindowPaused {
                                    reason: a.reasons.join("; "),
                                    next_allowed_minute: a.next_allowed_minute,
                                },
                                Err(e) => ZoneDecision::WindowPaused {
                                    reason: e,
                                    next_allowed_minute: None,
                                },
                            }
                        }
                    },
                    Err(e) => ZoneDecision::StateError {
                        error: e.to_string(),
                    },
                }
            };
            ZoneTickEntry {
                job_id: job.id.clone(),
                schedule_label: local_schedule_label(job.schedule, zone),
                assessment,
                decision,
            }
        })
        .collect();
    ZoneTickPlan {
        zone,
        now_unix,
        policy,
        entries,
    }
}

/// Result of executing one stated-zone tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneTickReport {
    pub plan: ZoneTickPlan,
    pub reports: Vec<JobTickReport>,
}

impl ZoneTickReport {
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
    pub fn lines(&self) -> Vec<String> {
        let mut lines = self.plan.lines();
        for report in &self.reports {
            lines.push(report.label());
        }
        lines.push(format!(
            "zone tick done: {} ran, {} failed, {} skipped/backed off/locked",
            self.ran(),
            self.failed(),
            self.reports.len() - self.ran() - self.failed()
        ));
        lines
    }
}

/// Execute one stated-zone tick: due jobs run sequentially in
/// jobs-file order through the shared candidate path (per-job
/// lock, backoff bookkeeping). One job's failure does not
/// stop the others.
pub fn run_zone_tick(
    jobs: &[BackupJob],
    zone: TimeZone,
    now_unix: u64,
    policy: CatchUpPolicy,
) -> ZoneTickReport {
    let plan = plan_zone_tick(jobs, zone, now_unix, policy);
    let reports = jobs
        .iter()
        .zip(plan.entries.iter())
        .map(|(job, entry)| {
            let outcome = match &entry.decision {
                ZoneDecision::Run => {
                    // Re-read state at run time; a state file
                    // that broke since planning fails closed.
                    match load_daemon_state(job) {
                        Ok(state) => run_candidate(job, now_unix, &state),
                        Err(e) => JobOutcome::Failed {
                            error: format!("daemon state: {e}"),
                        },
                    }
                }
                ZoneDecision::Skip { state } => JobOutcome::Skipped { state: *state },
                ZoneDecision::BackedOff {
                    until_unix,
                    failures,
                } => JobOutcome::BackedOff {
                    until_unix: *until_unix,
                    failures: *failures,
                },
                ZoneDecision::StateError { error } => JobOutcome::Failed {
                    error: format!("daemon state: {error}"),
                },
                ZoneDecision::WindowPaused {
                    reason,
                    next_allowed_minute,
                } => JobOutcome::Deferred {
                    reason: match next_allowed_minute {
                        Some(m) => format!(
                            "transfer window: {reason}; hours next allow {}",
                            clock_label(*m)
                        ),
                        None => format!("transfer window: {reason}"),
                    },
                },
            };
            JobTickReport {
                job_id: job.id.clone(),
                outcome,
            }
        })
        .collect();
    ZoneTickReport { plan, reports }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Retention, Schedule};
    use std::path::PathBuf;

    fn job(id: &str, dest: &std::path::Path, schedule: Schedule) -> BackupJob {
        let mut job = BackupJob::new(id, vec![dest.join("src")], dest.join("dest"));
        job.id = id.into();
        job.schedule = schedule;
        job.retention = Retention::default();
        job
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-zone-tick-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src").join("a.txt"), "hello\n").unwrap();
        dir
    }

    // 2026-03-08 is US spring-forward; 02:30 local never
    // occurs. A daily 02:30 us:-05:00 job must run once that
    // day (shifted to 03:30 EDT = 07:30 UTC), not zero times.
    #[test]
    fn spring_forward_gap_job_runs_once_shifted() {
        let dir = temp_dir("gap");
        let j = job(
            "gap",
            &dir,
            Schedule::Daily {
                hour: 2,
                minute: 30,
            },
        );
        let zone = TimeZone::parse("us:-05:00").unwrap();
        // Seed a success on 2026-03-07 02:30 EST (07:30 UTC)
        // by running the tick then.
        let mar7 = 1_772_868_600; // 2026-03-07 07:30 UTC
        let first = run_zone_tick(&[j.clone()], zone, mar7, CatchUpPolicy::RunOnceNow);
        assert_eq!(first.ran(), 1, "{:?}", first.lines());
        // 2026-03-08 07:29 UTC: shifted occurrence (07:30 UTC)
        // not yet reached — not due.
        let mar8_before = mar7 + 86_400 - 60;
        let plan = plan_zone_tick(&[j.clone()], zone, mar8_before, CatchUpPolicy::RunOnceNow);
        assert_eq!(plan.run_count(), 0, "{:?}", plan.lines());
        assert_eq!(
            plan.entries[0].assessment.next_run_unix,
            Some(mar7 + 86_400)
        );
        // 2026-03-08 07:31 UTC: due exactly once.
        let mar8 = mar7 + 86_400 + 60;
        let tick = run_zone_tick(&[j.clone()], zone, mar8, CatchUpPolicy::RunOnceNow);
        assert_eq!(tick.ran(), 1, "{:?}", tick.lines());
        // Immediate re-tick: not due again (no double run).
        let again = run_zone_tick(&[j], zone, mar8 + 60, CatchUpPolicy::RunOnceNow);
        assert_eq!(again.ran(), 0, "{:?}", again.lines());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2026-11-01 is US fall-back; 01:30 local occurs twice.
    // The earlier (EDT) occurrence is the run; the second
    // wall-clock 01:30 must not run the job again.
    #[test]
    fn fall_back_overlap_job_runs_once_earlier() {
        let dir = temp_dir("overlap");
        let j = job(
            "overlap",
            &dir,
            Schedule::Daily {
                hour: 1,
                minute: 30,
            },
        );
        let zone = TimeZone::parse("us:-05:00").unwrap();
        // Seed success 2026-10-31 01:30 EDT = 05:30 UTC.
        let oct31 = 1_793_424_600; // 2026-10-31 05:30 UTC
        let first = run_zone_tick(&[j.clone()], zone, oct31, CatchUpPolicy::RunOnceNow);
        assert_eq!(first.ran(), 1, "{:?}", first.lines());
        // Next occurrence: 2026-11-01 01:30 EDT = 05:30 UTC.
        let plan = plan_zone_tick(&[j.clone()], zone, oct31 + 3600, CatchUpPolicy::RunOnceNow);
        assert_eq!(
            plan.entries[0].assessment.next_run_unix,
            Some(oct31 + 86_400),
            "{:?}",
            plan.lines()
        );
        let nov1_earlier = oct31 + 86_400 + 60;
        let tick = run_zone_tick(&[j.clone()], zone, nov1_earlier, CatchUpPolicy::RunOnceNow);
        assert_eq!(tick.ran(), 1, "{:?}", tick.lines());
        // Second 01:30 (EST, 06:30 UTC): still not due.
        let nov1_later = oct31 + 86_400 + 3600 + 60;
        let again = run_zone_tick(&[j], zone, nov1_later, CatchUpPolicy::RunOnceNow);
        assert_eq!(again.ran(), 0, "{:?}", again.lines());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_names_zone_jobs_and_skip_missed_policy() {
        let dir = temp_dir("plan");
        let mut disabled = job("off", &dir, Schedule::Daily { hour: 2, minute: 0 });
        disabled.enabled = false;
        let manual = job("hand", &dir, Schedule::Manual);
        let zone = TimeZone::parse("eu:+01:00").unwrap();
        let plan = plan_zone_tick(
            &[disabled, manual],
            zone,
            1_800_000_000,
            CatchUpPolicy::SkipMissed,
        );
        assert_eq!(plan.run_count(), 0);
        let text = plan.lines().join("\n");
        assert!(text.contains("EU DST"), "{text}");
        assert!(text.contains("off:") && text.contains("hand:"), "{text}");
        assert!(plan.confirm_text().contains("nothing would run"));
        // Never-run enabled job is due under either policy.
        let fresh = job("fresh", &dir, Schedule::Daily { hour: 2, minute: 0 });
        let plan = plan_zone_tick(&[fresh], zone, 1_800_000_000, CatchUpPolicy::SkipMissed);
        assert_eq!(plan.run_count(), 1);
        assert!(plan.confirm_text().contains("exactly: fresh"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transfer_window_gates_due_job_without_backoff() {
        let dir = temp_dir("window");
        let j = job("windowed", &dir, Schedule::Daily { hour: 2, minute: 0 });
        std::fs::create_dir_all(j.job_dir()).unwrap();
        // Allowed 22:00-06:00 only; tick at 12:00 UTC.
        let w = crate::TransferWindow::parse_spec("windowed", "start=22:00,end=06:00", 1).unwrap();
        crate::save_window(&j.job_dir(), &w).unwrap();
        let zone = TimeZone::parse("utc").unwrap();
        let noon = 1_800_014_400; // 2027-01-15 12:00 UTC
        let plan = plan_zone_tick(&[j.clone()], zone, noon, CatchUpPolicy::RunOnceNow);
        assert_eq!(plan.run_count(), 0, "{:?}", plan.lines());
        assert!(matches!(
            plan.entries[0].decision,
            ZoneDecision::WindowPaused {
                next_allowed_minute: Some(1320),
                ..
            }
        ));
        let tick = run_zone_tick(&[j.clone()], zone, noon, CatchUpPolicy::RunOnceNow);
        assert_eq!(tick.ran(), 0);
        assert_eq!(tick.failed(), 0, "{:?}", tick.lines());
        assert!(matches!(
            tick.reports[0].outcome,
            JobOutcome::Deferred { .. }
        ));
        // No backoff recorded for a deferral.
        assert!(!j.job_dir().join("daemon-state.txt").exists());
        // Inside the window the same job runs.
        let night = noon + 11 * 3600; // 23:00 UTC
        let tick = run_zone_tick(&[j.clone()], zone, night, CatchUpPolicy::RunOnceNow);
        assert_eq!(tick.ran(), 1, "{:?}", tick.lines());
        // Corrupt policy defers (fail closed), never runs.
        std::fs::write(j.job_dir().join("transfer-window.txt"), "junk\n").unwrap();
        let later = night + 86_400;
        let tick = run_zone_tick(&[j], zone, later, CatchUpPolicy::RunOnceNow);
        assert_eq!(tick.ran(), 0);
        assert!(
            matches!(tick.reports[0].outcome, JobOutcome::Deferred { .. }),
            "{:?}",
            tick.lines()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_daemon_state_fails_job_closed() {
        let dir = temp_dir("state");
        let j = job("broken", &dir, Schedule::Daily { hour: 2, minute: 0 });
        std::fs::create_dir_all(j.job_dir()).unwrap();
        std::fs::write(j.job_dir().join("daemon-state.txt"), "nonsense\n").unwrap();
        let zone = TimeZone::parse("utc").unwrap();
        let tick = run_zone_tick(&[j], zone, 1_800_000_000, CatchUpPolicy::RunOnceNow);
        assert_eq!(tick.ran(), 0);
        assert_eq!(tick.failed(), 1, "{:?}", tick.lines());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
