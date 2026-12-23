//! Job editor model + jobs-file CRUD: the backend behind the
//! in-window job editor, the `--list-jobs` / `--enable-job` /
//! `--disable-job` / `--delete-job-*` CLI verbs, and the agent
//! facade's job-management actions.
//!
//! Safety shape:
//! - Every mutation loads the jobs file, validates the whole
//!   resulting list, and saves atomically ([`save_jobs_file`]).
//!   A malformed existing file is never overwritten blind: load
//!   errors abort the mutation and leave the file untouched.
//! - Editing a job preserves its id, so snapshots/chunks/history
//!   under `<destination>/<id>/` stay attached even when the
//!   display name (or destination) changes. Changing the
//!   destination does not move existing snapshot data; the old
//!   folder is left exactly where it was.
//! - Deleting a job removes only its jobs-file entry. Snapshot
//!   data is never deleted here (retention/GC are the separate,
//!   plan-first destructive surfaces). Delete is plan-first with
//!   a confirmation token over the job identity the human saw,
//!   mirroring the stale-lock break flow.

use std::path::{Path, PathBuf};

use foundation::crypto::sha256;

use crate::{
    invalid, list_snapshots, load_jobs_file, save_jobs_file, slugify, BackupJob, Result, Retention,
    Schedule,
};

/// Editable draft of one job, as text fields plus typed
/// schedule/retention/enabled. The GUI edits this; CLI/agent
/// callers can build it directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobDraft {
    /// `Some(id)` when editing an existing job (id is kept),
    /// `None` when creating (id is slugified from the name and
    /// made unique against the existing jobs).
    pub editing_id: Option<String>,
    pub name: String,
    /// Source paths, one per line in [`JobDraft::sources_text`]
    /// form; stored typed here.
    pub sources: Vec<PathBuf>,
    pub destination: PathBuf,
    pub schedule: Schedule,
    pub retention: Retention,
    pub enabled: bool,
    pub excludes: Vec<String>,
    /// Orchestration settings (Leap-22), edited in the GUI as
    /// one text field ([`orchestration_text`]); an edit must
    /// never silently drop dependencies from the jobs file.
    pub orchestration: crate::orchestration::JobOrchestration,
    /// Auto-sign key path (Leap-25), edited in the GUI as a
    /// path field (empty = no auto-sign); never silently
    /// dropped by an unrelated edit.
    pub signing_key_file: Option<PathBuf>,
}

impl Default for JobDraft {
    fn default() -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            sources: Vec::new(),
            destination: PathBuf::new(),
            schedule: Schedule::Daily { hour: 2, minute: 0 },
            retention: Retention::default(),
            enabled: true,
            excludes: vec!["*.tmp".into(), ".DS_Store".into()],
            orchestration: Default::default(),
            signing_key_file: None,
        }
    }
}

impl JobDraft {
    pub fn from_job(job: &BackupJob) -> Self {
        Self {
            editing_id: Some(job.id.clone()),
            name: job.name.clone(),
            sources: job.sources.clone(),
            destination: job.destination.clone(),
            schedule: job.schedule,
            retention: job.retention,
            enabled: job.enabled,
            excludes: job.excludes.clone(),
            orchestration: job.orchestration.clone(),
            signing_key_file: job.signing_key_file.clone(),
        }
    }

    /// Sources as editable text: one path per line. The GUI's
    /// single-line field uses `;` as the separator instead (see
    /// [`parse_sources_field`]); both round-trip.
    pub fn sources_text(&self) -> String {
        self.sources
            .iter()
            .map(|s| s.display().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn excludes_text(&self) -> String {
        self.excludes.join(", ")
    }

    /// Build + validate the job this draft describes.
    /// `existing` is the current job list (for id uniqueness on
    /// create; the edited job itself is excluded by id).
    pub fn to_job(&self, existing: &[BackupJob]) -> Result<BackupJob> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return invalid("job name is empty");
        }
        let id = match &self.editing_id {
            Some(id) => id.clone(),
            None => unique_job_id(&name, existing)?,
        };
        let job = BackupJob {
            id,
            name,
            sources: self.sources.clone(),
            destination: self.destination.clone(),
            schedule: self.schedule,
            retention: self.retention,
            enabled: self.enabled,
            excludes: self.excludes.clone(),
            orchestration: self.orchestration.clone(),
            signing_key_file: self.signing_key_file.clone(),
        };
        job.validate()?;
        Ok(job)
    }
}

/// Slug for a new job, suffixed `-2`, `-3`, ... until unique.
/// A name with no slug-able characters is an error, never a
/// silently invented id.
pub fn unique_job_id(name: &str, existing: &[BackupJob]) -> Result<String> {
    let base = slugify(name);
    if base.is_empty() {
        return invalid(format!(
            "job name {name:?} has no letters or digits for an id"
        ));
    }
    if !existing.iter().any(|j| j.id == base) {
        return Ok(base);
    }
    for n in 2..10_000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|j| j.id == candidate) {
            return Ok(candidate);
        }
    }
    invalid(format!("no free job id for {name:?}"))
}

/// Parse the sources field: paths separated by newlines or `;`,
/// trimmed, empties dropped, duplicates removed (first wins).
/// Paths containing `;` or a newline cannot be represented in
/// the field; edit the jobs file directly for those.
pub fn parse_sources_field(text: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for part in text.split(['\n', ';']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let path = PathBuf::from(part);
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// Parse the excludes field: patterns separated by commas or
/// newlines, trimmed, empties dropped, duplicates removed.
/// (A pattern containing a comma cannot be represented here;
/// the jobs file / `--exclude` can carry it.)
pub fn parse_excludes_field(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split([',', '\n']) {
        let part = part.trim();
        if !part.is_empty() && !out.iter().any(|p| p == part) {
            out.push(part.to_string());
        }
    }
    out
}

/// Schedule as editable text: `manual`, `hourly`,
/// `daily HH:MM`, `weekly <0-6 Sun..Sat> HH:MM`,
/// `monthly <1-31> HH:MM` (UTC), the same grammar the jobs
/// file uses.
pub fn schedule_text(schedule: Schedule) -> String {
    match schedule {
        Schedule::Manual => "manual".into(),
        Schedule::Hourly => "hourly".into(),
        Schedule::Daily { hour, minute } => format!("daily {hour:02}:{minute:02}"),
        Schedule::Weekly {
            weekday,
            hour,
            minute,
        } => format!("weekly {weekday} {hour:02}:{minute:02}"),
        Schedule::Monthly { day, hour, minute } => {
            format!("monthly {day} {hour:02}:{minute:02}")
        }
    }
}

pub fn parse_schedule_text(text: &str) -> Result<Schedule> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    let hm = |s: &str| -> Result<(u8, u8)> {
        let (h, m) = s
            .split_once(':')
            .ok_or_else(|| crate::BackupError::Invalid(format!("bad time {s:?} (want HH:MM)")))?;
        // Canonical HH:MM, the jobs-file grammar: `1:5` and
        // `+01:05` are second spellings (proof100).
        if h.len() != 2
            || m.len() != 2
            || !h.bytes().all(|b| b.is_ascii_digit())
            || !m.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(crate::BackupError::Invalid(format!(
                "bad time {s:?} (want canonical HH:MM)"
            )));
        }
        let hour: u8 = h.parse().unwrap();
        let minute: u8 = m.parse().unwrap();
        Ok((hour, minute))
    };
    let schedule = match parts.as_slice() {
        ["manual"] => Schedule::Manual,
        ["hourly"] => Schedule::Hourly,
        ["daily", t] => {
            let (hour, minute) = hm(t)?;
            Schedule::Daily { hour, minute }
        }
        ["weekly", d, t] => {
            let weekday: u8 = crate::parse_canonical(d).ok_or_else(|| {
                crate::BackupError::Invalid(format!("bad weekday {d:?} (want 0 Sun .. 6 Sat)"))
            })?;
            let (hour, minute) = hm(t)?;
            Schedule::Weekly {
                weekday,
                hour,
                minute,
            }
        }
        ["monthly", d, t] => {
            let day: u8 = crate::parse_canonical(d).ok_or_else(|| {
                crate::BackupError::Invalid(format!("bad monthly day {d:?} (want 1 .. 31)"))
            })?;
            let (hour, minute) = hm(t)?;
            Schedule::Monthly { day, hour, minute }
        }
        _ => {
            return invalid(format!(
            "bad schedule {text:?} (want manual, hourly, daily HH:MM, weekly <0-6> HH:MM, or monthly <1-31> HH:MM, UTC)"
        ))
        }
    };
    schedule.validate()?;
    Ok(schedule)
}

/// Next schedule kind for the editor's cycle button, keeping
/// the time of day where the kind has one.
pub fn cycle_schedule(schedule: Schedule) -> Schedule {
    match schedule {
        Schedule::Manual => Schedule::Hourly,
        Schedule::Hourly => Schedule::Daily { hour: 2, minute: 0 },
        Schedule::Daily { hour, minute } => Schedule::Weekly {
            weekday: 1,
            hour,
            minute,
        },
        Schedule::Weekly { hour, minute, .. } => Schedule::Monthly {
            day: 1,
            hour,
            minute,
        },
        Schedule::Monthly { .. } => Schedule::Manual,
    }
}

/// Retention as editable text: `keep_last` or
/// `keep_last/keep_days` (also accepts `keep_last,keep_days`
/// and whitespace). Empty keep_days means no day rule.
pub fn retention_text(retention: Retention) -> String {
    match retention.keep_days {
        Some(days) => format!("{}/{}", retention.keep_last, days),
        None => format!("{}", retention.keep_last),
    }
}

pub fn parse_retention_text(text: &str) -> Result<Retention> {
    let cleaned = text.trim().replace([',', ' '], "/");
    let mut parts = cleaned.split('/').filter(|p| !p.is_empty());
    let keep_last: usize = parts
        .next()
        .and_then(crate::parse_canonical)
        .ok_or_else(|| {
            crate::BackupError::Invalid(format!(
                "bad retention {text:?} (want keep-last or keep-last/keep-days)"
            ))
        })?;
    let keep_days = match parts.next() {
        Some(s) => Some(crate::parse_canonical_u64(s).ok_or_else(|| {
            crate::BackupError::Invalid(format!("bad keep-days in retention {text:?}"))
        })?),
        None => None,
    };
    if parts.next().is_some() || keep_last == 0 {
        return invalid(format!(
            "bad retention {text:?} (want keep-last >= 1, optionally /keep-days)"
        ));
    }
    Ok(Retention {
        keep_last,
        keep_days,
    })
}

/// Orchestration as one editable line: space-separated
/// `key:value` pairs, defaults omitted, empty = default.
/// Grammar: `after:job-a,job-b group:name priority:5 cpu:2
/// io:1 est-bytes:123 est-secs:60`. This is the GUI field
/// form; the jobs file keeps its structured records.
pub fn orchestration_text(orch: &crate::orchestration::JobOrchestration) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !orch.depends_on.is_empty() {
        parts.push(format!("after:{}", orch.depends_on.join(",")));
    }
    if let Some(group) = &orch.exclusive_group {
        parts.push(format!("group:{group}"));
    }
    if orch.priority != 0 {
        parts.push(format!("priority:{}", orch.priority));
    }
    if orch.cpu_units != 1 {
        parts.push(format!("cpu:{}", orch.cpu_units));
    }
    if orch.io_units != 1 {
        parts.push(format!("io:{}", orch.io_units));
    }
    if orch.est_bytes != 0 {
        parts.push(format!("est-bytes:{}", orch.est_bytes));
    }
    if orch.est_secs != 0 {
        parts.push(format!("est-secs:{}", orch.est_secs));
    }
    parts.join(" ")
}

pub fn parse_orchestration_text(text: &str) -> Result<crate::orchestration::JobOrchestration> {
    let mut orch = crate::orchestration::JobOrchestration::default();
    let mut seen: Vec<&str> = Vec::new();
    for pair in text.split_whitespace() {
        let Some((key, value)) = pair.split_once(':') else {
            return invalid(format!(
                "bad orchestration {pair:?} (want key:value pairs: after:, group:, priority:, cpu:, io:, est-bytes:, est-secs:)"
            ));
        };
        if seen.contains(&key) {
            return invalid(format!("orchestration key {key:?} listed twice"));
        }
        seen.push(key);
        let num = |what: &str| -> Result<u64> {
            crate::parse_canonical_u64(value).ok_or_else(|| {
                crate::BackupError::Invalid(format!(
                    "bad {what} {value:?} in orchestration (want a number)"
                ))
            })
        };
        match key {
            "after" => {
                orch.depends_on = value
                    .split(',')
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                    .map(str::to_string)
                    .collect();
                if orch.depends_on.is_empty() {
                    return invalid("orchestration after: needs at least one job id");
                }
            }
            "group" => {
                if value.is_empty() {
                    return invalid("orchestration group: needs a group name");
                }
                orch.exclusive_group = Some(value.to_string());
            }
            "priority" => {
                orch.priority = crate::parse_canonical_i32(value).ok_or_else(|| {
                    crate::BackupError::Invalid(format!(
                        "bad priority {value:?} in orchestration (want -10000..=10000)"
                    ))
                })?;
            }
            "cpu" => orch.cpu_units = u32::try_from(num("cpu")?).unwrap_or(u32::MAX),
            "io" => orch.io_units = u32::try_from(num("io")?).unwrap_or(u32::MAX),
            "est-bytes" => orch.est_bytes = num("est-bytes")?,
            "est-secs" => orch.est_secs = num("est-secs")?,
            other => {
                return invalid(format!(
                    "unknown orchestration key {other:?} (want after:, group:, priority:, cpu:, io:, est-bytes:, est-secs:)"
                ));
            }
        }
    }
    // Shape validation without a job id (self-dependency is
    // checked again in to_job against the real id).
    orch.validate("").map_err(crate::BackupError::Invalid)?;
    Ok(orch)
}

fn load_or_empty(path: &Path) -> Result<Vec<BackupJob>> {
    if path.is_file() {
        load_jobs_file(path)
    } else {
        Ok(Vec::new())
    }
}

/// Create a job in the jobs file (created if missing) and
/// return it. The existing file must parse; it is never
/// clobbered on error.
pub fn create_job_in_file(path: &Path, draft: &JobDraft) -> Result<BackupJob> {
    if draft.editing_id.is_some() {
        return invalid("create draft must not carry an editing id");
    }
    let mut jobs = load_or_empty(path)?;
    let job = draft.to_job(&jobs)?;
    jobs.push(job.clone());
    save_jobs_file(path, &jobs)?;
    Ok(job)
}

/// Replace the job with `id` in the jobs file. The id is
/// preserved (snapshot data stays attached); order is kept.
pub fn update_job_in_file(path: &Path, id: &str, draft: &JobDraft) -> Result<BackupJob> {
    let mut jobs = load_jobs_file(path)?;
    let pos = jobs
        .iter()
        .position(|j| j.id == id)
        .ok_or_else(|| crate::BackupError::NotFound(format!("job {id:?}")))?;
    let mut draft = draft.clone();
    draft.editing_id = Some(id.to_string());
    let job = draft.to_job(&jobs)?;
    jobs[pos] = job.clone();
    save_jobs_file(path, &jobs)?;
    Ok(job)
}

/// Enable/disable one job in the jobs file; returns the job.
pub fn set_job_enabled_in_file(path: &Path, id: &str, enabled: bool) -> Result<BackupJob> {
    let mut jobs = load_jobs_file(path)?;
    let job = jobs
        .iter_mut()
        .find(|j| j.id == id)
        .ok_or_else(|| crate::BackupError::NotFound(format!("job {id:?}")))?;
    job.enabled = enabled;
    let out = job.clone();
    save_jobs_file(path, &jobs)?;
    Ok(out)
}

/// Plan-first job deletion: what would be removed from the
/// jobs file, and what explicitly would not (snapshot data).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteJobPlan {
    pub job: BackupJob,
    /// Snapshots currently under the job's destination folder;
    /// they stay on disk after deletion.
    pub snapshot_count: usize,
}

impl DeleteJobPlan {
    pub fn summary(&self) -> String {
        format!(
            "remove job {:?} ({}) from the jobs file; {} snapshot(s) under {} stay on disk (nothing is deleted)",
            self.job.name,
            self.job.id,
            self.snapshot_count,
            self.job.job_dir().display()
        )
    }

    /// Token over exactly the identity shown in the plan, so
    /// execute can only remove the job the human confirmed.
    pub fn confirmation_token(&self) -> String {
        let material = format!(
            "delete-job\0{}\0{}\0{}\0{}",
            self.job.id,
            self.job.name,
            self.job.destination.display(),
            self.snapshot_count
        );
        let digest = sha256(material.as_bytes());
        crate::hex(&digest[..8])
    }
}

pub fn plan_delete_job(path: &Path, id: &str) -> Result<DeleteJobPlan> {
    let jobs = load_jobs_file(path)?;
    let job = jobs
        .iter()
        .find(|j| j.id == id)
        .cloned()
        .ok_or_else(|| crate::BackupError::NotFound(format!("job {id:?}")))?;
    let snapshot_count = list_snapshots(&job).len();
    Ok(DeleteJobPlan {
        job,
        snapshot_count,
    })
}

/// Execute a delete plan: re-plans against the current file
/// and refuses if the job changed since planning (token
/// mismatch). Removes only the jobs-file entry.
pub fn execute_delete_job(path: &Path, plan: &DeleteJobPlan) -> Result<BackupJob> {
    let current = plan_delete_job(path, &plan.job.id)?;
    if current.confirmation_token() != plan.confirmation_token() {
        return invalid("job changed since the delete plan was made; re-plan and confirm again");
    }
    let mut jobs = load_jobs_file(path)?;
    let pos = jobs
        .iter()
        .position(|j| j.id == plan.job.id)
        .ok_or_else(|| crate::BackupError::NotFound(format!("job {:?}", plan.job.id)))?;
    let removed = jobs.remove(pos);
    save_jobs_file(path, &jobs)?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-editor-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn draft(dir: &Path, name: &str) -> JobDraft {
        JobDraft {
            name: name.into(),
            sources: vec![dir.join("src")],
            destination: dir.join("dest"),
            ..JobDraft::default()
        }
    }

    #[test]
    fn create_update_enable_delete_round_trip_temp_only() {
        let dir = temp_dir("crud");
        fs::create_dir_all(dir.join("src")).unwrap();
        let path = dir.join("jobs.txt");
        let job = create_job_in_file(&path, &draft(&dir, "My Docs")).unwrap();
        assert_eq!(job.id, "my-docs");
        // Duplicate name gets a unique suffixed id, not a clash.
        let job2 = create_job_in_file(&path, &draft(&dir, "My Docs")).unwrap();
        assert_eq!(job2.id, "my-docs-2");
        // Rename keeps the id (snapshots stay attached).
        let mut renamed = draft(&dir, "Documents Renamed");
        renamed.schedule = Schedule::Hourly;
        let updated = update_job_in_file(&path, "my-docs", &renamed).unwrap();
        assert_eq!(updated.id, "my-docs");
        assert_eq!(updated.name, "Documents Renamed");
        let disabled = set_job_enabled_in_file(&path, "my-docs", false).unwrap();
        assert!(!disabled.enabled);
        // Delete: plan token, execute removes config only.
        let plan = plan_delete_job(&path, "my-docs-2").unwrap();
        assert_eq!(plan.snapshot_count, 0);
        assert!(plan.summary().contains("nothing is deleted"));
        let removed = execute_delete_job(&path, &plan).unwrap();
        assert_eq!(removed.id, "my-docs-2");
        let jobs = load_jobs_file(&path).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, "my-docs");
        // Stale plan (job renamed since) is refused.
        let stale = plan_delete_job(&path, "my-docs").unwrap();
        update_job_in_file(&path, "my-docs", &draft(&dir, "Changed Again")).unwrap();
        assert!(execute_delete_job(&path, &stale).is_err());
        assert_eq!(load_jobs_file(&path).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signing_key_custody_survives_draft_round_trip() {
        let dir = temp_dir("signing-carry");
        let mut job = BackupJob::new("Docs", vec![dir.join("src")], dir.join("dest"));
        job.signing_key_file = Some(dir.join("seed.txt"));
        let draft = JobDraft::from_job(&job);
        assert_eq!(draft.signing_key_file, job.signing_key_file);
        let back = draft.to_job(&[]).unwrap();
        assert_eq!(back.signing_key_file, job.signing_key_file);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_existing_file_is_never_clobbered() {
        let dir = temp_dir("malformed");
        let path = dir.join("jobs.txt");
        fs::write(&path, "job broken\nfrobnicate yes\n").unwrap();
        assert!(create_job_in_file(&path, &draft(&dir, "Docs")).is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "job broken\nfrobnicate yes\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn field_parsers_and_schedule_retention_text() {
        assert_eq!(
            parse_sources_field(" /a ; /b\n/a ;\n"),
            vec![PathBuf::from("/a"), PathBuf::from("/b")]
        );
        assert_eq!(
            parse_excludes_field("*.tmp, target/\n*.tmp"),
            vec!["*.tmp".to_string(), "target/".to_string()]
        );
        for s in [
            Schedule::Manual,
            Schedule::Hourly,
            Schedule::Daily { hour: 2, minute: 5 },
            Schedule::Weekly {
                weekday: 6,
                hour: 23,
                minute: 59,
            },
        ] {
            assert_eq!(parse_schedule_text(&schedule_text(s)).unwrap(), s);
        }
        assert!(parse_schedule_text("daily 25:00").is_err());
        assert!(parse_schedule_text("weekly 7 01:00").is_err());
        assert!(parse_schedule_text("monthly").is_err());
        assert_eq!(
            parse_retention_text("7/30").unwrap(),
            Retention {
                keep_last: 7,
                keep_days: Some(30)
            }
        );
        assert_eq!(parse_retention_text("3").unwrap().keep_days, None);
        assert!(parse_retention_text("0").is_err());
        assert!(parse_retention_text("x").is_err());
        assert_eq!(
            cycle_schedule(Schedule::Daily {
                hour: 4,
                minute: 30
            }),
            Schedule::Weekly {
                weekday: 1,
                hour: 4,
                minute: 30
            }
        );
    }

    #[test]
    fn draft_validation_names_the_problem() {
        let dir = temp_dir("validate");
        let mut d = draft(&dir, "  ");
        assert!(d.to_job(&[]).is_err());
        d = draft(&dir, "!!!");
        assert!(d.to_job(&[]).is_err());
        d = draft(&dir, "Docs");
        d.sources.clear();
        assert!(d.to_job(&[]).is_err());
        d = draft(&dir, "Docs");
        d.destination = dir.join("src").join("inside");
        assert!(d.to_job(&[]).is_err(), "destination inside source");
        d = draft(&dir, "Docs");
        d.excludes = vec!["[unclosed".into()];
        assert!(d.to_job(&[]).is_err(), "malformed exclude named");
    }

    #[test]
    fn orchestration_text_round_trips_and_refuses_bad_input() {
        let orch = parse_orchestration_text(
            "after:docs,photos group:heavy priority:5 cpu:2 io:3 est-bytes:1024 est-secs:60",
        )
        .unwrap();
        assert_eq!(orch.depends_on, vec!["docs", "photos"]);
        assert_eq!(orch.exclusive_group.as_deref(), Some("heavy"));
        assert_eq!(orch.priority, 5);
        assert_eq!((orch.cpu_units, orch.io_units), (2, 3));
        assert_eq!((orch.est_bytes, orch.est_secs), (1024, 60));
        assert_eq!(
            parse_orchestration_text(&orchestration_text(&orch)).unwrap(),
            orch
        );
        assert_eq!(orchestration_text(&Default::default()), "");
        assert!(parse_orchestration_text("").unwrap().is_default());
        for bad in [
            "after:",
            "group:",
            "cpu:0",
            "cpu:99999",
            "priority:99999",
            "bogus:1",
            "cpu:2 cpu:3",
            "after:docs,docs",
            "nocolon",
        ] {
            assert!(parse_orchestration_text(bad).is_err(), "{bad}");
        }
    }
}
