//! Verification schedule + integrity report history
//! (Leap-33): when a job's snapshots should next be
//! re-verified, and the persisted record of every
//! verification actually run — the model behind the GUI
//! Verify-schedule dialog, the `--verify-schedule` /
//! `--verify-record` CLI and the `verification_schedule` /
//! `set_verification_schedule` / `record_verification`
//! agent verbs (one shared entry point per operation).
//!
//! Honest scope: the schedule is an assessment, not a
//! daemon — nothing verifies itself in the background; a
//! host/user/agent runs a verification (the real
//! `verify_snapshot` re-hash) and the result is recorded
//! here. Records are unsigned local evidence in the job
//! folder (like drill history), never a substitute for
//! re-verifying. Persistence is a strict text file:
//! atomic owner-only (0600) write, symlink / corrupt /
//! oversized files refused, bounds refuse rather than
//! clamp, and no paths or secrets are stored — snapshot
//! ids and counts only.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const VERIFY_SCHEDULE_FILE: &str = "verify-schedule.txt";
pub const MAX_VERIFY_RECORDS: usize = 256;
pub const MAX_VERIFY_BYTES: usize = 256 * 1024;
pub const MAX_INTERVAL_DAYS: u32 = 365;

/// How deep a scheduled verification goes. `FullHash` is
/// the real re-hash (`verify_snapshot`); `Manifest` checks
/// manifest/chain presence only and is labelled as such
/// wherever a record is shown — it never claims bytes were
/// re-hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyTier {
    Manifest,
    FullHash,
}

impl VerifyTier {
    pub fn token(&self) -> &'static str {
        match self {
            VerifyTier::Manifest => "manifest",
            VerifyTier::FullHash => "full-hash",
        }
    }
    pub fn parse(text: &str) -> Result<VerifyTier, String> {
        match text {
            "manifest" => Ok(VerifyTier::Manifest),
            "full-hash" | "full" => Ok(VerifyTier::FullHash),
            other => Err(format!(
                "unknown verify tier {other:?} (manifest|full-hash)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifySchedule {
    pub enabled: bool,
    pub interval_days: u32,
    pub tier: VerifyTier,
    /// Preferred window start, minutes after midnight UTC
    /// (assessment only; the daemon tick stays UTC).
    pub window_start_min: u32,
    pub window_len_min: u32,
}

impl Default for VerifySchedule {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_days: 7,
            tier: VerifyTier::FullHash,
            window_start_min: 2 * 60,
            window_len_min: 120,
        }
    }
}

impl VerifySchedule {
    pub fn validate(&self) -> Result<(), String> {
        if self.interval_days == 0 || self.interval_days > MAX_INTERVAL_DAYS {
            return Err(format!(
                "verify interval {} day(s) must be 1..={MAX_INTERVAL_DAYS}; refusing, not clamping",
                self.interval_days
            ));
        }
        if self.window_start_min >= 24 * 60 {
            return Err("verify window start must be a minute of the day (0..1439)".into());
        }
        if self.window_len_min == 0 || self.window_len_min > 24 * 60 {
            return Err("verify window length must be 1..=1440 minutes".into());
        }
        Ok(())
    }

    /// Parse `7d`, `weekly`, `daily`, `monthly`, or
    /// `every:<days>d[:<tier>][@HH:MM+<mins>m]`.
    pub fn parse(text: &str) -> Result<VerifySchedule, String> {
        // Exact grammar (proof153): no trim repair.
        let mut schedule = VerifySchedule::default();
        match text {
            "daily" => schedule.interval_days = 1,
            "weekly" => schedule.interval_days = 7,
            "monthly" => schedule.interval_days = 30,
            "off" | "disabled" => schedule.enabled = false,
            _ => {
                let rest = text.strip_prefix("every:").unwrap_or(text);
                let (days_part, tail) = match rest.split_once(':') {
                    Some((d, t)) => (d, Some(t)),
                    None => (rest, None),
                };
                let days = days_part
                    .strip_suffix('d')
                    .ok_or_else(|| {
                        format!(
                            "verify schedule {text:?} needs daily|weekly|monthly|off|every:<days>d[:tier][@HH:MM+<mins>m]"
                        )
                    })?;
                schedule.interval_days = crate::parse_canonical(days)
                    .ok_or_else(|| format!("verify interval {days:?} is not a day count"))?;
                if let Some(tail) = tail {
                    let (tier_part, window) = match tail.split_once('@') {
                        Some((t, w)) => (Some(t), Some(w)),
                        None => (Some(tail), None),
                    };
                    if let Some(tier) = tier_part.filter(|t| !t.is_empty()) {
                        schedule.tier = VerifyTier::parse(tier)?;
                    }
                    if let Some(window) = window {
                        let (start, len) = window
                            .split_once('+')
                            .ok_or_else(|| "verify window needs @HH:MM+<mins>m".to_string())?;
                        let (hh, mm) = start
                            .split_once(':')
                            .ok_or_else(|| "verify window start needs HH:MM".to_string())?;
                        // Canonical HH:MM only, as the label
                        // emits: `1:00`/`+1:00` are not clock
                        // spellings and must not alias 01:00.
                        let clock = |v: &str, what: &str| -> Result<u32, String> {
                            if v.len() != 2 || !v.bytes().all(|b| b.is_ascii_digit()) {
                                return Err(format!("window {what} {v:?} is not canonical HH:MM"));
                            }
                            Ok(v.parse().expect("two digits"))
                        };
                        let hh: u32 = clock(hh, "hour")?;
                        let mm: u32 = clock(mm, "minute")?;
                        if hh > 23 || mm > 59 {
                            return Err("verify window start must be HH:MM within a day".into());
                        }
                        schedule.window_start_min = hh * 60 + mm;
                        let len = len.strip_suffix('m').unwrap_or(len);
                        schedule.window_len_min = crate::parse_canonical(len)
                            .ok_or_else(|| format!("window length {len:?} is not minutes"))?;
                    }
                }
            }
        }
        schedule.validate()?;
        Ok(schedule)
    }

    pub fn label(&self) -> String {
        if !self.enabled {
            return "verification schedule off".into();
        }
        format!(
            "verify every {} day(s), {} tier, window {:02}:{:02} UTC +{}m",
            self.interval_days,
            self.tier.token(),
            self.window_start_min / 60,
            self.window_start_min % 60,
            self.window_len_min
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrityRecord {
    pub at_unix: u64,
    pub snapshot_id: String,
    pub tier: VerifyTier,
    pub healthy: bool,
    pub checked_files: usize,
    pub failures: usize,
}

impl IntegrityRecord {
    pub fn validate(&self) -> Result<(), String> {
        if self.snapshot_id.is_empty()
            || self.snapshot_id.len() > 128
            || !self
                .snapshot_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!("invalid snapshot id {:?}", self.snapshot_id));
        }
        if self.healthy && self.failures > 0 {
            return Err("a healthy record cannot carry failures".into());
        }
        if !self.healthy && self.failures == 0 {
            return Err("an unhealthy record must count at least one failure".into());
        }
        if self.checked_files == 0 {
            return Err("a verification record that checked no files proves nothing".into());
        }
        if self.failures > self.checked_files {
            return Err("a verification record cannot fail more files than it checked".into());
        }
        Ok(())
    }

    pub fn label(&self) -> String {
        format!(
            "{} {} {}: {} file(s) checked, {} failure(s)",
            self.at_unix,
            self.snapshot_id,
            self.tier.token(),
            self.checked_files,
            self.failures
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyHistory {
    pub schedule: Option<VerifySchedule>,
    /// Oldest first, as recorded.
    pub records: Vec<IntegrityRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyDueState {
    NoSchedule,
    Disabled,
    NeverVerified,
    /// Latest record failed; never reported as current.
    Failed,
    Ok,
    Due,
    Overdue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyAssessment {
    pub state: VerifyDueState,
    pub next_due_unix: Option<u64>,
    pub last_record: Option<IntegrityRecord>,
    pub last_healthy_unix: Option<u64>,
    pub consecutive_failures: usize,
    pub total_records: usize,
    pub healthy_records: usize,
}

impl VerifyAssessment {
    pub fn summary(&self) -> String {
        let state = match self.state {
            VerifyDueState::NoSchedule => "no verification schedule set",
            VerifyDueState::Disabled => "verification schedule off",
            VerifyDueState::NeverVerified => "never verified under this schedule",
            VerifyDueState::Failed => "latest verification failed",
            VerifyDueState::Ok => "verification current",
            VerifyDueState::Due => "verification due",
            VerifyDueState::Overdue => "verification overdue",
        };
        format!(
            "{state}; {} record(s), {} healthy, {} consecutive failure(s){}",
            self.total_records,
            self.healthy_records,
            self.consecutive_failures,
            match self.next_due_unix {
                Some(t) => format!(", next due {t}"),
                None => String::new(),
            }
        )
    }
}

impl VerifyHistory {
    pub fn set_schedule(&mut self, schedule: VerifySchedule) -> Result<(), String> {
        schedule.validate()?;
        self.schedule = Some(schedule);
        Ok(())
    }

    /// Append one real verification result. Refuses when
    /// the history is full (never silently drops evidence)
    /// and when timestamps go backwards.
    pub fn record(&mut self, record: IntegrityRecord) -> Result<(), String> {
        record.validate()?;
        if self.records.len() >= MAX_VERIFY_RECORDS {
            return Err(format!(
                "integrity history is full ({MAX_VERIFY_RECORDS} records); refusing to drop evidence silently"
            ));
        }
        if let Some(last) = self.records.last() {
            if record.at_unix < last.at_unix {
                return Err(format!(
                    "verification time {} is before the last record {}; refusing out-of-order evidence",
                    record.at_unix, last.at_unix
                ));
            }
        }
        self.records.push(record);
        Ok(())
    }

    pub fn assess(&self, now_unix: u64) -> VerifyAssessment {
        let last_record = self.records.last().cloned();
        let last_healthy_unix = self
            .records
            .iter()
            .rev()
            .find(|r| r.healthy)
            .map(|r| r.at_unix);
        let consecutive_failures = self.records.iter().rev().take_while(|r| !r.healthy).count();
        let (state, next_due_unix) = match self.schedule {
            None => (VerifyDueState::NoSchedule, None),
            Some(s) if !s.enabled => (VerifyDueState::Disabled, None),
            Some(s) => match last_record.as_ref() {
                None => (VerifyDueState::NeverVerified, Some(now_unix)),
                Some(last) => {
                    let interval = u64::from(s.interval_days) * 86_400;
                    let due = last.at_unix.saturating_add(interval);
                    // A failed, future-dated, or weaker-tier-than-
                    // scheduled latest record is not currency:
                    // future/weak evidence is due again now.
                    if !last.healthy {
                        (VerifyDueState::Failed, Some(now_unix))
                    } else if last.at_unix > now_unix
                        || (s.tier == VerifyTier::FullHash && last.tier == VerifyTier::Manifest)
                    {
                        (VerifyDueState::Due, Some(now_unix))
                    } else {
                        let state = if now_unix < due {
                            VerifyDueState::Ok
                        } else if now_unix < due.saturating_add(interval) {
                            VerifyDueState::Due
                        } else {
                            VerifyDueState::Overdue
                        };
                        (state, Some(due))
                    }
                }
            },
        };
        VerifyAssessment {
            state,
            next_due_unix,
            last_record,
            last_healthy_unix,
            consecutive_failures,
            total_records: self.records.len(),
            healthy_records: self.records.iter().filter(|r| r.healthy).count(),
        }
    }

    /// Bounded report lines shared by GUI / CLI / agent.
    pub fn lines(&self, now_unix: u64, max_records: usize) -> Vec<String> {
        let assessment = self.assess(now_unix);
        let mut out = vec![
            match self.schedule {
                Some(s) => s.label(),
                None => "No verification schedule set for this job.".into(),
            },
            assessment.summary(),
        ];
        if self.records.is_empty() {
            out.push("No integrity records yet. Run a verification to record one.".into());
        }
        for record in self.records.iter().rev().take(max_records) {
            out.push(format!(
                "{} {}",
                if record.healthy { "OK " } else { "FAIL" },
                record.label()
            ));
        }
        if self.records.len() > max_records {
            out.push(format!(
                "... and {} older record(s)",
                self.records.len() - max_records
            ));
        }
        out.push(
            "Unsigned local evidence; a manifest-tier record never re-hashed file bytes.".into(),
        );
        out
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-verify-schedule v1\n");
        if let Some(s) = self.schedule {
            out.push_str(&format!(
                "schedule: {} {} {} {} {}\n",
                if s.enabled { 1 } else { 0 },
                s.interval_days,
                s.tier.token(),
                s.window_start_min,
                s.window_len_min
            ));
        }
        for r in &self.records {
            out.push_str(&format!(
                "record: {} {} {} {} {} {}\n",
                r.at_unix,
                r.snapshot_id,
                r.tier.token(),
                if r.healthy { 1 } else { 0 },
                r.checked_files,
                r.failures
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<VerifyHistory, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-verify-schedule v1") {
            return Err("verify-schedule file has an unknown header".into());
        }
        let mut history = VerifyHistory::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("schedule: ") {
                if history.schedule.is_some() {
                    return Err("verify-schedule file duplicates the schedule".into());
                }
                let parts: Vec<&str> = rest.split(' ').collect();
                if parts.len() != 5 || parts.iter().any(|p| p.is_empty()) {
                    return Err(format!("schedule record {line:?} is malformed"));
                }
                let schedule = VerifySchedule {
                    enabled: parse_flag(parts[0], line)?,
                    interval_days: parse_num(parts[1], line)?,
                    tier: VerifyTier::parse(parts[2])?,
                    window_start_min: parse_num(parts[3], line)?,
                    window_len_min: parse_num(parts[4], line)?,
                };
                schedule.validate()?;
                history.schedule = Some(schedule);
            } else if let Some(rest) = line.strip_prefix("record: ") {
                let parts: Vec<&str> = rest.split(' ').collect();
                if parts.len() != 6 || parts.iter().any(|p| p.is_empty()) {
                    return Err(format!("integrity record {line:?} is malformed"));
                }
                let record = IntegrityRecord {
                    at_unix: parse_num(parts[0], line)?,
                    snapshot_id: parts[1].to_string(),
                    tier: VerifyTier::parse(parts[2])?,
                    healthy: parse_flag(parts[3], line)?,
                    checked_files: parse_num(parts[4], line)?,
                    failures: parse_num(parts[5], line)?,
                };
                history.record(record)?;
            } else {
                return Err(format!(
                    "verify-schedule file has an unknown record {line:?}"
                ));
            }
        }
        Ok(history)
    }
}

fn parse_flag(text: &str, line: &str) -> Result<bool, String> {
    match text {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("record {line:?} has a bad flag {text:?}")),
    }
}

fn parse_num<T>(text: &str, line: &str) -> Result<T, String>
where
    T: TryFrom<u64>,
{
    crate::parse_canonical_u64(text)
        .and_then(|v| T::try_from(v).ok())
        .ok_or_else(|| format!("record {line:?} has a bad number {text:?}"))
}

pub fn verify_schedule_path(job_dir: &Path) -> PathBuf {
    job_dir.join(VERIFY_SCHEDULE_FILE)
}

/// `Ok(None)` = no file yet. Symlink / oversized / corrupt
/// is an error, never a silent reset.
pub fn load_verify_history(job_dir: &Path) -> Result<Option<VerifyHistory>, String> {
    let path = verify_schedule_path(job_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "verify-schedule {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_VERIFY_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_VERIFY_BYTES {
        return Err(format!(
            "verify-schedule file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("verify-schedule file {} is not UTF-8", path.display()))?;
    VerifyHistory::decode(&text).map(Some)
}

/// Atomic owner-only save. Refuses to replace a symlink.
pub fn save_verify_history(job_dir: &Path, history: &VerifyHistory) -> Result<PathBuf, String> {
    fs::create_dir_all(job_dir).map_err(|e| e.to_string())?;
    let path = verify_schedule_path(job_dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "verify-schedule {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = job_dir.join(format!(
        ".verify-schedule.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(history.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(job_dir) {
                let _ = dir.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

/// Shared entry point for GUI / CLI / agent: run a real
/// verification of one snapshot (latest when `snapshot_id`
/// is empty) at the stated tier and append the result to
/// the persisted integrity history. Full-hash re-hashes
/// every file (`verify_snapshot`); manifest tier only
/// proves the manifest parses and names the snapshot, and
/// the record says so. A corrupt history file refuses
/// before anything runs, so evidence is never overwritten.
pub fn run_and_record_verification(
    job: &crate::BackupJob,
    snapshot_id: &str,
    tier: VerifyTier,
    now_unix: u64,
) -> Result<(IntegrityRecord, VerifyAssessment), String> {
    let job_dir = job.job_dir();
    let mut history = load_verify_history(&job_dir)?.unwrap_or_default();
    let snapshots = crate::list_snapshots(job);
    let snapshot = if snapshot_id.is_empty() {
        snapshots
            .last()
            .ok_or_else(|| format!("job {:?} has no snapshots to verify", job.id))?
    } else {
        snapshots
            .iter()
            .find(|s| s.id == snapshot_id)
            .ok_or_else(|| format!("no snapshot {snapshot_id:?} for job {:?}", job.id))?
    };
    let record = match tier {
        VerifyTier::FullHash => {
            let report = crate::verify_snapshot(&snapshot.dir).map_err(|e| e.to_string())?;
            let failures = report.missing.len()
                + report.corrupt.len()
                + report.extra.len()
                + report.missing_empty_dirs.len()
                + report.extra_empty_dirs.len();
            IntegrityRecord {
                at_unix: now_unix,
                snapshot_id: snapshot.id.clone(),
                tier,
                healthy: report.is_healthy(),
                checked_files: report.checked,
                failures,
            }
        }
        VerifyTier::Manifest => {
            let ok =
                snapshot.manifest.snapshot_id == snapshot.id && snapshot.manifest.job_id == job.id;
            IntegrityRecord {
                at_unix: now_unix,
                snapshot_id: snapshot.id.clone(),
                tier,
                healthy: ok,
                checked_files: snapshot.manifest.files.len(),
                failures: if ok { 0 } else { 1 },
            }
        }
    };
    history.record(record.clone())?;
    save_verify_history(&job_dir, &history)?;
    Ok((record, history.assess(now_unix)))
}

/// Shared schedule setter: load (refusing corrupt files),
/// set, save atomically. Returns the assessment.
pub fn set_verification_schedule(
    job: &crate::BackupJob,
    schedule: VerifySchedule,
    now_unix: u64,
) -> Result<VerifyAssessment, String> {
    let job_dir = job.job_dir();
    let mut history = load_verify_history(&job_dir)?.unwrap_or_default();
    history.set_schedule(schedule)?;
    save_verify_history(&job_dir, &history)?;
    Ok(history.assess(now_unix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(at: u64, healthy: bool) -> IntegrityRecord {
        IntegrityRecord {
            at_unix: at,
            snapshot_id: "2026-12-19T000000Z".into(),
            tier: VerifyTier::FullHash,
            healthy,
            checked_files: 12,
            failures: if healthy { 0 } else { 2 },
        }
    }

    #[test]
    fn proof79_verify_history_canonical_numbers() {
        let mut h = VerifyHistory::default();
        h.set_schedule(VerifySchedule::default()).unwrap();
        h.record(record(42, true)).unwrap();
        let text = h.encode();
        assert!(VerifyHistory::decode(&text).is_ok());
        for bad in [text.replace("42", "042"), text.replace("42", "+42")] {
            assert!(VerifyHistory::decode(&bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn schedule_parse_assess_and_record_bounds() {
        let s = VerifySchedule::parse("every:14d:manifest@03:30+90m").unwrap();
        assert_eq!(s.interval_days, 14);
        assert_eq!(s.tier, VerifyTier::Manifest);
        assert_eq!(s.window_start_min, 210);
        assert!(VerifySchedule::parse("every:0d").is_err());
        assert!(VerifySchedule::parse("every:999d").is_err());
        assert!(VerifySchedule::parse("fortnightly").is_err());

        let mut h = VerifyHistory::default();
        assert_eq!(h.assess(100).state, VerifyDueState::NoSchedule);
        h.set_schedule(VerifySchedule::parse("weekly").unwrap())
            .unwrap();
        assert_eq!(h.assess(100).state, VerifyDueState::NeverVerified);
        h.record(record(1_000_000, true)).unwrap();
        assert_eq!(h.assess(1_000_100).state, VerifyDueState::Ok);
        let due = 1_000_000 + 7 * 86_400;
        assert_eq!(h.assess(due).state, VerifyDueState::Due);
        assert_eq!(h.assess(due + 7 * 86_400).state, VerifyDueState::Overdue);
        h.record(record(due, false)).unwrap();
        let a = h.assess(due);
        assert_eq!(a.consecutive_failures, 1);
        assert_eq!(a.last_healthy_unix, Some(1_000_000));
        assert!(
            h.record(record(due - 1, true)).is_err(),
            "out of order refuses"
        );
        let mut bad = record(due + 1, true);
        bad.failures = 1;
        assert!(h.record(bad).is_err());
    }

    #[test]
    fn encode_decode_strict_and_persistence_refusals() {
        let mut h = VerifyHistory::default();
        h.set_schedule(VerifySchedule::default()).unwrap();
        h.record(record(42, true)).unwrap();
        assert_eq!(VerifyHistory::decode(&h.encode()).unwrap(), h);
        assert!(VerifyHistory::decode("nope\n").is_err());
        assert!(VerifyHistory::decode("crabby-backup-verify-schedule v1\nbogus: 1\n").is_err());

        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-verify-schedule-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_verify_history(&dir).unwrap(), None);
        save_verify_history(&dir, &h).unwrap();
        assert_eq!(load_verify_history(&dir).unwrap(), Some(h.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(verify_schedule_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, h.encode()).unwrap();
            fs::remove_file(verify_schedule_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, verify_schedule_path(&dir)).unwrap();
            assert!(load_verify_history(&dir).is_err());
            assert!(save_verify_history(&dir, &h).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    fn hist(rec: IntegrityRecord) -> VerifyHistory {
        let mut h = VerifyHistory::default();
        h.set_schedule(VerifySchedule::parse("weekly").unwrap())
            .unwrap();
        h.record(rec).unwrap();
        h
    }
    fn rec(
        at: u64,
        tier: VerifyTier,
        healthy: bool,
        checked: usize,
        failures: usize,
    ) -> IntegrityRecord {
        IntegrityRecord {
            at_unix: at,
            snapshot_id: "snap-1".into(),
            tier,
            healthy,
            checked_files: checked,
            failures,
        }
    }
    #[test]
    fn proof23_failed_future_and_weak_tier_are_not_current() {
        // Latest verification failed yesterday: not "current".
        let h = hist(rec(1_000_000, VerifyTier::FullHash, false, 10, 2));
        let a = h.assess(1_000_000 + 86_400);
        assert_ne!(a.state, VerifyDueState::Ok, "{}", a.summary());
        assert!(
            !a.summary().contains("verification current"),
            "{}",
            a.summary()
        );
        // Future-dated healthy record cannot prove currency now.
        let h = hist(rec(2_000_000, VerifyTier::FullHash, true, 10, 0));
        assert_ne!(h.assess(1_000_000).state, VerifyDueState::Ok);
        // Schedule wants full-hash; a manifest-only record is weaker evidence.
        let h = hist(rec(1_000_000, VerifyTier::Manifest, true, 10, 0));
        assert_ne!(h.assess(1_000_000 + 86_400).state, VerifyDueState::Ok);
    }
    #[test]
    fn proof23_empty_or_impossible_records_refuse() {
        assert!(
            rec(1, VerifyTier::FullHash, true, 0, 0).validate().is_err(),
            "healthy over zero files"
        );
        assert!(
            rec(1, VerifyTier::FullHash, false, 2, 3)
                .validate()
                .is_err(),
            "more failures than checked"
        );
        assert!(rec(1, VerifyTier::FullHash, false, 0, 1)
            .validate()
            .is_err());
    }

    #[test]
    fn proof153_verify_schedule_exact_no_trim_repair() {
        for bad in [" weekly", "weekly ", "\u{a0}weekly", " every:7d"] {
            assert!(VerifySchedule::parse(bad).is_err(), "spec {bad:?}");
        }
        assert!(VerifySchedule::parse("weekly").is_ok());
    }
}
