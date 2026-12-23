//! Backup job priority and queue (Leap-42): recorded job
//! priorities, weights and queue states with a computed
//! run order, starvation findings and legal state
//! transitions, shared by the health dialog, the
//! `--job-priority` CLI and the `job_priority_plan` /
//! `_record` agent verbs.
//!
//! Honest scope: recorded queue model only. No job is
//! started, paused, reordered on a real scheduler or
//! run; the order is a plan. Persistence is strict
//! atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("{what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text).ok_or_else(|| format!("{what} wants a number, got {text:?}"))
}
pub const JOB_PRIORITY_FILE: &str = "job-priority.txt";

pub const PRIORITIES: [&str; 4] = ["critical", "high", "normal", "low"];
pub const STATES: [&str; 4] = ["queued", "running", "paused", "done"];
fn rank(priority: &str) -> u64 {
    match priority {
        "critical" => 0,
        "high" => 1,
        "normal" => 2,
        _ => 3,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorityJob {
    pub job: String,
    pub priority: String,
    pub weight: u64,
    pub queued_day: u64,
    pub est_minutes: u64,
    pub state: String,
}
impl PriorityJob {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.job, "priority job id", 80)?;
        if self.job.contains(char::is_whitespace) {
            return Err(format!(
                "priority job id {:?} holds whitespace; refusing",
                self.job
            ));
        }
        if !PRIORITIES.contains(&self.priority.as_str()) {
            return Err(format!(
                "job priority {:?} wants {}; refusing",
                self.priority,
                PRIORITIES.join("|")
            ));
        }
        if !(1..=100).contains(&self.weight) {
            return Err(format!(
                "job weight {} outside 1..100; refusing, not clamping",
                self.weight
            ));
        }
        if self.est_minutes == 0 || self.est_minutes > 100_800 {
            return Err("job estimate outside 1..100800 minutes; refusing".into());
        }
        if !STATES.contains(&self.state.as_str()) {
            return Err(format!(
                "job queue state {:?} wants {}; refusing",
                self.state,
                STATES.join("|")
            ));
        }
        Ok(())
    }
    /// Spec: `job|priority|weight|queued-day|est-minutes|state`.
    pub fn parse_spec(spec: &str) -> Result<PriorityJob, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 6 {
            return Err(format!(
                "priority job spec {spec:?} wants job|priority|weight|queued-day|est-minutes|state"
            ));
        }
        let job = PriorityJob {
            job: p[0].into(),
            priority: p[1].into(),
            weight: num(p[2], "job weight")?,
            queued_day: num(p[3], "job queued day")?,
            est_minutes: num(p[4], "job estimate")?,
            state: p[5].into(),
        };
        job.validate()?;
        Ok(job)
    }
    pub fn line(&self) -> String {
        format!(
            "job {:?} {} weight {} queued day {} est {} min {}",
            self.job, self.priority, self.weight, self.queued_day, self.est_minutes, self.state
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobPriorityBook {
    pub jobs: Vec<PriorityJob>,
}
impl JobPriorityBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.jobs.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} priority jobs; refusing"));
        }
        for (i, job) in self.jobs.iter().enumerate() {
            job.validate()?;
            if self.jobs[..i].iter().any(|j| j.job == job.job) {
                return Err(format!(
                    "priority job {:?} is recorded twice; refusing",
                    job.job
                ));
            }
        }
        Ok(())
    }
    pub fn parse_spec(entries: &str) -> Result<JobPriorityBook, String> {
        let mut book = JobPriorityBook::default();
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record(PriorityJob::parse_spec(part)?)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    pub fn record(&mut self, job: PriorityJob) -> Result<String, String> {
        job.validate()?;
        if self.jobs.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} priority jobs; refusing"));
        }
        if self.jobs.iter().any(|j| j.job == job.job) {
            return Err(format!(
                "priority job {:?} already recorded; refusing duplicate",
                job.job
            ));
        }
        let line = job.line();
        self.jobs.push(job);
        Ok(line)
    }
    /// Record a job, or `state:<job>:<state>` with legal
    /// transitions queued->running|paused, running->done|
    /// paused, paused->queued. Done is terminal.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let mut next = self.clone();
        let line = if let Some(rest) = spec.strip_prefix("state:") {
            let (job, state) = rest.split_once(':').ok_or_else(|| {
                format!("priority state record {spec:?} wants state:<job>:<state>")
            })?;
            if !STATES.contains(&state) {
                return Err(format!(
                    "job queue state {state:?} wants {}; refusing",
                    STATES.join("|")
                ));
            }
            let entry = next
                .jobs
                .iter_mut()
                .find(|j| j.job == job)
                .ok_or_else(|| format!("priority job {job:?} is not recorded; refusing"))?;
            let legal = matches!(
                (entry.state.as_str(), state),
                ("queued", "running")
                    | ("queued", "paused")
                    | ("running", "done")
                    | ("running", "paused")
                    | ("paused", "queued")
            );
            if !legal {
                return Err(format!(
                    "job {:?} cannot move {} -> {state}; refusing illegal transition",
                    entry.job, entry.state
                ));
            }
            entry.state = state.into();
            entry.line()
        } else {
            next.record(PriorityJob::parse_spec(spec)?)?
        };
        next.validate()?;
        *self = next;
        Ok(vec![
            format!("Recorded {line}."),
            "Queue model only: no job was started, paused or reordered on any scheduler.".into(),
        ])
    }
    /// Queued jobs in run order: priority, weight, age.
    pub fn queue_order(&self) -> Vec<&PriorityJob> {
        let mut queued: Vec<&PriorityJob> =
            self.jobs.iter().filter(|j| j.state == "queued").collect();
        queued.sort_by(|a, b| {
            rank(&a.priority)
                .cmp(&rank(&b.priority))
                .then(b.weight.cmp(&a.weight))
                .then(a.queued_day.cmp(&b.queued_day))
                .then(a.job.cmp(&b.job))
        });
        queued
    }
    pub fn queue_plan(&self) -> Vec<String> {
        let order = self.queue_order();
        let mut lines = vec![format!(
            "Queue plan: {} queued job(s), {} running, {} paused, {} done",
            order.len(),
            self.jobs.iter().filter(|j| j.state == "running").count(),
            self.jobs.iter().filter(|j| j.state == "paused").count(),
            self.jobs.iter().filter(|j| j.state == "done").count()
        )];
        let mut cumulative = 0u64;
        for (i, job) in order.iter().enumerate() {
            cumulative += job.est_minutes;
            lines.push(format!(
                "  {}. {:?} {} weight {} est {} min (done by +{} min)",
                i + 1,
                job.job,
                job.priority,
                job.weight,
                job.est_minutes,
                cumulative
            ));
        }
        lines.push("Plan only: nothing was started or reordered on a real scheduler.".into());
        lines
    }
    pub fn findings(&self, today_day: u64) -> Vec<String> {
        let mut lines = Vec::new();
        if self.jobs.is_empty() {
            lines.push("empty: no priority jobs recorded".into());
        }
        for job in &self.jobs {
            if job.priority == "critical" && job.state == "paused" {
                lines.push(format!(
                    "critical-paused: job {:?} is critical but paused",
                    job.job
                ));
            }
            if job.est_minutes > 1440 && job.state == "queued" {
                lines.push(format!(
                    "long-job: queued job {:?} estimates {} min, over a day",
                    job.job, job.est_minutes
                ));
            }
            if today_day > 0 && job.state == "queued" {
                if job.queued_day > today_day {
                    lines.push(format!(
                        "future: job {:?} queued day {} after today day {today_day}",
                        job.job, job.queued_day
                    ));
                } else if today_day - job.queued_day > 30 {
                    lines.push(format!(
                        "starvation: job {:?} ({}) has waited {} day(s) in queue",
                        job.job,
                        job.priority,
                        today_day - job.queued_day
                    ));
                }
            }
        }
        if today_day == 0 && !self.jobs.is_empty() {
            lines.push("day checks skipped: no today day stated".into());
        }
        if lines.is_empty() {
            lines.push("Queue healthy: nothing starved, no critical job paused.".into());
        }
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "job priority: {} job(s), {} queued, next {}",
            self.jobs.len(),
            self.queue_order().len(),
            self.queue_order()
                .first()
                .map(|j| format!("{:?}", j.job))
                .unwrap_or_else(|| "none".into())
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        self.lines_as_of(0, max)
    }
    pub fn lines_as_of(&self, today_day: u64, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.jobs
                .iter()
                .take(max)
                .map(|j| format!("  {}", j.line())),
        );
        lines.extend(self.queue_plan().into_iter().take(max));
        lines.extend(self.findings(today_day).into_iter().take(max));
        lines.push("Recorded queue model only: no scheduler was touched.".into());
        lines
    }
    pub fn demo() -> JobPriorityBook {
        JobPriorityBook::parse_spec(
            "photos|high|80|480|95|queued;documents|normal|50|470|40|queued;archive|low|10|400|600|queued;system|critical|100|490|30|paused")
            .expect("demo job priority book is valid")
    }
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-job-priority v1\n");
        for j in &self.jobs {
            out.push_str(&format!(
                "job: {}|{}|{}|{}|{}|{}\n",
                esc(&j.job),
                j.priority,
                j.weight,
                j.queued_day,
                j.est_minutes,
                j.state
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<JobPriorityBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-job-priority v1") {
            return Err("job priority file has an unknown header".into());
        }
        let mut book = JobPriorityBook::default();
        for line in lines {
            let rest = line
                .strip_prefix("job: ")
                .ok_or_else(|| format!("job priority file has an unknown record {line:?}"))?;
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() != 6 {
                return Err(format!("job priority record {line:?} is malformed"));
            }
            book.record(PriorityJob {
                job: unesc(p[0])?,
                priority: p[1].into(),
                weight: crate::parse_canonical(p[2])
                    .ok_or_else(|| "job weight is malformed".to_string())?,
                queued_day: crate::parse_canonical(p[3])
                    .ok_or_else(|| "job queued day is malformed".to_string())?,
                est_minutes: crate::parse_canonical(p[4])
                    .ok_or_else(|| "job estimate is malformed".to_string())?,
                state: p[5].into(),
            })?;
        }
        book.validate()?;
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%2C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of job_priority file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in job_priority file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}
pub fn job_priority_path(dir: &Path) -> PathBuf {
    dir.join(JOB_PRIORITY_FILE)
}
pub fn load_job_priority(dir: &Path) -> Result<Option<JobPriorityBook>, String> {
    let path = job_priority_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "job-priority {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("job-priority file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("job-priority file {} is not UTF-8", path.display()))?;
    JobPriorityBook::decode(&text).map(Some)
}
pub fn save_job_priority(dir: &Path, book: &JobPriorityBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = job_priority_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "job-priority {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".job-priority.tmp-{}-{}",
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
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_order_and_findings() {
        let book = JobPriorityBook::demo();
        let order: Vec<&str> = book.queue_order().iter().map(|j| j.job.as_str()).collect();
        assert_eq!(order, vec!["photos", "documents", "archive"]);
        let f = book.findings(500).join("\n");
        assert!(f.contains("critical-paused: job \"system\""), "{f}");
        assert!(f.contains("starvation: job \"archive\""), "{f}");
        assert!(book.queue_plan().join("\n").contains("done by +735 min"));
    }
    #[test]
    fn transitions_and_bounds_refuse() {
        let mut book = JobPriorityBook::demo();
        book.apply_record("state:photos:running").unwrap();
        book.apply_record("state:photos:done").unwrap();
        assert!(
            book.apply_record("state:photos:queued").is_err(),
            "done is terminal"
        );
        assert!(
            book.apply_record("state:documents:done").is_err(),
            "queued cannot finish"
        );
        assert!(book.apply_record("state:missing:running").is_err());
        assert!(JobPriorityBook::parse_spec("a|urgent|1|1|1|queued").is_err());
        assert!(
            JobPriorityBook::parse_spec("a|low|0|1|1|queued").is_err(),
            "weight floor"
        );
        assert!(
            JobPriorityBook::parse_spec("a|low|101|1|1|queued").is_err(),
            "weight ceiling"
        );
        assert!(
            book.apply_record("photos|low|1|1|1|queued").is_err(),
            "duplicate"
        );
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = JobPriorityBook::demo();
        assert_eq!(JobPriorityBook::decode(&book.encode()).unwrap(), book);
        assert!(JobPriorityBook::decode("nope\n").is_err());
        assert!(JobPriorityBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-job-priority-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_job_priority(&dir).unwrap(), None);
        save_job_priority(&dir, &book).unwrap();
        assert_eq!(load_job_priority(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(job_priority_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(job_priority_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, job_priority_path(&dir)).unwrap();
            assert!(load_job_priority(&dir).is_err());
            assert!(save_job_priority(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_job_priority_spec_exact_no_trim_repair() {
        for bad in [
            " photos|high|80|480|95|queued",
            "photos| high|80|480|95|queued",
            "photos|high| 80|480|95|queued",
            "photos|high|80|480|95| queued",
        ] {
            assert!(PriorityJob::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(JobPriorityBook::parse_spec("a|high|1|1|1|queued;;b|low|1|1|1|queued").is_err());
        assert!(JobPriorityBook::parse_spec("a|high|1|1|1|queued; b|low|1|1|1|queued").is_err());
        let mut book = JobPriorityBook::demo();
        assert!(book.apply_record(" state:photos:running").is_err());
        assert!(book.apply_record("state: photos:running").is_err());
        assert!(book.apply_record("state:photos: running").is_err());
        assert!(PriorityJob::parse_spec("photos|high|80|480|95|queued").is_ok());
    }
}
