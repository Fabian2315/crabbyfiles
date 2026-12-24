//! Backup job health scoring (Leap-44): recorded
//! per-job outcome/verify/drill/target facts with a
//! computed 0-100 score, a stale/failing audit and a
//! worst-first attention plan, shared by the health
//! dialog, the `--job-health` CLI and the
//! `job_health_plan` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. Scores are computed from recorded facts only; no job is run, verified or repaired.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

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
    if text.chars().any(|c| c.is_control() || c == '|' || c == ';')
        || crate::has_invisible_format(text)
    {
        return Err(format!("{what} holds control or separator characters"));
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
#[allow(dead_code)]
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text).ok_or_else(|| format!("{what} wants a number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of job_health file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => return Err(format!("non-canonical escape {code:?} in job_health file")),
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}
#[allow(dead_code)]
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}

pub const MAX_DAY: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobHealthEntry {
    pub job: String,
    pub last_success_day: u64,
    pub last_failure_day: u64,
    pub successes_30d: u64,
    pub failures_30d: u64,
    pub verify_age_days: u64,
    pub drill_age_days: u64,
    pub target_free_pct: u64,
}
impl JobHealthEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.job, "health job", 120)?;
        for (value, what) in [
            (self.last_success_day, "last success day"),
            (self.last_failure_day, "last failure day"),
            (self.verify_age_days, "verify age days"),
            (self.drill_age_days, "drill age days"),
        ] {
            if value > MAX_DAY {
                return Err(format!(
                    "health job {:?} {what} {value} is out of range; refusing",
                    self.job
                ));
            }
        }
        if self.successes_30d > 10_000 || self.failures_30d > 10_000 {
            return Err(format!(
                "health job {:?} 30-day counts are implausible; refusing",
                self.job
            ));
        }
        if self.successes_30d > 0 && self.last_success_day == 0 {
            return Err(format!(
                "health job {:?} counts successes but no success day; refusing inconsistent facts",
                self.job
            ));
        }
        if self.failures_30d > 0 && self.last_failure_day == 0 {
            return Err(format!(
                "health job {:?} counts failures but no failure day; refusing inconsistent facts",
                self.job
            ));
        }
        if self.target_free_pct > 100 {
            return Err(format!(
                "health job {:?} target free {}% wants 0..=100; refusing",
                self.job, self.target_free_pct
            ));
        }
        Ok(())
    }
    /// Spec: `job|last-success-day|last-failure-day|successes-30d|failures-30d|verify-age-days|drill-age-days|target-free-pct`.
    pub fn parse_spec(spec: &str) -> Result<JobHealthEntry, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!(
                "job health spec {spec:?} wants job|last-success-day|last-failure-day|successes-30d|failures-30d|verify-age-days|drill-age-days|target-free-pct"
            ));
        }
        let entry = JobHealthEntry {
            job: parts[0].into(),
            last_success_day: num(parts[1], "job health last-success-day")?,
            last_failure_day: num(parts[2], "job health last-failure-day")?,
            successes_30d: num(parts[3], "job health successes-30d")?,
            failures_30d: num(parts[4], "job health failures-30d")?,
            verify_age_days: num(parts[5], "job health verify-age-days")?,
            drill_age_days: num(parts[6], "job health drill-age-days")?,
            target_free_pct: num(parts[7], "job health target-free-pct")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.job,
            self.last_success_day,
            self.last_failure_day,
            self.successes_30d,
            self.failures_30d,
            self.verify_age_days,
            self.drill_age_days,
            self.target_free_pct
        )
    }
    pub fn line(&self) -> String {
        format!(
            "job {:?} score {} ({}) last success day {} last failure day {} ok/fail 30d {}/{} verify age {}d drill age {}d target free {}%",
            self.job,
            self.score(0),
            self.band(0),
            self.last_success_day,
            self.last_failure_day,
            self.successes_30d,
            self.failures_30d,
            self.verify_age_days,
            self.drill_age_days,
            self.target_free_pct
        )
    }
    /// Computed score 0..=100 from recorded facts.
    /// `today_day` 0 means "no as-of day supplied": the
    /// staleness term then uses the recorded ages only.
    pub fn score(&self, today_day: u64) -> u64 {
        let mut score: i64 = 100;
        let total = self.successes_30d + self.failures_30d;
        if total == 0 {
            score -= 25;
        } else {
            score -= (self.failures_30d * 40 / total) as i64;
        }
        if self.last_failure_day > self.last_success_day && self.last_failure_day > 0 {
            score -= 20;
        }
        if today_day > 0 {
            if self.last_success_day == 0 || self.last_success_day > today_day {
                // Never succeeded, or success dated in the future:
                // neither is evidence of a healthy job today.
                score -= 30;
            } else if today_day.saturating_sub(self.last_success_day) > 7 {
                score -= 20;
            } else if today_day.saturating_sub(self.last_success_day) > 2 {
                score -= 8;
            }
        }
        if self.verify_age_days > 30 {
            score -= 12;
        } else if self.verify_age_days > 7 {
            score -= 5;
        }
        if self.drill_age_days > 90 {
            score -= 10;
        } else if self.drill_age_days > 30 {
            score -= 4;
        }
        if self.target_free_pct < 10 {
            score -= 15;
        } else if self.target_free_pct < 25 {
            score -= 6;
        }
        score.clamp(0, 100) as u64
    }
    pub fn band(&self, today_day: u64) -> &'static str {
        match self.score(today_day) {
            85..=100 => "healthy",
            65..=84 => "watch",
            40..=64 => "at-risk",
            _ => "critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobHealthBook {
    pub entries: Vec<JobHealthEntry>,
}
impl Default for JobHealthBook {
    fn default() -> Self {
        JobHealthBook {
            entries: Vec::new(),
        }
    }
}
impl JobHealthBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} job health entries; refusing"
            ));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.job.eq_ignore_ascii_case(&entry.job))
            {
                return Err(format!(
                    "health job {:?} is recorded twice; refusing duplicate",
                    entry.job
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec!["-".to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<JobHealthBook, String> {
        if parts.len() != 1 {
            return Err("job health book record is malformed".into());
        }
        Ok(JobHealthBook {
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = JobHealthEntry::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} job health entries; refusing"
            ));
        }
        if self
            .entries
            .iter()
            .any(|e| e.job.eq_ignore_ascii_case(&entry.job))
        {
            return Err(format!(
                "health job {:?} already recorded; refusing duplicate",
                entry.job
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Entries: `job|last-success-day|last-failure-day|successes-30d|failures-30d|verify-age-days|drill-age-days|target-free-pct;...`.
    pub fn parse_spec(entries: &str) -> Result<JobHealthBook, String> {
        let mut book = JobHealthBook::default();
        // Whole-empty = no entries; empty entries between
        // separators poison (proof153).
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a named step (see module docs).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("outcome:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("health outcome wants outcome:<job>:<success|failure>:<day>".into());
            }
            let day = num(parts[2], "health outcome day")?;
            if day == 0 || day > MAX_DAY {
                return Err(format!(
                    "health outcome day {day} is out of range; refusing"
                ));
            }
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.job.eq_ignore_ascii_case(parts[0]))
                .ok_or_else(|| format!("health job {:?} is not recorded; refusing", parts[0]))?;
            match parts[1] {
                "success" => {
                    if entry.successes_30d >= 10_000 {
                        return Err(format!(
                            "health job {:?} 30-day counts are implausible; refusing",
                            entry.job
                        ));
                    }
                    if day < entry.last_success_day {
                        return Err(format!(
                            "health job {:?} success day {day} predates {}; refusing",
                            entry.job, entry.last_success_day
                        ));
                    }
                    entry.last_success_day = day;
                    entry.successes_30d = entry.successes_30d.saturating_add(1);
                }
                "failure" => {
                    if entry.failures_30d >= 10_000 {
                        return Err(format!(
                            "health job {:?} 30-day counts are implausible; refusing",
                            entry.job
                        ));
                    }
                    if day < entry.last_failure_day {
                        return Err(format!(
                            "health job {:?} failure day {day} predates {}; refusing",
                            entry.job, entry.last_failure_day
                        ));
                    }
                    entry.last_failure_day = day;
                    entry.failures_30d = entry.failures_30d.saturating_add(1);
                }
                other => {
                    return Err(format!(
                        "health outcome {other:?} wants success|failure; refusing"
                    ));
                }
            }
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Recorded {line}."),
                "Recorded model only: scores come from recorded facts; no job was run or repaired."
                    .into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line}.",),
            "Recorded model only: scores come from recorded facts; no job was run or repaired."
                .into(),
        ])
    }
    /// Audit as of `today_day` (0 = no as-of day):
    /// critical/at-risk scores, stale success, latest run
    /// failed, stale verify/drill and low target space.
    pub fn findings(&self, today_day: u64) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no job health recorded".into());
        }
        for e in &self.entries {
            let score = e.score(today_day);
            if score < 65 {
                lines.push(format!(
                    "{}: job {:?} scores {} ({})",
                    e.band(today_day),
                    e.job,
                    score,
                    e.band(today_day)
                ));
            }
            if e.last_success_day == 0 {
                lines.push(format!(
                    "never-succeeded: job {:?} has no recorded success",
                    e.job
                ));
            }
            if today_day > 0 && e.last_success_day > today_day {
                lines.push(format!(
                    "future-success: job {:?} last success day {} is after today ({today_day}); evidence is not trusted",
                    e.job, e.last_success_day
                ));
            }
            if today_day > 0 && e.last_failure_day > today_day {
                lines.push(format!(
                    "future-failure: job {:?} last failure day {} is after today ({today_day}); evidence is not trusted",
                    e.job, e.last_failure_day
                ));
            }
            if today_day > 0
                && e.last_success_day > 0
                && today_day.saturating_sub(e.last_success_day) > 7
            {
                lines.push(format!(
                    "stale-success: job {:?} last succeeded {} day(s) ago",
                    e.job,
                    today_day - e.last_success_day
                ));
            }
            if e.last_failure_day > e.last_success_day && e.last_failure_day > 0 {
                lines.push(format!(
                    "latest-failed: job {:?} failed on day {} after its last success on day {}",
                    e.job, e.last_failure_day, e.last_success_day
                ));
            }
            if e.verify_age_days > 30 {
                lines.push(format!(
                    "verify-stale: job {:?} was last verified {} day(s) ago",
                    e.job, e.verify_age_days
                ));
            }
            if e.drill_age_days > 90 {
                lines.push(format!(
                    "drill-stale: job {:?} last restore drill was {} day(s) ago",
                    e.job, e.drill_age_days
                ));
            }
            if e.target_free_pct < 10 {
                lines.push(format!(
                    "target-low: job {:?} target has {}% free",
                    e.job, e.target_free_pct
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Job health audit clean: {} job(s) recorded.",
                self.entries.len()
            ));
        }
        lines
    }
    /// Worst-first attention plan. A plan, never a run,
    /// verify or repair.
    pub fn plan(&self, today_day: u64) -> Vec<String> {
        let mut lines = vec!["Attention plan (worst score first):".to_string()];
        let mut ordered: Vec<&JobHealthEntry> = self.entries.iter().collect();
        ordered.sort_by_key(|e| e.score(today_day));
        for e in ordered {
            lines.push(format!(
                "  job {:?} score {} ({})",
                e.job,
                e.score(today_day),
                e.band(today_day)
            ));
        }
        lines.push(
            "Plan only: scores are computed from recorded facts; nothing was run, verified or repaired."
                .into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        let worst = self.entries.iter().map(|e| e.score(0)).min().unwrap_or(100);
        format!(
            "job health: {} job(s) recorded, worst score {}",
            self.entries.len(),
            worst
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        self.lines_as_of(0, max)
    }
    pub fn lines_as_of(&self, today_day: u64, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.entries
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings(today_day).into_iter().take(max));
        lines.extend(self.plan(today_day).into_iter().take(max));
        lines.push(
            "Recorded model only: scores come from recorded facts; no job was run or repaired."
                .into(),
        );
        lines
    }
    pub fn demo() -> JobHealthBook {
        JobHealthBook::parse_spec("documents|21000|20990|28|2|3|20|55;photos|20980|20999|10|12|45|120|6;archive|0|0|0|0|200|400|80")
            .expect("demo job health book is valid")
    }
}

impl JobHealthBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-job-health v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for entry in &self.entries {
            out.push_str(&format!("entry: {}\n", esc(&entry.spec())));
        }
        out
    }
    pub fn decode(text: &str) -> Result<JobHealthBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-job-health v1") {
            return Err("job health file has an unknown header".into());
        }
        let mut book: Option<JobHealthBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("job health file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(JobHealthBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("job health entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("job health file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("job health file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const JOB_HEALTH_FILE: &str = "job-health.txt";
pub fn job_health_path(dir: &Path) -> PathBuf {
    dir.join(JOB_HEALTH_FILE)
}
pub fn load_job_health(dir: &Path) -> Result<Option<JobHealthBook>, String> {
    let path = job_health_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "job health {} is not a regular non-symlink file; refusing",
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
        return Err(format!("job health file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("job health file {} is not UTF-8", path.display()))?;
    JobHealthBook::decode(&text).map(Some)
}
pub fn save_job_health(dir: &Path, book: &JobHealthBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = job_health_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "job health {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".job_health.tmp-{}-{}",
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
    fn demo_audit_and_plan() {
        let book = JobHealthBook::demo();
        let findings = book.findings(21001).join("\n");
        assert!(
            findings.contains("latest-failed: job \"photos\""),
            "{findings}"
        );
        assert!(
            findings.contains("target-low: job \"photos\""),
            "{findings}"
        );
        assert!(
            findings.contains("verify-stale: job \"archive\""),
            "{findings}"
        );
        assert!(book.plan(21001).join("\n").contains("worst score first"));
        assert!(book
            .lines_as_of(21001, 50)
            .join("\n")
            .contains("model only"));
        let docs = &book.entries[0];
        assert!(docs.score(21001) > book.entries[1].score(21001));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(JobHealthBook::parse_spec("a|1|0|1|0|1|1|101").is_err());
        assert!(JobHealthBook::parse_spec("password=x|1|0|1|0|1|1|50").is_err());
        let mut book = JobHealthBook::demo();
        assert!(
            book.apply_record("DOCUMENTS|21001|0|1|0|1|1|50").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("outcome:nope:success:21001").is_err());
        assert!(
            book.apply_record("outcome:photos:success:20900").is_err(),
            "predates"
        );
        assert!(book.apply_record("outcome:photos:maybe:21001").is_err());
        let before = book.entries[1].score(21001);
        book.apply_record("outcome:photos:success:21001").unwrap();
        assert!(book.entries[1].score(21001) > before);
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = JobHealthBook::demo();
        assert_eq!(JobHealthBook::decode(&book.encode()).unwrap(), book);
        assert!(JobHealthBook::decode("nope\n").is_err());
        assert!(JobHealthBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-job_health-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_job_health(&dir).unwrap(), None);
        save_job_health(&dir, &book).unwrap();
        assert_eq!(load_job_health(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(job_health_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(job_health_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, job_health_path(&dir)).unwrap();
            assert!(load_job_health(&dir).is_err());
            assert!(save_job_health(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_never_succeeded_and_future_success_are_not_clean() {
        let book = JobHealthBook::parse_spec("new|0|0|0|0|0|0|90").unwrap();
        let f = book.findings(21_000).join("\n");
        assert!(!f.contains("audit clean"), "{f}");
        assert!(f.contains("never-succeeded"), "{f}");
        let book = JobHealthBook::parse_spec("fut|99999|0|5|0|0|0|90").unwrap();
        let f = book.findings(21_000).join("\n");
        assert!(f.contains("future"), "{f}");
        assert!(
            book.entries[0].score(21_000) < 85,
            "future success scored healthy"
        );
    }
    #[test]
    fn proof23_counts_without_outcome_day_refuse() {
        assert!(JobHealthEntry::parse_spec("a|0|0|5|0|0|0|90").is_err());
        assert!(JobHealthEntry::parse_spec("a|10|0|0|5|0|0|90").is_err());
    }
    #[test]
    fn proof23_outcome_at_count_cap_does_not_corrupt_book() {
        let mut book = JobHealthBook::parse_spec("a|10|0|10000|0|0|0|90").unwrap();
        assert!(book.apply_record("outcome:a:success:11").is_err());
        assert_eq!(
            book.entries[0].successes_30d, 10_000,
            "failed record mutated the book"
        );
        assert_eq!(book.entries[0].last_success_day, 10);
        assert!(book.validate().is_ok());
    }

    #[test]
    fn proof153_job_health_spec_exact_no_trim_repair() {
        for bad in [
            " documents|21000|0|1|0|1|1|50",
            "documents| 21000|0|1|0|1|1|50",
            "documents|21000|0|1|0|1|1|50 ",
        ] {
            assert!(JobHealthEntry::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(JobHealthBook::parse_spec("a|1|0|1|0|1|1|50;;b|1|0|1|0|1|1|50").is_err());
        assert!(JobHealthBook::parse_spec("a|1|0|1|0|1|1|50; b|1|0|1|0|1|1|50").is_err());
        let mut book = JobHealthBook::parse_spec("a|10|0|1|0|1|1|50").unwrap();
        assert!(book.apply_record(" outcome:a:success:11").is_err());
        assert!(book.apply_record("outcome: a:success:11").is_err());
        assert!(book.apply_record("outcome:a: success:11").is_err());
        assert!(book.apply_record("outcome:a:success: 11").is_err());
        assert!(JobHealthEntry::parse_spec("a|10|0|1|0|1|1|50").is_ok());
    }
}
