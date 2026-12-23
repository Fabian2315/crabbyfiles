//! Job cloning / templates (Leap-37): reusable backup job
//! templates plus clone and instantiate plans, shared by
//! the Health dialog section, the `--job-templates` CLI and
//! the `job_templates_list` / `job_template_clone` agent
//! verbs.
//!
//! A template records name, source labels, destination
//! pattern, schedule label, retention label and exclusion
//! count. Cloning records a template from stated job facts;
//! instantiating produces an approver plan naming the exact
//! new job — the plan itself creates nothing; real
//! materialization into a disabled jobs-file job lives in
//! [`crate::job_materialize`] (`--template-instantiate-apply`). Secret-like labels (password/token/key material)
//! are refused so credentials are never stored. Persistence
//! is strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const JOB_TEMPLATES_FILE: &str = "job-templates.txt";
pub const MAX_JOB_TEMPLATES_BYTES: usize = 256 * 1024;
pub const MAX_TEMPLATES: usize = 200;
pub const MAX_SOURCES: usize = 64;
pub const MAX_LABEL_CHARS: usize = 200;
pub const MAX_EXCLUSIONS: u64 = 10_000;

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("job template {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "job template {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("job template {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "job template {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTemplate {
    pub name: String,
    pub sources: Vec<String>,
    pub destination: String,
    pub schedule: String,
    pub retention: String,
    pub exclusions: u64,
}

impl JobTemplate {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.name, "name")?;
        valid_label(&self.destination, "destination")?;
        valid_label(&self.schedule, "schedule")?;
        valid_label(&self.retention, "retention")?;
        if self.sources.is_empty() {
            return Err(format!(
                "job template {:?} names no sources; refusing",
                self.name
            ));
        }
        if self.sources.len() > MAX_SOURCES {
            return Err(format!(
                "job template {:?} names over {MAX_SOURCES} sources; refusing",
                self.name
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for source in &self.sources {
            valid_label(source, "source")?;
            let key = source.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "job template {:?} repeats source {source:?}; refusing",
                    self.name
                ));
            }
            seen.push(key);
        }
        if self.exclusions > MAX_EXCLUSIONS {
            return Err(format!(
                "job template {:?} exclusion count {} over {MAX_EXCLUSIONS}; refusing",
                self.name, self.exclusions
            ));
        }
        Ok(())
    }

    pub fn line(&self) -> String {
        format!(
            "template {}: {} source(s) [{}] -> {}, schedule {}, retention {}, {} exclusion(s)",
            self.name,
            self.sources.len(),
            self.sources.join(", "),
            self.destination,
            self.schedule,
            self.retention,
            self.exclusions
        )
    }

    /// Spec: `name|source,source|destination|schedule|retention|exclusions`.
    pub fn parse_spec(spec: &str) -> Result<JobTemplate, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "job template spec {spec:?} wants name|sources|destination|schedule|retention|exclusions"
            ));
        }
        // Exact grammar (proof153): no trim repair, empty
        // source segments poison.
        let template = JobTemplate {
            name: parts[0].to_string(),
            sources: parts[1].split(',').map(str::to_string).collect(),
            destination: parts[2].to_string(),
            schedule: parts[3].to_string(),
            retention: parts[4].to_string(),
            exclusions: crate::parse_canonical_u64(parts[5])
                .ok_or_else(|| format!("job template spec {spec:?} has a bad exclusion count"))?,
        };
        template.validate()?;
        Ok(template)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobTemplates {
    pub templates: Vec<JobTemplate>,
}

impl JobTemplates {
    pub fn record(&mut self, template: JobTemplate) -> Result<String, String> {
        template.validate()?;
        if self
            .templates
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(&template.name))
        {
            return Err(format!(
                "job templates already record {:?}; refusing a duplicate (clone under a new name)",
                template.name
            ));
        }
        if self.templates.len() >= MAX_TEMPLATES {
            return Err(format!(
                "job templates already record {MAX_TEMPLATES} templates; refusing"
            ));
        }
        let line = template.line();
        self.templates.push(template);
        Ok(line)
    }

    pub fn get(&self, name: &str) -> Option<&JobTemplate> {
        self.templates.iter().find(|t| t.name == name)
    }

    /// Clone plan: exact template that would be recorded
    /// from the stated job facts. Planning mutates nothing.
    pub fn clone_plan(&self, template: &JobTemplate) -> Result<Vec<String>, String> {
        template.validate()?;
        if self
            .templates
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(&template.name))
        {
            return Err(format!(
                "job templates already record {:?}; refusing a duplicate (clone under a new name)",
                template.name
            ));
        }
        Ok(vec![
            format!("Clone plan: record {}", template.line()),
            "Applying records the template only; no job is created, no jobs file is written and no backup runs.".into(),
        ])
    }

    pub fn apply_clone(&mut self, template: JobTemplate) -> Result<Vec<String>, String> {
        let mut lines = self.clone_plan(&template)?;
        let line = self.record(template)?;
        lines.push(format!("Recorded {line}"));
        Ok(lines)
    }

    /// Instantiate plan naming the exact new job that would
    /// be created from a template. Plan only: creation stays
    /// in the editor / jobs file, so nothing is written.
    pub fn instantiate_plan(
        &self,
        template_name: &str,
        new_job_name: &str,
    ) -> Result<Vec<String>, String> {
        valid_label(new_job_name, "new job name")?;
        let template = self.get(template_name).ok_or_else(|| {
            format!("no job template {template_name:?} recorded; refusing to instantiate")
        })?;
        if new_job_name.eq_ignore_ascii_case(&template.name) {
            return Err(format!(
                "new job name {new_job_name:?} repeats the template name; refusing"
            ));
        }
        Ok(vec![
            format!(
                "Instantiate plan: create job {new_job_name:?} from template {:?}",
                template.name
            ),
            format!("Sources: {}", template.sources.join(", ")),
            format!("Destination: {}", template.destination),
            format!(
                "Schedule: {}; retention: {}; exclusions: {}",
                template.schedule, template.retention, template.exclusions
            ),
            "Plan only: no job is created by this plan; materialize it disabled into the jobs file with --template-instantiate-apply <template>=<job> --jobs <path>, or create the job in the editor with these exact values. No backup runs either way.".into(),
        ])
    }

    pub fn summary(&self) -> String {
        format!("job templates: {} template(s)", self.templates.len())
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.templates.is_empty() {
            lines.push("No job templates recorded yet.".into());
        }
        for template in self.templates.iter().take(max) {
            lines.push(template.line());
        }
        lines.push(
            "Templates: --template-instantiate prints a plan; --template-instantiate-apply materializes a disabled job into the jobs file. No backup runs from a template."
                .into(),
        );
        lines
    }

    pub fn demo() -> JobTemplates {
        let mut book = JobTemplates::default();
        let _ = book.record(JobTemplate {
            name: "Documents nightly".into(),
            sources: vec!["~/Documents".into(), "~/Desktop".into()],
            destination: "/media/backup/crabby".into(),
            schedule: "daily 02:00".into(),
            retention: "keep 7/30".into(),
            exclusions: 12,
        });
        let _ = book.record(JobTemplate {
            name: "Photos weekly".into(),
            sources: vec!["~/Pictures".into()],
            destination: "/media/backup/photos".into(),
            schedule: "weekly 0 03:00".into(),
            retention: "keep 4/365".into(),
            exclusions: 3,
        });
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-job-templates v1\n");
        for t in &self.templates {
            out.push_str(&format!(
                "template: {}|{}|{}|{}|{}|{}\n",
                esc(&t.name),
                t.sources
                    .iter()
                    .map(|s| esc(s))
                    .collect::<Vec<_>>()
                    .join(","),
                esc(&t.destination),
                esc(&t.schedule),
                esc(&t.retention),
                t.exclusions
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<JobTemplates, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-job-templates v1") {
            return Err("job templates file has an unknown header".into());
        }
        let mut book = JobTemplates::default();
        for line in lines {
            let Some(rest) = line.strip_prefix("template: ") else {
                return Err(format!("job templates file has an unknown record {line:?}"));
            };
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 6 {
                return Err(format!("job template record {line:?} is malformed"));
            }
            book.record(JobTemplate {
                name: unesc(parts[0])?,
                sources: parts[1]
                    .split(',')
                    .map(unesc)
                    .collect::<Result<Vec<_>, _>>()?,
                destination: unesc(parts[2])?,
                schedule: unesc(parts[3])?,
                retention: unesc(parts[4])?,
                exclusions: crate::parse_canonical(parts[5])
                    .ok_or_else(|| format!("job template record {line:?} has a bad count"))?,
            })?;
        }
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
            .ok_or_else(|| "bad escape at end of job_templates file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in job_templates file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn job_templates_path(dir: &Path) -> PathBuf {
    dir.join(JOB_TEMPLATES_FILE)
}

pub fn load_job_templates(dir: &Path) -> Result<Option<JobTemplates>, String> {
    let path = job_templates_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "job templates {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_JOB_TEMPLATES_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_JOB_TEMPLATES_BYTES {
        return Err(format!(
            "job templates file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("job templates file {} is not UTF-8", path.display()))?;
    JobTemplates::decode(&text).map(Some)
}

pub fn save_job_templates(dir: &Path, book: &JobTemplates) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = job_templates_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "job templates {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".job-templates.tmp-{}-{}",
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
    fn clone_and_instantiate_plans_name_exact_targets() {
        let book = JobTemplates::demo();
        let text = book.lines(10).join("\n");
        assert!(text.contains("Documents nightly"), "{text}");
        assert!(text.contains("--template-instantiate-apply"), "{text}");
        let plan = book
            .instantiate_plan("Documents nightly", "Documents copy")
            .unwrap()
            .join("\n");
        assert!(plan.contains("\"Documents copy\""), "{plan}");
        assert!(plan.contains("/media/backup/crabby"), "{plan}");
        assert!(plan.contains("Plan only"), "{plan}");
    }

    #[test]
    fn duplicates_bounds_and_secrets_refuse() {
        let mut book = JobTemplates::demo();
        let dup =
            JobTemplate::parse_spec("documents nightly|~/Documents|/media/x|daily 02:00|gfs|0")
                .unwrap();
        assert!(book.apply_clone(dup).is_err());
        assert!(book.instantiate_plan("Nope", "New job").is_err());
        assert!(book
            .instantiate_plan("Documents nightly", "Documents nightly")
            .is_err());
        assert!(JobTemplate::parse_spec("T||/media/x|daily|gfs|0").is_err());
        assert!(JobTemplate::parse_spec("T|~/Documents|/media/x?token=abc|daily|gfs|0").is_err());
        assert!(JobTemplate::parse_spec("T|~/Documents,~/documents|/media/x|daily|gfs|0").is_err());
    }

    #[test]
    fn parse_spec_round_trip() {
        let template =
            JobTemplate::parse_spec("Docs|~/Documents,~/Desktop|/media/b|daily 02:00|gfs 7d|4")
                .unwrap();
        assert_eq!(template.sources.len(), 2);
        assert_eq!(template.exclusions, 4);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = JobTemplates::demo();
        assert_eq!(JobTemplates::decode(&book.encode()).unwrap(), book);
        assert!(JobTemplates::decode("nope\n").is_err());
        assert!(JobTemplates::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-backup-templates-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_job_templates(&dir).unwrap(), None);
        save_job_templates(&dir, &book).unwrap();
        assert_eq!(load_job_templates(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(job_templates_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(job_templates_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, job_templates_path(&dir)).unwrap();
            assert!(load_job_templates(&dir).is_err());
            assert!(save_job_templates(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_job_template_spec_exact_no_trim_repair() {
        for bad in [
            " Docs|~/Documents|/media/x|daily 02:00|keep 7|2",
            "Docs| ~/Documents|/media/x|daily 02:00|keep 7|2",
            "Docs|~/Documents,,~/Desktop|/media/x|daily 02:00|keep 7|2",
            "Docs|~/Documents|/media/x|daily 02:00|keep 7| 2",
        ] {
            assert!(JobTemplate::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(JobTemplate::parse_spec("Docs|~/Documents|/media/x|daily 02:00|keep 7|2").is_ok());
    }
}
