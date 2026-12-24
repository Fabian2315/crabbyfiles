//! Backup set export / import (Leap-38): portable JSON job
//! definitions with secrets excluded, strict import
//! validation and a conflict plan, shared by the Health
//! dialog section, the `--backup-set` CLI and the
//! `backup_set_export` / `backup_set_import` agent verbs.
//!
//! A set records job names, source labels, destination,
//! schedule label, retention label and exclusion count —
//! never credentials: any secret-like key or value in an
//! import refuses the whole import, and exporting a set
//! whose labels carry secret material refuses too.
//! Importing records the set in this book only; real
//! materialization into disabled jobs-file jobs lives in
//! [`crate::job_materialize`] (`--set-apply`). Persistence
//! is strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const BACKUP_SETS_FILE: &str = "backup-sets.txt";
pub const MAX_BACKUP_SETS_BYTES: usize = 256 * 1024;
pub const MAX_SETS: usize = 100;
pub const MAX_SET_JOBS: usize = 200;
pub const MAX_SOURCES: usize = 64;
pub const MAX_LABEL_CHARS: usize = 200;
pub const MAX_EXCLUSIONS: u64 = 10_000;
pub const SET_FORMAT: &str = "crabby-backup-set";
pub const SET_VERSION: u64 = 1;

fn secret_marker(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    [
        "password",
        "token",
        "secret",
        "api_key",
        "apikey",
        "private key",
        "credential",
    ]
    .into_iter()
    .find(|marker| lower.contains(marker))
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("backup set {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "backup set {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("backup set {what} holds control characters"));
    }
    if let Some(marker) = secret_marker(text) {
        if text.to_ascii_lowercase().contains(&format!("{marker}="))
            || text.to_ascii_lowercase().contains(&format!("{marker}:"))
            || marker == "private key"
        {
            return Err(format!(
                "backup set {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetJob {
    pub name: String,
    pub sources: Vec<String>,
    pub destination: String,
    pub schedule: String,
    pub retention: String,
    pub exclusions: u64,
}

impl SetJob {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.name, "job name")?;
        valid_label(&self.destination, "destination")?;
        valid_label(&self.schedule, "schedule")?;
        valid_label(&self.retention, "retention")?;
        if self.sources.is_empty() || self.sources.len() > MAX_SOURCES {
            return Err(format!(
                "backup set job {:?} names {} source(s); refusing (1..={MAX_SOURCES})",
                self.name,
                self.sources.len()
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for source in &self.sources {
            valid_label(source, "source")?;
            let key = source.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "backup set job {:?} repeats source {source:?}; refusing",
                    self.name
                ));
            }
            seen.push(key);
        }
        if self.exclusions > MAX_EXCLUSIONS {
            return Err(format!(
                "backup set job {:?} exclusion count {} over {MAX_EXCLUSIONS}; refusing",
                self.name, self.exclusions
            ));
        }
        Ok(())
    }

    pub fn line(&self) -> String {
        format!(
            "job {}: {} source(s) [{}] -> {}, schedule {}, retention {}, {} exclusion(s)",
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
    pub fn parse_spec(spec: &str) -> Result<SetJob, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "backup set job spec {spec:?} wants name|sources|destination|schedule|retention|exclusions"
            ));
        }
        // Exact grammar (proof153): no trim repair, and an
        // empty source segment poisons instead of being
        // filtered away.
        let job = SetJob {
            name: parts[0].to_string(),
            sources: parts[1].split(',').map(str::to_string).collect(),
            destination: parts[2].to_string(),
            schedule: parts[3].to_string(),
            retention: parts[4].to_string(),
            exclusions: crate::parse_canonical_u64(parts[5])
                .ok_or_else(|| format!("backup set job spec {spec:?} has a bad exclusion count"))?,
        };
        job.validate()?;
        Ok(job)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSet {
    pub name: String,
    pub jobs: Vec<SetJob>,
}

impl BackupSet {
    pub fn validate(&self) -> Result<(), String> {
        valid_label(&self.name, "set name")?;
        if self.jobs.is_empty() || self.jobs.len() > MAX_SET_JOBS {
            return Err(format!(
                "backup set {:?} holds {} job(s); refusing (1..={MAX_SET_JOBS})",
                self.name,
                self.jobs.len()
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for job in &self.jobs {
            job.validate()?;
            let key = job.name.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "backup set {:?} repeats job {:?}; refusing",
                    self.name, job.name
                ));
            }
            seen.push(key);
        }
        Ok(())
    }

    /// Spec: `set name;job spec;job spec` (job specs as in
    /// [`SetJob::parse_spec`]; ';' separates jobs so source
    /// labels may keep their leading `~/`).
    pub fn parse_spec(spec: &str) -> Result<BackupSet, String> {
        let mut parts = spec.split(';');
        let name = parts
            .next()
            .ok_or_else(|| format!("backup set spec {spec:?} is empty"))?
            .to_string();
        let mut jobs = Vec::new();
        for part in parts {
            jobs.push(SetJob::parse_spec(part)?);
        }
        let set = BackupSet { name, jobs };
        set.validate()?;
        Ok(set)
    }

    pub fn line(&self) -> String {
        format!(
            "backup set {}: {} job(s) [{}]",
            self.name,
            self.jobs.len(),
            self.jobs
                .iter()
                .map(|j| j.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }

    /// Portable JSON export. Secrets are excluded by
    /// construction (no credential field exists) and a set
    /// whose labels carry secret material refuses to export.
    pub fn export_json(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"format\": {},\n", json_str(SET_FORMAT)));
        out.push_str(&format!("  \"version\": {SET_VERSION},\n"));
        out.push_str(&format!("  \"name\": {},\n", json_str(&self.name)));
        out.push_str("  \"jobs\": [\n");
        for (i, job) in self.jobs.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"name\": {},\n", json_str(&job.name)));
            out.push_str("      \"sources\": [");
            out.push_str(
                &job.sources
                    .iter()
                    .map(|s| json_str(s))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            out.push_str("],\n");
            out.push_str(&format!(
                "      \"destination\": {},\n",
                json_str(&job.destination)
            ));
            out.push_str(&format!(
                "      \"schedule\": {},\n",
                json_str(&job.schedule)
            ));
            out.push_str(&format!(
                "      \"retention\": {},\n",
                json_str(&job.retention)
            ));
            out.push_str(&format!("      \"exclusions\": {}\n", job.exclusions));
            out.push_str(if i + 1 == self.jobs.len() {
                "    }\n"
            } else {
                "    },\n"
            });
        }
        out.push_str("  ]\n}\n");
        Ok(out)
    }

    /// Strict import of the portable JSON form. Unknown or
    /// secret-like keys, wrong format/version, duplicates
    /// and out-of-bounds values refuse the whole import;
    /// nothing is partially recorded.
    pub fn import_json(text: &str) -> Result<BackupSet, String> {
        if text.len() > MAX_BACKUP_SETS_BYTES {
            return Err("backup set import is too large; refusing".into());
        }
        let value = Json::parse(text)?;
        let object = value
            .as_object()
            .ok_or("backup set import wants a JSON object")?;
        for (key, _) in object {
            if let Some(marker) = secret_marker(key) {
                return Err(format!(
                    "backup set import carries a {marker} field {key:?}; secrets are excluded, refusing the whole import"
                ));
            }
            if !matches!(key.as_str(), "format" | "version" | "name" | "jobs") {
                return Err(format!(
                    "backup set import has unknown field {key:?}; refusing"
                ));
            }
        }
        let format = get_str(object, "format")?;
        if format != SET_FORMAT {
            return Err(format!(
                "backup set import format {format:?} is not {SET_FORMAT:?}; refusing"
            ));
        }
        let version = get_u64(object, "version")?;
        if version != SET_VERSION {
            return Err(format!(
                "backup set import version {version} is not {SET_VERSION}; refusing"
            ));
        }
        let name = get_str(object, "name")?.to_string();
        let jobs_value = get(object, "jobs")?
            .as_array()
            .ok_or("backup set import jobs wants an array")?;
        let mut jobs = Vec::new();
        for job_value in jobs_value {
            let job_object = job_value
                .as_object()
                .ok_or("backup set import job wants an object")?;
            for (key, _) in job_object {
                if let Some(marker) = secret_marker(key) {
                    return Err(format!(
                        "backup set import job carries a {marker} field {key:?}; secrets are excluded, refusing the whole import"
                    ));
                }
                if !matches!(
                    key.as_str(),
                    "name" | "sources" | "destination" | "schedule" | "retention" | "exclusions"
                ) {
                    return Err(format!(
                        "backup set import job has unknown field {key:?}; refusing"
                    ));
                }
            }
            let sources = get(job_object, "sources")?
                .as_array()
                .ok_or("backup set import sources wants an array")?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| "backup set import source wants a string".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            jobs.push(SetJob {
                name: get_str(job_object, "name")?.to_string(),
                sources,
                destination: get_str(job_object, "destination")?.to_string(),
                schedule: get_str(job_object, "schedule")?.to_string(),
                retention: get_str(job_object, "retention")?.to_string(),
                exclusions: get_u64(job_object, "exclusions")?,
            });
        }
        let set = BackupSet { name, jobs };
        set.validate()?;
        Ok(set)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictStrategy {
    Refuse,
    SkipExisting,
    RenameImported,
}

impl ConflictStrategy {
    pub fn token(&self) -> &'static str {
        match self {
            ConflictStrategy::Refuse => "refuse",
            ConflictStrategy::SkipExisting => "skip",
            ConflictStrategy::RenameImported => "rename",
        }
    }
    pub fn parse(text: &str) -> Result<ConflictStrategy, String> {
        match text {
            "refuse" => Ok(ConflictStrategy::Refuse),
            "skip" => Ok(ConflictStrategy::SkipExisting),
            "rename" => Ok(ConflictStrategy::RenameImported),
            _ => Err(format!(
                "unknown backup set conflict strategy {text:?} (refuse|skip|rename)"
            )),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupSets {
    pub sets: Vec<BackupSet>,
}

impl BackupSets {
    pub fn record(&mut self, set: BackupSet) -> Result<String, String> {
        set.validate()?;
        if self
            .sets
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(&set.name))
        {
            return Err(format!(
                "backup sets already record {:?}; refusing a duplicate",
                set.name
            ));
        }
        if self.sets.len() >= MAX_SETS {
            return Err(format!(
                "backup sets already record {MAX_SETS} sets; refusing"
            ));
        }
        let line = set.line();
        self.sets.push(set);
        Ok(line)
    }

    pub fn get(&self, name: &str) -> Option<&BackupSet> {
        self.sets.iter().find(|s| s.name == name)
    }

    fn job_name_taken(&self, name: &str) -> bool {
        self.sets
            .iter()
            .flat_map(|s| &s.jobs)
            .any(|j| j.name.eq_ignore_ascii_case(name))
    }

    /// Resolve an import against recorded sets/jobs under a
    /// conflict strategy. Returns the exact set that would
    /// be recorded plus plan lines; planning mutates nothing.
    pub fn import_plan(
        &self,
        set: &BackupSet,
        strategy: ConflictStrategy,
    ) -> Result<(BackupSet, Vec<String>), String> {
        set.validate()?;
        let mut lines = vec![format!(
            "Import plan: {} under conflict strategy {}",
            set.line(),
            strategy.token()
        )];
        let mut resolved = set.clone();
        if self
            .sets
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(&resolved.name))
        {
            match strategy {
                ConflictStrategy::Refuse => {
                    return Err(format!(
                        "backup sets already record {:?}; refusing the import (choose skip or rename)",
                        resolved.name
                    ));
                }
                ConflictStrategy::SkipExisting => {
                    lines.push(format!(
                        "Set {:?} already recorded; import would record nothing.",
                        resolved.name
                    ));
                    resolved.jobs.clear();
                    return Ok((resolved, lines));
                }
                ConflictStrategy::RenameImported => {
                    let renamed = format!("{} (imported)", resolved.name);
                    valid_label(&renamed, "set name")?;
                    if self
                        .sets
                        .iter()
                        .any(|s| s.name.eq_ignore_ascii_case(&renamed))
                    {
                        return Err(format!(
                            "backup sets already record {renamed:?} too; refusing the import"
                        ));
                    }
                    lines.push(format!(
                        "Set name {:?} already recorded; import would record it as {renamed:?}.",
                        resolved.name
                    ));
                    resolved.name = renamed;
                }
            }
        }
        let mut kept: Vec<SetJob> = Vec::new();
        for job in resolved.jobs.iter() {
            if self.job_name_taken(&job.name) {
                match strategy {
                    ConflictStrategy::Refuse => {
                        return Err(format!(
                            "a recorded set already holds job {:?}; refusing the import (choose skip or rename)",
                            job.name
                        ));
                    }
                    ConflictStrategy::SkipExisting => {
                        lines.push(format!(
                            "Job {:?} already recorded; import would skip it.",
                            job.name
                        ));
                        continue;
                    }
                    ConflictStrategy::RenameImported => {
                        let mut renamed = job.clone();
                        renamed.name = format!("{} (imported)", job.name);
                        renamed.validate()?;
                        if self.job_name_taken(&renamed.name)
                            || kept
                                .iter()
                                .any(|j: &SetJob| j.name.eq_ignore_ascii_case(&renamed.name))
                        {
                            return Err(format!(
                                "job {:?} is recorded too; refusing the import",
                                renamed.name
                            ));
                        }
                        lines.push(format!(
                            "Job {:?} already recorded; import would record it as {:?}.",
                            job.name, renamed.name
                        ));
                        kept.push(renamed);
                        continue;
                    }
                }
            }
            kept.push(job.clone());
        }
        resolved.jobs = kept;
        if resolved.jobs.is_empty() {
            lines.push("Import would record no jobs; nothing would be recorded.".into());
        } else {
            for job in &resolved.jobs {
                lines.push(format!("Would record {}", job.line()));
            }
        }
        lines.push(
            "Plan only: importing records the set in this book; no job is created, no jobs file is written and no backup runs."
                .into(),
        );
        Ok((resolved, lines))
    }

    pub fn apply_import(
        &mut self,
        set: &BackupSet,
        strategy: ConflictStrategy,
    ) -> Result<Vec<String>, String> {
        let (resolved, mut lines) = self.import_plan(set, strategy)?;
        if resolved.jobs.is_empty() {
            lines.push("Recorded nothing.".into());
            return Ok(lines);
        }
        let line = self.record(resolved)?;
        lines.push(format!("Recorded {line}"));
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "backup sets: {} set(s), {} job definition(s)",
            self.sets.len(),
            self.sets.iter().map(|s| s.jobs.len()).sum::<usize>()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.sets.is_empty() {
            lines.push("No backup sets recorded yet.".into());
        }
        for set in self.sets.iter().take(max) {
            lines.push(set.line());
            for job in &set.jobs {
                lines.push(format!("  {}", job.line()));
            }
        }
        lines.push(
            "Portable definitions only: secrets are excluded; importing records the set, --set-apply materializes disabled jobs into the jobs file, and no backup runs."
                .into(),
        );
        lines
    }

    pub fn demo() -> BackupSets {
        let mut book = BackupSets::default();
        let _ = book.record(BackupSet {
            name: "Home machines".into(),
            jobs: vec![
                SetJob {
                    name: "Documents nightly".into(),
                    sources: vec!["~/Documents".into(), "~/Desktop".into()],
                    destination: "/media/backup/crabby".into(),
                    schedule: "daily 02:00".into(),
                    retention: "keep 7/30".into(),
                    exclusions: 12,
                },
                SetJob {
                    name: "Photos weekly".into(),
                    sources: vec!["~/Pictures".into()],
                    destination: "/media/backup/photos".into(),
                    schedule: "weekly 0 03:00".into(),
                    retention: "keep 4/365".into(),
                    exclusions: 3,
                },
            ],
        });
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-sets v1\n");
        for set in &self.sets {
            out.push_str(&format!("set: {}\n", esc(&set.name)));
            for job in &set.jobs {
                out.push_str(&format!(
                    "job: {}|{}|{}|{}|{}|{}\n",
                    esc(&job.name),
                    job.sources
                        .iter()
                        .map(|s| esc(s))
                        .collect::<Vec<_>>()
                        .join(","),
                    esc(&job.destination),
                    esc(&job.schedule),
                    esc(&job.retention),
                    job.exclusions
                ));
            }
        }
        out
    }

    pub fn decode(text: &str) -> Result<BackupSets, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-sets v1") {
            return Err("backup sets file has an unknown header".into());
        }
        let mut book = BackupSets::default();
        let mut current: Option<BackupSet> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("set: ") {
                if let Some(set) = current.take() {
                    book.record(set)?;
                }
                current = Some(BackupSet {
                    name: unesc(rest)?,
                    jobs: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("job: ") {
                let set = current
                    .as_mut()
                    .ok_or("backup sets file has a job before any set")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 6 {
                    return Err(format!("backup set job record {line:?} is malformed"));
                }
                set.jobs.push(SetJob {
                    name: unesc(parts[0])?,
                    sources: parts[1]
                        .split(',')
                        .map(unesc)
                        .collect::<Result<Vec<_>, _>>()?,
                    destination: unesc(parts[2])?,
                    schedule: unesc(parts[3])?,
                    retention: unesc(parts[4])?,
                    exclusions: crate::parse_canonical(parts[5])
                        .ok_or_else(|| format!("backup set job record {line:?} has a bad count"))?,
                });
            } else {
                return Err(format!("backup sets file has an unknown record {line:?}"));
            }
        }
        if let Some(set) = current.take() {
            book.record(set)?;
        }
        Ok(book)
    }
}

fn json_str(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Minimal strict JSON reader for the portable set form:
/// objects, arrays, strings and unsigned integers only.
/// Anything else (floats, booleans, null, trailing data,
/// duplicate keys) refuses rather than being coerced.
#[derive(Debug, PartialEq)]
enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    Str(String),
    UInt(u64),
}

impl Json {
    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(entries) => Some(entries),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(text) => Some(text),
            _ => None,
        }
    }

    fn parse(text: &str) -> Result<Json, String> {
        let chars: Vec<char> = text.chars().collect();
        let mut pos = 0usize;
        let value = Json::value(&chars, &mut pos, 0)?;
        Json::skip_ws(&chars, &mut pos);
        if pos != chars.len() {
            return Err("backup set import has trailing data after the JSON value".into());
        }
        Ok(value)
    }

    fn skip_ws(chars: &[char], pos: &mut usize) {
        while *pos < chars.len() && chars[*pos].is_whitespace() {
            *pos += 1;
        }
    }

    fn value(chars: &[char], pos: &mut usize, depth: usize) -> Result<Json, String> {
        if depth > 16 {
            return Err("backup set import JSON nests too deeply; refusing".into());
        }
        Json::skip_ws(chars, pos);
        match chars.get(*pos) {
            Some('{') => {
                *pos += 1;
                let mut entries: Vec<(String, Json)> = Vec::new();
                Json::skip_ws(chars, pos);
                if chars.get(*pos) == Some(&'}') {
                    *pos += 1;
                    return Ok(Json::Object(entries));
                }
                loop {
                    Json::skip_ws(chars, pos);
                    let key = match Json::value(chars, pos, depth + 1)? {
                        Json::Str(key) => key,
                        _ => return Err("backup set import object key wants a string".into()),
                    };
                    if entries.iter().any(|(k, _)| k == &key) {
                        return Err(format!("backup set import repeats field {key:?}; refusing"));
                    }
                    Json::skip_ws(chars, pos);
                    if chars.get(*pos) != Some(&':') {
                        return Err("backup set import object wants ':' after a key".into());
                    }
                    *pos += 1;
                    let value = Json::value(chars, pos, depth + 1)?;
                    entries.push((key, value));
                    Json::skip_ws(chars, pos);
                    match chars.get(*pos) {
                        Some(',') => *pos += 1,
                        Some('}') => {
                            *pos += 1;
                            return Ok(Json::Object(entries));
                        }
                        _ => return Err("backup set import object wants ',' or '}'".into()),
                    }
                }
            }
            Some('[') => {
                *pos += 1;
                let mut items = Vec::new();
                Json::skip_ws(chars, pos);
                if chars.get(*pos) == Some(&']') {
                    *pos += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(Json::value(chars, pos, depth + 1)?);
                    if items.len() > MAX_SET_JOBS.max(MAX_SOURCES) {
                        return Err("backup set import array is too large; refusing".into());
                    }
                    Json::skip_ws(chars, pos);
                    match chars.get(*pos) {
                        Some(',') => *pos += 1,
                        Some(']') => {
                            *pos += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err("backup set import array wants ',' or ']'".into()),
                    }
                }
            }
            Some('"') => {
                *pos += 1;
                let mut out = String::new();
                loop {
                    match chars.get(*pos) {
                        None => return Err("backup set import string is unterminated".into()),
                        Some('"') => {
                            *pos += 1;
                            return Ok(Json::Str(out));
                        }
                        Some('\\') => {
                            *pos += 1;
                            match chars.get(*pos) {
                                Some('"') => out.push('"'),
                                Some('\\') => out.push('\\'),
                                Some('/') => out.push('/'),
                                Some('n') => out.push('\n'),
                                Some('r') => out.push('\r'),
                                Some('t') => out.push('\t'),
                                Some('b') => out.push('\u{0008}'),
                                Some('f') => out.push('\u{000c}'),
                                Some('u') => {
                                    let hex: String = chars.iter().skip(*pos + 1).take(4).collect();
                                    // Hex digits only: from_str_radix
                                    // accepts a leading `+`, a spelling
                                    // JSON never emits (proof100).
                                    if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                                    {
                                        return Err(
                                            "backup set import has a bad unicode escape".into()
                                        );
                                    }
                                    let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                        "backup set import has a bad unicode escape".to_string()
                                    })?;
                                    out.push(char::from_u32(code).ok_or(
                                        "backup set import unicode escape is not a character",
                                    )?);
                                    *pos += 4;
                                }
                                _ => return Err("backup set import string has a bad escape".into()),
                            }
                            *pos += 1;
                        }
                        Some(c) if (*c as u32) < 0x20 => {
                            return Err("backup set import string holds a control character".into())
                        }
                        Some(c) => {
                            out.push(*c);
                            *pos += 1;
                        }
                    }
                }
            }
            Some(c) if c.is_ascii_digit() => {
                let start = *pos;
                while *pos < chars.len() && chars[*pos].is_ascii_digit() {
                    *pos += 1;
                }
                if matches!(chars.get(*pos), Some('.' | 'e' | 'E' | '-' | '+')) {
                    return Err("backup set import numbers want unsigned integers; refusing".into());
                }
                let text: String = chars[start..*pos].iter().collect();
                // Canonical only (proof98): leading zeros are
                // neither JSON nor an exporter spelling.
                crate::parse_canonical_u64(&text)
                    .map(Json::UInt)
                    .ok_or_else(|| {
                        "backup set import number is not canonical or is too large; refusing"
                            .to_string()
                    })
            }
            _ => Err(
                "backup set import JSON wants objects, arrays, strings and unsigned integers only"
                    .into(),
            ),
        }
    }
}

fn get<'a>(object: &'a [(String, Json)], key: &str) -> Result<&'a Json, String> {
    object
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| format!("backup set import is missing field {key:?}; refusing"))
}

fn get_str<'a>(object: &'a [(String, Json)], key: &str) -> Result<&'a str, String> {
    get(object, key)?
        .as_str()
        .ok_or_else(|| format!("backup set import field {key:?} wants a string"))
}

fn get_u64(object: &[(String, Json)], key: &str) -> Result<u64, String> {
    match get(object, key)? {
        Json::UInt(value) => Ok(*value),
        _ => Err(format!(
            "backup set import field {key:?} wants an unsigned integer"
        )),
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
            .ok_or_else(|| "bad escape at end of backup_set file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => return Err(format!("non-canonical escape {code:?} in backup_set file")),
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn backup_sets_path(dir: &Path) -> PathBuf {
    dir.join(BACKUP_SETS_FILE)
}

pub fn load_backup_sets(dir: &Path) -> Result<Option<BackupSets>, String> {
    let path = backup_sets_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "backup sets {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BACKUP_SETS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BACKUP_SETS_BYTES {
        return Err(format!("backup sets file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("backup sets file {} is not UTF-8", path.display()))?;
    BackupSets::decode(&text).map(Some)
}

pub fn save_backup_sets(dir: &Path, book: &BackupSets) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = backup_sets_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "backup sets {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".backup-sets.tmp-{}-{}",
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
    fn export_import_round_trip_and_conflict_plans() {
        let book = BackupSets::demo();
        let set = book.get("Home machines").unwrap();
        let json = set.export_json().unwrap();
        assert!(json.contains("\"format\": \"crabby-backup-set\""), "{json}");
        assert_eq!(BackupSet::import_json(&json).unwrap(), *set);
        // Refuse strategy names the exact conflict.
        assert!(book
            .import_plan(set, ConflictStrategy::Refuse)
            .unwrap_err()
            .contains("Home machines"));
        // Skip records nothing; rename records renamed set+jobs.
        let mut skipped = book.clone();
        let lines = skipped
            .apply_import(set, ConflictStrategy::SkipExisting)
            .unwrap()
            .join("\n");
        assert!(lines.contains("Recorded nothing"), "{lines}");
        assert_eq!(skipped.sets.len(), 1);
        let mut renamed = book.clone();
        let lines = renamed
            .apply_import(set, ConflictStrategy::RenameImported)
            .unwrap()
            .join("\n");
        assert!(lines.contains("Home machines (imported)"), "{lines}");
        assert!(renamed.get("Home machines (imported)").is_some());
    }

    #[test]
    fn secrets_unknown_fields_and_bad_json_refuse() {
        let json = BackupSets::demo()
            .get("Home machines")
            .unwrap()
            .export_json()
            .unwrap();
        let with_secret = json.replace(
            "\"exclusions\": 12",
            "\"exclusions\": 12, \"password\": \"hunter2\"",
        );
        assert!(BackupSet::import_json(&with_secret).is_err());
        let unknown = json.replace("\"version\": 1", "\"version\": 1, \"owner\": \"x\"");
        assert!(BackupSet::import_json(&unknown).is_err());
        assert!(BackupSet::import_json(&json.replace("\"version\": 1", "\"version\": 2")).is_err());
        assert!(BackupSet::import_json("{\"format\": true}").is_err());
        assert!(BackupSet::import_json(&format!("{json} junk")).is_err());
        assert!(BackupSet::parse_spec("S;J|~/Documents|/media/x?token=<redacted>").is_err());
    }

    #[test]
    fn parse_spec_round_trip() {
        let set = BackupSet::parse_spec(
            "Mine;Docs|~/Documents,~/Desktop|/media/b|daily 02:00|gfs 7d|4;Photos|~/Pictures|/media/p|weekly|gfs|0",
        )
        .unwrap();
        assert_eq!(set.jobs.len(), 2);
        assert_eq!(set.jobs[0].sources.len(), 2);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = BackupSets::demo();
        assert_eq!(BackupSets::decode(&book.encode()).unwrap(), book);
        assert!(BackupSets::decode("nope\n").is_err());
        assert!(BackupSets::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-backup-sets-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_backup_sets(&dir).unwrap(), None);
        save_backup_sets(&dir, &book).unwrap();
        assert_eq!(load_backup_sets(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(backup_sets_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(backup_sets_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, backup_sets_path(&dir)).unwrap();
            assert!(load_backup_sets(&dir).is_err());
            assert!(save_backup_sets(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_backup_set_spec_exact_no_trim_repair() {
        for bad in [
            " Docs|~/Documents|/media/x|daily 02:00|keep 7|2",
            "Docs| ~/Documents|/media/x|daily 02:00|keep 7|2",
            "Docs|~/Documents,,~/Desktop|/media/x|daily 02:00|keep 7|2",
            "Docs|~/Documents|/media/x|daily 02:00|keep 7| 2",
            "Docs|~/Documents|/media/x|daily 02:00|keep 7|2 ",
        ] {
            assert!(SetJob::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(
            BackupSet::parse_spec(" Home;Docs|~/Documents|/media/x|daily 02:00|keep 7|2").is_err()
        );
        assert!(
            BackupSet::parse_spec("Home; Docs|~/Documents|/media/x|daily 02:00|keep 7|2").is_err()
        );
        assert!(SetJob::parse_spec("Docs|~/Documents|/media/x|daily 02:00|keep 7|2").is_ok());
    }
}
