//! Install crash-recovery journal.
//!
//! The sealed [`InstallManifest`] says what an install was
//! approved to do; this journal records how far it actually
//! got, so a later boot (or a restarted installer) can decide
//! whether the install never started, can resume, already
//! finished, or must stop for a human. The decision is
//! [`classify`], and its contract is to never guess: a job
//! that was interrupted mid-flight is only resumed when its
//! module is known to tolerate re-running, identity facts
//! that do not match the sealed manifest refuse outright,
//! and anything inconsistent is manual intervention, not a
//! best-effort resume.
//!
//! The on-disk form is a strict canonical text format
//! (`crabby-install-journal v1` header, fixed key order, one
//! `job=` line per job, exactly one trailing newline).
//! [`InstallJournal::parse`] refuses unknown or duplicate
//! keys, malformed digests/modules/codes and control
//! characters rather than repairing them. [`InstallJournal::save`]
//! writes atomically (same-directory temp file, mode 0600,
//! rename) and refuses symlinked parents or targets, matching
//! the crate's other guarded stores; [`InstallJournal::load`]
//! is a bounded regular-file read that refuses symlinks and
//! fifos instead of following or blocking on them.
//!
//! Nothing here executes an install: transitions only record
//! state a caller reports, and classification only advises.

use std::path::Path;

use crate::helper::{refuse_symlinked_dir_components, valid_disk_device, valid_disk_serial};
use crate::manifest::InstallManifest;
use crate::model::is_format_char;

/// Exact first line of the canonical journal text.
const HEADER: &str = "crabby-install-journal v1";
/// A journal with no jobs records nothing; more than this is
/// not a plan this crate sealed (the real plan has ~13 jobs).
const MAX_JOBS: usize = 64;
const MAX_MODULE_LEN: usize = 32;
const MAX_FAILURE_CODE_LEN: usize = 64;
/// Partition-mode slugs, as sealed by
/// [`InstallManifest::mode_slug`].
const MODES: [&str; 3] = ["erase-disk", "alongside", "manual"];

/// Per-job progress recorded in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobPhase {
    Pending,
    Started,
    Done,
    Failed,
}

impl JobPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            JobPhase::Pending => "pending",
            JobPhase::Started => "started",
            JobPhase::Done => "done",
            JobPhase::Failed => "failed",
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "pending" => Ok(JobPhase::Pending),
            "started" => Ok(JobPhase::Started),
            "done" => Ok(JobPhase::Done),
            "failed" => Ok(JobPhase::Failed),
            other => Err(format!("unknown job phase {other:?}")),
        }
    }
}

/// Whole-install progress recorded in the journal.
/// `Completed` and `Aborted` are terminal: every transition
/// refuses from them. `Failed` is terminal for every
/// transition except [`InstallJournal::resume`], the one
/// sanctioned way back to `Running`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalPhase {
    /// Journal created from a sealed manifest, not yet
    /// re-validated by whoever will run it.
    Planned,
    /// Manifest re-validated; nothing dispatched yet.
    Validated,
    /// Handed to the executor; no job has reported starting.
    Dispatched,
    /// At least one job has started.
    Running,
    Completed,
    Failed,
    Aborted,
}

impl JournalPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            JournalPhase::Planned => "planned",
            JournalPhase::Validated => "validated",
            JournalPhase::Dispatched => "dispatched",
            JournalPhase::Running => "running",
            JournalPhase::Completed => "completed",
            JournalPhase::Failed => "failed",
            JournalPhase::Aborted => "aborted",
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "planned" => Ok(JournalPhase::Planned),
            "validated" => Ok(JournalPhase::Validated),
            "dispatched" => Ok(JournalPhase::Dispatched),
            "running" => Ok(JournalPhase::Running),
            "completed" => Ok(JournalPhase::Completed),
            "failed" => Ok(JournalPhase::Failed),
            "aborted" => Ok(JournalPhase::Aborted),
            other => Err(format!("unknown journal phase {other:?}")),
        }
    }

    fn is_terminal(self) -> bool {
        matches!(
            self,
            JournalPhase::Completed | JournalPhase::Failed | JournalPhase::Aborted
        )
    }
}

/// One planned job and how far it got. `destructive` is the
/// flag sealed in the manifest job line, not a re-derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalJob {
    pub module: String,
    pub destructive: bool,
    pub phase: JobPhase,
}

/// The recovery journal for one sealed install manifest.
/// Identity fields (`manifest_digest`, `disk_device`,
/// `disk_serial`, `mode`) are copied from the manifest at
/// creation and never change afterwards; `disk_serial` is
/// empty when the probe exposed none (unprobed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallJournal {
    pub manifest_digest: String,
    pub disk_device: String,
    pub disk_serial: String,
    pub mode: String,
    pub phase: JournalPhase,
    pub jobs: Vec<JournalJob>,
    /// Kebab-case code recorded by `job_failed`/`abort`;
    /// `None` while nothing has failed or been aborted.
    pub failure_code: Option<String>,
}

fn valid_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_module(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_MODULE_LEN && text.bytes().all(|b| b.is_ascii_lowercase())
}

fn valid_failure_code(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_FAILURE_CODE_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The JSON string token `model::json_str` emits for a job
/// title: quoted, canonical escapes only (`\uXXXX` lowercase,
/// solely for control/format chars), no raw control/format.
fn valid_json_string_token(text: &str) -> bool {
    let Some(inner) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) else {
        return false;
    };
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return false,
            '\\' => match chars.next() {
                Some('"' | '\\' | 'n') => {}
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if hex.len() != 4
                        || !hex
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return false;
                    }
                    let Some(n) = u32::from_str_radix(&hex, 16).ok() else {
                        return false;
                    };
                    let Some(ch) = char::from_u32(n) else {
                        return false;
                    };
                    if n == 0x0a || !((n < 0x20) || n == 0x7f || is_format_char(ch)) {
                        return false;
                    }
                }
                _ => return false,
            },
            c if c.is_control() || is_format_char(c) => return false,
            _ => {}
        }
    }
    true
}

/// Parse one canonical manifest job line
/// (`module destructive=true|false weight=N title="..."`)
/// strictly: exact field order and spacing, a `[a-z]+`
/// module, a positive canonical weight, a JSON title token.
/// Anything else is not a line `build_manifest` sealed.
fn parse_manifest_job(line: &str) -> Result<JournalJob, String> {
    let bad = |why: &str| format!("manifest job line {line:?}: {why}");
    if line.chars().any(|c| c.is_control()) {
        return Err(bad("control character"));
    }
    let (module, rest) = line
        .split_once(' ')
        .ok_or_else(|| bad("missing destructive flag"))?;
    if !valid_module(module) {
        return Err(bad("module is not [a-z]+ (max 32)"));
    }
    let rest = rest
        .strip_prefix("destructive=")
        .ok_or_else(|| bad("missing destructive= flag"))?;
    let (destructive, rest) = rest.split_once(' ').ok_or_else(|| bad("missing weight"))?;
    let destructive = match destructive {
        "true" => true,
        "false" => false,
        _ => return Err(bad("destructive flag is not true|false")),
    };
    let rest = rest
        .strip_prefix("weight=")
        .ok_or_else(|| bad("missing weight= field"))?;
    let (weight, rest) = rest.split_once(' ').ok_or_else(|| bad("missing title"))?;
    let weight_ok = !weight.is_empty()
        && weight.bytes().all(|b| b.is_ascii_digit())
        && (weight.len() == 1 || !weight.starts_with('0'))
        && weight.parse::<u32>().is_ok_and(|w| w > 0);
    if !weight_ok {
        return Err(bad("weight is not a positive canonical integer"));
    }
    let title = rest
        .strip_prefix("title=")
        .ok_or_else(|| bad("missing title= field"))?;
    if !valid_json_string_token(title) {
        return Err(bad("title is not a JSON string token"));
    }
    Ok(JournalJob {
        module: module.to_string(),
        destructive,
        phase: JobPhase::Pending,
    })
}

impl InstallJournal {
    /// Start a `Planned` journal for a sealed manifest. The
    /// manifest's identity fields and every job line are
    /// validated strictly, so a journal that exists always
    /// renders to text [`InstallJournal::parse`] accepts.
    pub fn new(manifest: &InstallManifest) -> Result<Self, String> {
        if !valid_digest(&manifest.digest_hex) {
            return Err("journal-new: manifest digest is not 64 lowercase hex characters".into());
        }
        if !valid_disk_device(&manifest.disk_device) {
            return Err(format!(
                "journal-new: manifest disk device {:?} is not a plain /dev node",
                manifest.disk_device
            ));
        }
        if !manifest.disk_serial.is_empty() && !valid_disk_serial(&manifest.disk_serial) {
            return Err(
                "journal-new: manifest disk serial is not the probe-normalised form".into(),
            );
        }
        if manifest.jobs.is_empty() || manifest.jobs.len() > MAX_JOBS {
            return Err(format!(
                "journal-new: manifest has {} jobs; a journal records 1..={MAX_JOBS}",
                manifest.jobs.len()
            ));
        }
        let mut jobs = Vec::with_capacity(manifest.jobs.len());
        for line in &manifest.jobs {
            jobs.push(parse_manifest_job(line).map_err(|e| format!("journal-new: {e}"))?);
        }
        Ok(InstallJournal {
            manifest_digest: manifest.digest_hex.clone(),
            disk_device: manifest.disk_device.clone(),
            disk_serial: manifest.disk_serial.clone(),
            mode: manifest.mode_slug().to_string(),
            phase: JournalPhase::Planned,
            jobs,
            failure_code: None,
        })
    }

    /// Start a `Planned` journal from the helper's parsed
    /// form of a sealed manifest (the executor's view).
    /// Same validation as [`InstallJournal::new`]: a journal
    /// that exists always renders to text
    /// [`InstallJournal::parse`] accepts.
    pub fn from_parsed(manifest: &crate::helper::ParsedManifest) -> Result<Self, String> {
        if !valid_digest(&manifest.digest_hex) {
            return Err("journal-new: manifest digest is not 64 lowercase hex characters".into());
        }
        if !valid_disk_device(&manifest.disk_device) {
            return Err(format!(
                "journal-new: manifest disk device {:?} is not a plain /dev node",
                manifest.disk_device
            ));
        }
        if !manifest.disk_serial.is_empty() && !valid_disk_serial(&manifest.disk_serial) {
            return Err(
                "journal-new: manifest disk serial is not the probe-normalised form".into(),
            );
        }
        if !MODES.contains(&manifest.mode.as_str()) {
            return Err(format!(
                "journal-new: unknown partition mode {:?}",
                manifest.mode
            ));
        }
        if manifest.jobs.is_empty() || manifest.jobs.len() > MAX_JOBS {
            return Err(format!(
                "journal-new: manifest has {} jobs; a journal records 1..={MAX_JOBS}",
                manifest.jobs.len()
            ));
        }
        let mut jobs = Vec::with_capacity(manifest.jobs.len());
        for job in &manifest.jobs {
            if !valid_module(&job.module) {
                return Err(format!(
                    "journal-new: job module {:?} is not [a-z]+ (max 32)",
                    job.module
                ));
            }
            jobs.push(JournalJob {
                module: job.module.clone(),
                destructive: job.destructive,
                phase: JobPhase::Pending,
            });
        }
        Ok(InstallJournal {
            manifest_digest: manifest.digest_hex.clone(),
            disk_device: manifest.disk_device.clone(),
            disk_serial: manifest.disk_serial.clone(),
            mode: manifest.mode.clone(),
            phase: JournalPhase::Planned,
            jobs,
            failure_code: None,
        })
    }

    /// Canonical text form: header, identity fields in fixed
    /// order, one `job=` line per job, exactly one trailing
    /// newline. `failure_code=` is empty when `None`, as is
    /// `disk_serial=` for an unprobed target.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(HEADER);
        out.push('\n');
        out.push_str(&format!("manifest_digest={}\n", self.manifest_digest));
        out.push_str(&format!("disk_device={}\n", self.disk_device));
        out.push_str(&format!("disk_serial={}\n", self.disk_serial));
        out.push_str(&format!("mode={}\n", self.mode));
        out.push_str(&format!("phase={}\n", self.phase.as_str()));
        out.push_str(&format!(
            "failure_code={}\n",
            self.failure_code.as_deref().unwrap_or("")
        ));
        for job in &self.jobs {
            out.push_str(&format!(
                "job={} destructive={} phase={}\n",
                job.module,
                job.destructive,
                job.phase.as_str()
            ));
        }
        out
    }

    /// Parse canonical journal text strictly: exact header,
    /// fixed key order (so unknown, duplicate, missing or
    /// reordered keys all refuse), validated field shapes,
    /// 1..=64 jobs, no control characters anywhere, exactly
    /// one trailing newline and no blank lines. Semantic
    /// consistency (e.g. all jobs done but phase `running`)
    /// is deliberately left to [`classify`], which must see
    /// such journals to refuse guessing about them.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = |why: String| format!("journal-parse: {why}");
        if text.len() as u64 > crate::MAX_TEXT_FILE_BYTES {
            return Err(bad(format!(
                "journal is larger than {} bytes; refusing",
                crate::MAX_TEXT_FILE_BYTES
            )));
        }
        if text.chars().any(|c| c.is_control() && c != '\n') {
            return Err(bad("control character in journal text".into()));
        }
        if !text.ends_with('\n') || text.ends_with("\n\n") {
            return Err(bad(
                "journal must end with exactly one trailing newline".into()
            ));
        }
        let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
        if lines.iter().any(|l| l.is_empty()) {
            return Err(bad("blank line in journal".into()));
        }
        if lines.first() != Some(&HEADER) {
            return Err(bad(format!("first line is not {HEADER:?}")));
        }
        // Fixed-order scalar fields. Consuming them in order
        // makes an unknown, duplicate, missing or reordered
        // key fail at the first line that does not match.
        let mut idx = 1;
        let mut field = |key: &str| -> Result<String, String> {
            let line = lines
                .get(idx)
                .ok_or_else(|| bad(format!("missing {key}= line")))?;
            let value = line
                .strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or_else(|| bad(format!("expected {key}= line, found {line:?}")))?;
            idx += 1;
            Ok(value.to_string())
        };
        let manifest_digest = field("manifest_digest")?;
        if !valid_digest(&manifest_digest) {
            return Err(bad(
                "manifest_digest is not 64 lowercase hex characters".into()
            ));
        }
        let disk_device = field("disk_device")?;
        if !valid_disk_device(&disk_device) {
            return Err(bad(format!(
                "disk_device {disk_device:?} is not a plain /dev node"
            )));
        }
        let disk_serial = field("disk_serial")?;
        if !disk_serial.is_empty() && !valid_disk_serial(&disk_serial) {
            return Err(bad("disk_serial is not the probe-normalised form".into()));
        }
        let mode = field("mode")?;
        if !MODES.contains(&mode.as_str()) {
            return Err(bad(format!("unknown partition mode {mode:?}")));
        }
        let phase = JournalPhase::parse(&field("phase")?).map_err(bad)?;
        let failure_code = match field("failure_code")? {
            empty if empty.is_empty() => None,
            code if valid_failure_code(&code) => Some(code),
            code => {
                return Err(bad(format!(
                    "failure_code {code:?} is not [a-z0-9-] (max {MAX_FAILURE_CODE_LEN})"
                )))
            }
        };
        let mut jobs = Vec::new();
        for line in &lines[idx..] {
            let rest = line
                .strip_prefix("job=")
                .ok_or_else(|| bad(format!("expected job= line, found {line:?}")))?;
            let parts: Vec<&str> = rest.split(' ').collect();
            if parts.len() != 3 {
                return Err(bad(format!("malformed job line {line:?}")));
            }
            let module = parts[0];
            if !valid_module(module) {
                return Err(bad(format!(
                    "job module {module:?} is not [a-z]+ (max {MAX_MODULE_LEN})"
                )));
            }
            let destructive = match parts[1] {
                "destructive=true" => true,
                "destructive=false" => false,
                other => {
                    return Err(bad(format!(
                        "job destructive flag {other:?} is not destructive=true|false"
                    )))
                }
            };
            let job_phase = parts[2]
                .strip_prefix("phase=")
                .ok_or_else(|| bad(format!("malformed job line {line:?}")))?;
            let job_phase = JobPhase::parse(job_phase).map_err(bad)?;
            jobs.push(JournalJob {
                module: module.to_string(),
                destructive,
                phase: job_phase,
            });
        }
        if jobs.is_empty() || jobs.len() > MAX_JOBS {
            return Err(bad(format!(
                "journal has {} jobs; expected 1..={MAX_JOBS}",
                jobs.len()
            )));
        }
        Ok(InstallJournal {
            manifest_digest,
            disk_device,
            disk_serial,
            mode,
            phase,
            jobs,
            failure_code,
        })
    }

    /// Persist the journal atomically at `path`: guarded
    /// parent creation (symlinked components refuse before
    /// and after), a same-directory temp file created 0600,
    /// synced, then renamed over any existing plain regular
    /// file. A symlinked or non-regular target refuses and
    /// is left untouched, as is whatever it points at. The
    /// journal must render to text [`InstallJournal::parse`]
    /// accepts identically, so `save` never writes a journal
    /// `load` would refuse.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        use std::io::Write;
        let text = self.render();
        match InstallJournal::parse(&text) {
            Ok(round_trip) if round_trip == *self => {}
            Ok(_) => {
                return Err(
                    "journal-save: journal does not survive a render/parse round-trip; refusing"
                        .into(),
                )
            }
            Err(e) => {
                return Err(format!(
                    "journal-save: refusing to write invalid journal: {e}"
                ))
            }
        }
        let file_name = path
            .file_name()
            .ok_or_else(|| format!("journal-save: {} has no file name", path.display()))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => std::path::PathBuf::from("."),
        };
        let check_target = |path: &Path| -> Result<(), String> {
            refuse_symlinked_dir_components(path)?;
            if let Ok(md) = std::fs::symlink_metadata(path) {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(format!(
                        "journal-save: refusing symlinked/non-regular journal target {}",
                        path.display()
                    ));
                }
            }
            Ok(())
        };
        check_target(path)?;
        std::fs::create_dir_all(&parent)
            .map_err(|e| format!("journal-save: create {}: {e}", parent.display()))?;
        check_target(path)?;
        match std::fs::symlink_metadata(&parent) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
            _ => {
                return Err(format!(
                    "journal-save: journal parent {} is not a plain directory; refusing",
                    parent.display()
                ))
            }
        }

        // Same-directory temp file, created exclusively so a
        // planted symlink at the temp name refuses instead of
        // being followed; rename then swaps it over the
        // target atomically (replacing even a target symlink
        // swapped in after the checks, never its victim).
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut temp_path = None;
        let mut temp_file = None;
        for _ in 0..16 {
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut name = std::ffi::OsString::from(".");
            name.push(file_name);
            name.push(format!(".tmp-{}-{n}", std::process::id()));
            let candidate = parent.join(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    temp_path = Some(candidate);
                    temp_file = Some(file);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "journal-save: create temp in {}: {e}",
                        parent.display()
                    ))
                }
            }
        }
        let (temp_path, mut temp_file) = match (temp_path, temp_file) {
            (Some(p), Some(f)) => (p, f),
            _ => {
                return Err(format!(
                    "journal-save: could not create a temp file in {}",
                    parent.display()
                ))
            }
        };
        let write_result = (|| -> Result<(), String> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                temp_file
                    .set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("journal-save: temp mode: {e}"))?;
            }
            temp_file
                .write_all(text.as_bytes())
                .map_err(|e| format!("journal-save: write {}: {e}", temp_path.display()))?;
            temp_file
                .sync_all()
                .map_err(|e| format!("journal-save: sync {}: {e}", temp_path.display()))?;
            drop(temp_file);
            check_target(path)?;
            std::fs::rename(&temp_path, path).map_err(|e| {
                format!(
                    "journal-save: rename {} over {}: {e}",
                    temp_path.display(),
                    path.display()
                )
            })?;
            // Best-effort directory sync so the rename itself
            // is durable; failure never un-writes the journal.
            if let Ok(dir) = std::fs::File::open(&parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        write_result
    }

    /// Load a journal written by [`InstallJournal::save`].
    /// Symlinked parent components and a symlinked or
    /// non-regular target (fifo, device, directory) refuse;
    /// the read itself is bounded by the crate text cap and
    /// must be valid UTF-8, then [`InstallJournal::parse`]
    /// applies in full.
    pub fn load(path: &Path) -> Result<Self, String> {
        refuse_symlinked_dir_components(path).map_err(|e| format!("journal-load: {e}"))?;
        match std::fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
                return Err(format!(
                    "journal-load: refusing symlinked/non-regular journal {}",
                    path.display()
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(format!("journal-load: {}: {e}", path.display())),
        }
        let text = crate::read_bounded_text(path).map_err(|e| format!("journal-load: {e}"))?;
        InstallJournal::parse(&text)
    }

    fn refuse_terminal(&self, action: &str) -> Result<(), String> {
        if self.phase.is_terminal() {
            return Err(format!(
                "journal-transition: terminal-phase: cannot {action} a {} journal",
                self.phase.as_str()
            ));
        }
        Ok(())
    }

    fn illegal(&self, action: &str, expected: &str) -> String {
        format!(
            "journal-transition: illegal-transition: cannot {action} from phase {} (expected {expected})",
            self.phase.as_str()
        )
    }

    fn job_mut(&mut self, action: &str, index: usize) -> Result<&mut JournalJob, String> {
        let count = self.jobs.len();
        self.jobs.get_mut(index).ok_or_else(|| {
            format!(
                "journal-transition: job-index-out-of-range: cannot {action} job {index} of {count}"
            )
        })
    }

    fn check_failure_code(action: &str, code: &str) -> Result<(), String> {
        if valid_failure_code(code) {
            Ok(())
        } else {
            Err(format!(
                "journal-transition: invalid-failure-code: cannot {action} with code {code:?} \
                 (expected [a-z0-9-], max {MAX_FAILURE_CODE_LEN})"
            ))
        }
    }

    /// `Planned -> Validated`: the sealed manifest was
    /// re-validated by whoever will run the install.
    pub fn mark_validated(&mut self) -> Result<(), String> {
        self.refuse_terminal("validate")?;
        if self.phase != JournalPhase::Planned {
            return Err(self.illegal("validate", "planned"));
        }
        self.phase = JournalPhase::Validated;
        Ok(())
    }

    /// `Validated -> Dispatched`: handed to the executor.
    pub fn mark_dispatched(&mut self) -> Result<(), String> {
        self.refuse_terminal("dispatch")?;
        if self.phase != JournalPhase::Validated {
            return Err(self.illegal("dispatch", "validated"));
        }
        self.phase = JournalPhase::Dispatched;
        Ok(())
    }

    /// Job `index` `Pending -> Started`, moving the journal
    /// to `Running`. Only from `Dispatched`/`Running`, and
    /// only when no other job is already `Started`: jobs run
    /// one at a time, so two started jobs would make the
    /// recovery point ambiguous.
    pub fn job_started(&mut self, index: usize) -> Result<(), String> {
        self.refuse_terminal("start a job in")?;
        if !matches!(self.phase, JournalPhase::Dispatched | JournalPhase::Running) {
            return Err(self.illegal("start a job", "dispatched or running"));
        }
        let count = self.jobs.len();
        let job = self.jobs.get(index).ok_or_else(|| {
            format!(
                "journal-transition: job-index-out-of-range: cannot start job {index} of {count}"
            )
        })?;
        if job.phase != JobPhase::Pending {
            return Err(format!(
                "journal-transition: job-not-pending: job {index} ({}) is {}, not pending",
                job.module,
                job.phase.as_str()
            ));
        }
        if let Some(other) = self.jobs.iter().position(|j| j.phase == JobPhase::Started) {
            return Err(format!(
                "journal-transition: job-already-started: job {other} ({}) is still started",
                self.jobs[other].module
            ));
        }
        self.jobs[index].phase = JobPhase::Started;
        self.phase = JournalPhase::Running;
        Ok(())
    }

    /// Job `index` `Started -> Done` (journal stays
    /// `Running`; [`InstallJournal::complete`] is separate so
    /// a crash between the last job and completion is
    /// visible to [`classify`] instead of papered over).
    pub fn job_done(&mut self, index: usize) -> Result<(), String> {
        self.refuse_terminal("finish a job in")?;
        if self.phase != JournalPhase::Running {
            return Err(self.illegal("finish a job", "running"));
        }
        let job = self.job_mut("finish", index)?;
        if job.phase != JobPhase::Started {
            return Err(format!(
                "journal-transition: job-not-started: job {index} ({}) is {}, not started",
                job.module,
                job.phase.as_str()
            ));
        }
        job.phase = JobPhase::Done;
        Ok(())
    }

    /// Job `index` `Started -> Failed`; the journal moves to
    /// terminal `Failed` and records `code`.
    pub fn job_failed(&mut self, index: usize, code: &str) -> Result<(), String> {
        self.refuse_terminal("fail a job in")?;
        if self.phase != JournalPhase::Running {
            return Err(self.illegal("fail a job", "running"));
        }
        Self::check_failure_code("fail a job", code)?;
        let job = self.job_mut("fail", index)?;
        if job.phase != JobPhase::Started {
            return Err(format!(
                "journal-transition: job-not-started: job {index} ({}) is {}, not started",
                job.module,
                job.phase.as_str()
            ));
        }
        job.phase = JobPhase::Failed;
        self.phase = JournalPhase::Failed;
        self.failure_code = Some(code.to_string());
        Ok(())
    }

    /// `Running`/`Dispatched -> Completed`, only when every
    /// job is `Done` and no failure was recorded.
    pub fn complete(&mut self) -> Result<(), String> {
        self.refuse_terminal("complete")?;
        if !matches!(self.phase, JournalPhase::Running | JournalPhase::Dispatched) {
            return Err(self.illegal("complete", "running or dispatched"));
        }
        if self.jobs.is_empty() {
            return Err(
                "journal-transition: jobs-not-done: a journal with no jobs cannot complete".into(),
            );
        }
        if let Some(index) = self.jobs.iter().position(|j| j.phase != JobPhase::Done) {
            return Err(format!(
                "journal-transition: jobs-not-done: job {index} ({}) is {}, not done",
                self.jobs[index].module,
                self.jobs[index].phase.as_str()
            ));
        }
        if self.failure_code.is_some() {
            return Err(
                "journal-transition: journal-inconsistent: failure_code is set on a \
                 completing journal"
                    .into(),
            );
        }
        self.phase = JournalPhase::Completed;
        Ok(())
    }

    /// Any non-terminal phase `-> Aborted`, recording `code`
    /// (e.g. `user-aborted`). Jobs keep the phases they had,
    /// so [`classify`] can still tell whether anything
    /// destructive had already happened.
    pub fn abort(&mut self, code: &str) -> Result<(), String> {
        self.refuse_terminal("abort")?;
        Self::check_failure_code("abort", code)?;
        self.phase = JournalPhase::Aborted;
        self.failure_code = Some(code.to_string());
        Ok(())
    }

    /// `Running`/`Failed -> Running`: prepare an interrupted
    /// install to continue. The single `Started` or `Failed`
    /// job (if any) goes back to `Pending` so the executor
    /// re-runs it from its start, `failure_code` is cleared,
    /// and the index of the first job not `Done` is returned
    /// as the resume point. `Done` jobs stay `Done` and are
    /// the executor's to skip.
    ///
    /// Only `Running` (crashed mid-flight) and `Failed` (a
    /// job reported failure) may resume. `Planned`/
    /// `Validated`/`Dispatched` never started a job, so they
    /// are start-from-the-beginning territory, not resume;
    /// `Completed`/`Aborted` are terminal. Refuses, without
    /// mutating, when more than one job is `Started`/`Failed`
    /// (jobs run one at a time, so the interruption point
    /// would be ambiguous), when a `Done` job appears after a
    /// non-`Done` job (execution order was not the sealed
    /// order), or when every job is already `Done` (that is
    /// [`classify`]'s `journal-inconsistent`, not a resume).
    ///
    /// One order exception: a `Pending` `partition` job may
    /// precede `Done` jobs. The sandbox executor defers the
    /// partition/GPT write to the very end — after every tree
    /// job — so an interrupted sandbox run normally records
    /// `partition` still `Pending` ahead of `Done` tree jobs;
    /// that is the designed state, not an inconsistency, and
    /// the resume point is then the partition index while the
    /// executor skips the `Done` jobs and runs partition
    /// last. A `Started`/`Failed` partition gets no such
    /// exception (and [`classify`] refuses it outright as a
    /// destructive interruption).
    ///
    /// This transition does not itself decide that resuming
    /// is safe — a `Started` destructive job resets here just
    /// like an idempotent one. Callers gate on [`classify`]
    /// returning [`RecoveryVerdict::Resume`] first.
    pub fn resume(&mut self) -> Result<usize, String> {
        match self.phase {
            JournalPhase::Running | JournalPhase::Failed => {}
            JournalPhase::Completed | JournalPhase::Aborted => {
                return Err(format!(
                    "journal-transition: terminal-phase: cannot resume a {} journal",
                    self.phase.as_str()
                ));
            }
            _ => return Err(self.illegal("resume", "running or failed")),
        }
        if self.jobs.is_empty() {
            return Err(
                "journal-transition: journal-inconsistent: a journal with no jobs \
                 cannot resume"
                    .into(),
            );
        }
        let interrupted: Vec<usize> = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, job)| matches!(job.phase, JobPhase::Started | JobPhase::Failed))
            .map(|(index, _)| index)
            .collect();
        if interrupted.len() > 1 {
            return Err(format!(
                "journal-transition: journal-inconsistent: jobs {interrupted:?} are \
                 started/failed; jobs run one at a time, so the interruption point \
                 is ambiguous"
            ));
        }
        // Order: no Done job after a non-Done job, except
        // after a still-Pending partition job (deferred GPT
        // write; see the doc comment above).
        let mut blocked_by: Option<usize> = None;
        for (index, job) in self.jobs.iter().enumerate() {
            match job.phase {
                JobPhase::Done => {
                    if let Some(blocker) = blocked_by {
                        return Err(format!(
                            "journal-transition: journal-inconsistent: job {index} ({}) \
                             is done after job {blocker} ({}) which is {}; execution \
                             did not follow the sealed order",
                            job.module,
                            self.jobs[blocker].module,
                            self.jobs[blocker].phase.as_str()
                        ));
                    }
                }
                JobPhase::Pending if job.module == "partition" => {}
                _ => {
                    if blocked_by.is_none() {
                        blocked_by = Some(index);
                    }
                }
            }
        }
        let Some(from_job) = self.jobs.iter().position(|j| j.phase != JobPhase::Done) else {
            return Err(
                "journal-transition: journal-inconsistent: every job is done but the \
                 journal is not completed; nothing is left to resume"
                    .into(),
            );
        };
        if let Some(&index) = interrupted.first() {
            self.jobs[index].phase = JobPhase::Pending;
        }
        self.failure_code = None;
        self.phase = JournalPhase::Running;
        Ok(from_job)
    }
}

/// Whether re-running a job module after an interruption is
/// safe, and in what sense. This is a property of the
/// module, decided here once, not per journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idempotency {
    /// Re-running converges to the same state (config-file
    /// and account jobs).
    Idempotent,
    /// Re-running from the start is the designed recovery
    /// (the system-image copy overwrites its own output).
    Restartable,
    /// Interruption may have left the disk half-rewritten;
    /// never re-run or resume past it automatically.
    Destructive,
    /// Runtime state only (mounts); re-establishing it is
    /// part of resuming, nothing persistent to corrupt.
    Transient,
    /// Not a module this build knows; never guess.
    Unknown,
}

impl Idempotency {
    pub fn as_str(self) -> &'static str {
        match self {
            Idempotency::Idempotent => "idempotent",
            Idempotency::Restartable => "restartable",
            Idempotency::Destructive => "destructive",
            Idempotency::Transient => "transient",
            Idempotency::Unknown => "unknown",
        }
    }
}

/// Idempotency class of a job module by name. Unknown names
/// are [`Idempotency::Unknown`], never assumed safe.
pub fn job_idempotency(module: &str) -> Idempotency {
    match module {
        "partition" | "luks" => Idempotency::Destructive,
        "unpackfs" => Idempotency::Restartable,
        "mount" | "umount" => Idempotency::Transient,
        "machineid" | "fstab" | "locale" | "keyboard" | "users" | "displaymanager" | "grub"
        | "persistence" => Idempotency::Idempotent,
        _ => Idempotency::Unknown,
    }
}

/// Facts a recovery check established about the world the
/// journal is being read back into. `None` means "not
/// established", which [`classify`] treats differently from
/// "established and different" only where the journal sealed
/// no identity to compare against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryFacts {
    /// Digest of the manifest now presented, if any.
    pub manifest_digest: Option<String>,
    /// Serial/WWN the target disk now reports, if probed.
    pub disk_serial: Option<String>,
    /// Whether the target disk is present at all.
    pub target_present: bool,
    /// Whether more than one probed disk matched the target
    /// identity (duplicate serial, or duplicate device path
    /// when no serial was sealed). Ambiguity is manual
    /// intervention, never a guessed first match.
    pub target_ambiguous: bool,
}

/// What recovery may do with a journal. Anything that is
/// not provably safe is `ManualIntervention` or
/// `IdentityMismatch`, never a guessed resume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryVerdict {
    /// Nothing destructive happened; the install may be
    /// started (again) from the beginning.
    NotStarted,
    /// Resume execution at job `from_job` (the first job not
    /// `Done`); earlier jobs, destructive ones included,
    /// are recorded done and are skipped.
    Resume { from_job: usize },
    /// The install completed; nothing to recover.
    Completed,
    /// A human must look before anything runs. `reason`
    /// starts with a stable kebab-case code.
    ManualIntervention { reason: String },
    /// The world does not match the sealed identity (a
    /// different manifest or a different disk); running
    /// anything against it would be acting on the wrong
    /// target. `reason` starts with a stable kebab-case code.
    IdentityMismatch { reason: String },
}

/// Classify a journal against current facts.
///
/// Identity is checked first: a presented manifest digest
/// that differs from the sealed one, or a sealed disk
/// serial the present target does not report, is
/// [`RecoveryVerdict::IdentityMismatch`]; a sealed serial
/// with the target absent is manual intervention
/// (`target-absent`), since identity cannot be established.
/// `Planned`/`Validated` never started anything and
/// `Completed` is done. A `Started`/`Failed` job whose
/// module is destructive or unknown is manual intervention
/// naming the module — its interruption point is unknowable.
/// All jobs `Done` without phase `Completed` is
/// `journal-inconsistent`, not silently completed. An
/// aborted/failed install where no destructive job started
/// or finished and no job is `Done` may start over
/// ([`RecoveryVerdict::NotStarted`]); a `Done` job means a
/// partial install already exists (the sandbox executor
/// defers the partition/GPT job to last, so tree jobs can
/// be `Done` with no destructive job touched), and that
/// resumes rather than starting over existing content.
/// Otherwise resume at the first job not `Done` — unless the
/// target is absent, which blocks any resume.
pub fn classify(journal: &InstallJournal, facts: &RecoveryFacts) -> RecoveryVerdict {
    if facts.target_ambiguous {
        return RecoveryVerdict::ManualIntervention {
            reason: "target-ambiguous: more than one probed disk matches the journal's \
                     target identity; refusing to guess which is the target"
                .into(),
        };
    }
    if let Some(digest) = &facts.manifest_digest {
        if digest != &journal.manifest_digest {
            return RecoveryVerdict::IdentityMismatch {
                reason: "manifest-digest-mismatch: the presented manifest digest does not \
                         match the journal's sealed digest"
                    .into(),
            };
        }
    }
    if !journal.disk_serial.is_empty() {
        if !facts.target_present {
            return RecoveryVerdict::ManualIntervention {
                reason: format!(
                    "target-absent: target {} is not present, so its sealed disk serial \
                     cannot be verified",
                    journal.disk_device
                ),
            };
        }
        if facts.disk_serial.as_deref() != Some(journal.disk_serial.as_str()) {
            return RecoveryVerdict::IdentityMismatch {
                reason: "disk-serial-mismatch: the target disk does not report the serial \
                         sealed in the journal"
                    .into(),
            };
        }
    }
    match journal.phase {
        JournalPhase::Planned | JournalPhase::Validated => {
            return RecoveryVerdict::NotStarted;
        }
        JournalPhase::Completed => return RecoveryVerdict::Completed,
        _ => {}
    }
    // An interrupted destructive or unknown job is the one
    // state recovery must never paper over, whatever the
    // journal phase claims around it.
    for job in &journal.jobs {
        if matches!(job.phase, JobPhase::Started | JobPhase::Failed) {
            match job_idempotency(&job.module) {
                Idempotency::Destructive => {
                    return RecoveryVerdict::ManualIntervention {
                        reason: format!(
                            "destructive-job-interrupted: job {} was {} when the install \
                             stopped; the disk may be half-rewritten",
                            job.module,
                            job.phase.as_str()
                        ),
                    };
                }
                Idempotency::Unknown => {
                    return RecoveryVerdict::ManualIntervention {
                        reason: format!(
                            "unknown-job-interrupted: job {} was {} when the install \
                             stopped and this build does not know whether re-running it \
                             is safe",
                            job.module,
                            job.phase.as_str()
                        ),
                    };
                }
                _ => {}
            }
        }
    }
    if !journal.jobs.is_empty() && journal.jobs.iter().all(|j| j.phase == JobPhase::Done) {
        return RecoveryVerdict::ManualIntervention {
            reason: format!(
                "journal-inconsistent: every job is done but the journal phase is {}, \
                 not completed",
                journal.phase.as_str()
            ),
        };
    }
    if matches!(journal.phase, JournalPhase::Aborted | JournalPhase::Failed) {
        // A job counts as destructive by its sealed flag or
        // by module class, whichever says so: a manifest
        // that mislabels partition must not talk recovery
        // into starting over a rewritten disk.
        let destructive_touched = journal.jobs.iter().any(|j| {
            (j.destructive || job_idempotency(&j.module) == Idempotency::Destructive)
                && matches!(j.phase, JobPhase::Started | JobPhase::Done)
        });
        // A Done job means part of the install already
        // exists; starting over would run into that partial
        // state. This is the normal interrupted sandbox
        // journal: the partition/GPT job is deferred to last,
        // so tree jobs are Done while no destructive job has
        // been touched yet.
        let any_done = journal.jobs.iter().any(|j| j.phase == JobPhase::Done);
        if !destructive_touched && !any_done {
            return RecoveryVerdict::NotStarted;
        }
    }
    if !facts.target_present {
        return RecoveryVerdict::ManualIntervention {
            reason: format!(
                "target-absent: target {} is not present, so the install cannot resume",
                journal.disk_device
            ),
        };
    }
    match journal.jobs.iter().position(|j| j.phase != JobPhase::Done) {
        Some(from_job) => RecoveryVerdict::Resume { from_job },
        // Unreachable given the all-done check above (and a
        // jobless journal, which parse/new refuse); refuse
        // to guess rather than invent a resume point.
        None => RecoveryVerdict::ManualIntervention {
            reason: "journal-inconsistent: no job is left to resume but the journal is \
                     not completed"
                .into(),
        },
    }
}

/// One-line human summary of a verdict, for CLI/status
/// output. Reasons already carry their stable code.
pub fn verdict_summary(verdict: &RecoveryVerdict) -> String {
    match verdict {
        RecoveryVerdict::NotStarted => {
            "not started: nothing destructive happened; the install may start from the \
             beginning"
                .into()
        }
        RecoveryVerdict::Resume { from_job } => {
            format!("resume: continue the install from job {from_job}")
        }
        RecoveryVerdict::Completed => "completed: the install already finished".into(),
        RecoveryVerdict::ManualIntervention { reason } => {
            format!("manual intervention required: {reason}")
        }
        RecoveryVerdict::IdentityMismatch { reason } => {
            format!("identity mismatch: {reason}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::build_manifest;
    use crate::model::InstallerState;

    fn fixture() -> InstallJournal {
        InstallJournal {
            manifest_digest: "a".repeat(64),
            disk_device: "/dev/sda".into(),
            disk_serial: "SERIAL123".into(),
            mode: "erase-disk".into(),
            phase: JournalPhase::Planned,
            jobs: vec![
                JournalJob {
                    module: "partition".into(),
                    destructive: true,
                    phase: JobPhase::Pending,
                },
                JournalJob {
                    module: "mount".into(),
                    destructive: false,
                    phase: JobPhase::Pending,
                },
                JournalJob {
                    module: "unpackfs".into(),
                    destructive: false,
                    phase: JobPhase::Pending,
                },
                JournalJob {
                    module: "grub".into(),
                    destructive: true,
                    phase: JobPhase::Pending,
                },
            ],
            failure_code: None,
        }
    }

    fn matching_facts(journal: &InstallJournal) -> RecoveryFacts {
        RecoveryFacts {
            manifest_digest: Some(journal.manifest_digest.clone()),
            disk_serial: Some(journal.disk_serial.clone()),
            target_present: true,
            target_ambiguous: false,
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-install-journal-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn render_parse_round_trip() {
        let mut journal = fixture();
        journal.phase = JournalPhase::Failed;
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Failed;
        journal.failure_code = Some("mount-failed".into());
        let text = journal.render();
        assert!(text.starts_with("crabby-install-journal v1\n"));
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
        assert_eq!(InstallJournal::parse(&text).unwrap(), journal);
        // Empty serial / no failure code round-trip too.
        let mut journal = fixture();
        journal.disk_serial.clear();
        assert_eq!(InstallJournal::parse(&journal.render()).unwrap(), journal);
        // A serial with single internal spaces (ATA wwid
        // normalised form) survives the line format.
        journal.disk_serial = "t10.ATA MODEL SERIAL".into();
        assert_eq!(InstallJournal::parse(&journal.render()).unwrap(), journal);
    }

    #[test]
    fn parse_refuses_malformed_text() {
        let good = fixture().render();
        let cases: Vec<(String, &str)> = vec![
            (
                good.replacen(HEADER, "crabby-install-journal v2", 1),
                "header",
            ),
            (
                good.replacen(
                    "disk_device=",
                    &format!("manifest_digest={}\ndisk_device=", "b".repeat(64)),
                    1,
                ),
                "duplicate key",
            ),
            (good.replacen("mode=", "bogus=", 1), "unknown key"),
            (
                good.replacen(&"a".repeat(64), &"A".repeat(64), 1),
                "uppercase digest",
            ),
            (
                good.replacen(&"a".repeat(64), &"a".repeat(63), 1),
                "short digest",
            ),
            (
                good.replacen("job=partition", "job=Partition", 1),
                "module chars",
            ),
            (
                good.replacen("job=partition", "job=part-ition", 1),
                "module hyphen",
            ),
            (
                good.replacen("phase=planned", "phase=running-ish", 1),
                "journal phase",
            ),
            (
                good.replacen("phase=pending", "phase=halfway", 1),
                "job phase",
            ),
            (
                good.replacen("failure_code=\n", "failure_code=Bad_Code\n", 1),
                "failure code",
            ),
            (good.replacen("mode=erase-disk", "mode=sideways", 1), "mode"),
            (
                good.replacen("disk_device=/dev/sda", "disk_device=sda", 1),
                "device",
            ),
            (
                good.trim_end_matches('\n').to_string(),
                "no trailing newline",
            ),
            (format!("{good}\n"), "double trailing newline"),
            (good.replacen("mode=", "\nmode=", 1), "blank line"),
            (
                good.replacen("mode=erase-disk", "mode=erase-disk\t", 1),
                "tab control char",
            ),
            (
                good.replacen("mode=erase-disk", "mode=erase-disk\u{7}", 1),
                "bell control char",
            ),
            (
                good.replacen("disk_serial=SERIAL123", "disk_serial=SERIAL  123", 1),
                "serial double space",
            ),
            (String::new(), "empty"),
            (format!("{HEADER}\n"), "header only"),
        ];
        for (text, why) in cases {
            assert!(
                InstallJournal::parse(&text).is_err(),
                "{why} must refuse: {text:?}"
            );
        }
        // Oversize job count: 65 otherwise-valid job lines.
        let mut journal = fixture();
        journal.jobs = (0..65)
            .map(|_| JournalJob {
                module: "locale".into(),
                destructive: false,
                phase: JobPhase::Pending,
            })
            .collect();
        assert!(InstallJournal::parse(&journal.render()).is_err());
        journal.jobs.truncate(64);
        assert!(InstallJournal::parse(&journal.render()).is_ok());
        // Zero jobs refuses.
        journal.jobs.clear();
        assert!(InstallJournal::parse(&journal.render()).is_err());
    }

    #[test]
    fn new_from_real_manifest() {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        let manifest = build_manifest(&state).unwrap();
        let journal = InstallJournal::new(&manifest).unwrap();
        assert_eq!(journal.manifest_digest, manifest.digest_hex);
        assert_eq!(journal.disk_device, manifest.disk_device);
        assert_eq!(journal.disk_serial, manifest.disk_serial);
        assert_eq!(journal.mode, "erase-disk");
        assert_eq!(journal.phase, JournalPhase::Planned);
        assert_eq!(journal.failure_code, None);
        assert_eq!(journal.jobs.len(), manifest.jobs.len());
        assert_eq!(journal.jobs[0].module, "partition");
        assert!(journal.jobs[0].destructive);
        assert!(journal.jobs.iter().any(|j| j.module == "unpackfs"));
        assert!(journal.jobs.iter().all(|j| j.phase == JobPhase::Pending));
        assert_eq!(InstallJournal::parse(&journal.render()).unwrap(), journal);

        // Malformed manifest pieces refuse, never seal.
        let mut bad = manifest.clone();
        bad.jobs[0] = "partition destructive=yes weight=10 title=\"x\"".into();
        assert!(InstallJournal::new(&bad).is_err());
        let mut bad = manifest.clone();
        bad.jobs[0] = "partition destructive=true weight=0 title=\"x\"".into();
        assert!(InstallJournal::new(&bad).is_err());
        let mut bad = manifest.clone();
        bad.jobs.clear();
        assert!(InstallJournal::new(&bad).is_err());
        let mut bad = manifest.clone();
        bad.digest_hex = "XYZ".into();
        assert!(InstallJournal::new(&bad).is_err());
        let mut bad = manifest;
        bad.disk_device = "sda".into();
        assert!(InstallJournal::new(&bad).is_err());
    }

    #[test]
    fn transition_legality_matrix() {
        let mut journal = fixture();
        // Out-of-order lifecycle steps refuse.
        assert!(journal.mark_dispatched().is_err());
        assert!(journal.job_started(0).is_err());
        assert!(journal.complete().is_err());
        journal.mark_validated().unwrap();
        assert!(journal.mark_validated().is_err());
        assert!(journal.job_started(0).is_err());
        journal.mark_dispatched().unwrap();
        assert!(journal.mark_dispatched().is_err());
        // Index and completion guards.
        assert!(journal.job_started(99).is_err());
        assert!(journal.complete().is_err(), "pending jobs block completion");
        // One started job at a time.
        journal.job_started(0).unwrap();
        assert_eq!(journal.phase, JournalPhase::Running);
        assert!(journal.job_started(1).is_err(), "double-started refused");
        assert!(
            journal.job_started(0).is_err(),
            "restart of started refused"
        );
        assert!(journal.job_done(1).is_err(), "done requires started");
        journal.job_done(0).unwrap();
        assert!(journal.job_done(0).is_err());
        assert!(journal.complete().is_err());
        for index in 1..journal.jobs.len() {
            journal.job_started(index).unwrap();
            journal.job_done(index).unwrap();
        }
        journal.complete().unwrap();
        assert_eq!(journal.phase, JournalPhase::Completed);
        // Terminal: everything refuses.
        assert!(journal.mark_validated().is_err());
        assert!(journal.mark_dispatched().is_err());
        assert!(journal.job_started(0).is_err());
        assert!(journal.job_done(0).is_err());
        assert!(journal.job_failed(0, "late-failure").is_err());
        assert!(journal.complete().is_err());
        assert!(journal.abort("too-late").is_err());
    }

    #[test]
    fn failure_and_abort_are_terminal_and_record_codes() {
        let mut journal = fixture();
        journal.mark_validated().unwrap();
        journal.mark_dispatched().unwrap();
        journal.job_started(0).unwrap();
        // Invalid code refuses without mutating.
        assert!(journal.job_failed(0, "Bad Code!").is_err());
        assert_eq!(journal.phase, JournalPhase::Running);
        assert_eq!(journal.jobs[0].phase, JobPhase::Started);
        journal.job_failed(0, "partition-failed").unwrap();
        assert_eq!(journal.phase, JournalPhase::Failed);
        assert_eq!(journal.jobs[0].phase, JobPhase::Failed);
        assert_eq!(journal.failure_code.as_deref(), Some("partition-failed"));
        assert!(journal.abort("user-aborted").is_err());
        assert!(journal.job_started(1).is_err());

        let mut journal = fixture();
        assert!(journal.abort("").is_err());
        assert_eq!(journal.phase, JournalPhase::Planned);
        journal.abort("user-aborted").unwrap();
        assert_eq!(journal.phase, JournalPhase::Aborted);
        assert_eq!(journal.failure_code.as_deref(), Some("user-aborted"));
        assert!(journal.mark_validated().is_err());
        assert!(journal.abort("again").is_err());
    }

    #[test]
    fn save_load_round_trip_and_mode() {
        let dir = temp_dir("round-trip");
        let path = dir.join("nested/journal.txt");
        let journal = fixture();
        journal.save(&path).unwrap();
        assert_eq!(InstallJournal::load(&path).unwrap(), journal);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Overwriting a plain regular file replaces it and
        // tightens the mode to 0600.
        let mut updated = journal.clone();
        updated.mark_validated().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        updated.save(&path).unwrap();
        assert_eq!(InstallJournal::load(&path).unwrap(), updated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // No temp files left behind.
        let names: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["journal.txt".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_and_load_refuse_symlinks_and_fifo() {
        let dir = temp_dir("guards");
        let journal = fixture();
        // Symlinked target: save refuses, victim intact.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        let link = dir.join("journal.txt");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(journal.save(&link).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        // Load through the same symlink refuses too.
        std::fs::write(&victim, journal.render()).unwrap();
        assert!(InstallJournal::load(&link).is_err());
        // Symlinked parent refuses for both.
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let parent_link = dir.join("linked");
        std::os::unix::fs::symlink(&real, &parent_link).unwrap();
        assert!(journal.save(&parent_link.join("journal.txt")).is_err());
        assert!(!real.join("journal.txt").exists());
        journal.save(&real.join("journal.txt")).unwrap();
        assert!(InstallJournal::load(&parent_link.join("journal.txt")).is_err());
        // Fifo load refuses instead of blocking; fifo save
        // target refuses instead of writing into the pipe.
        let fifo = dir.join("fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(InstallJournal::load(&fifo).is_err());
        assert!(journal.save(&fifo).is_err());
        // Missing and non-UTF8 loads refuse.
        assert!(InstallJournal::load(&dir.join("missing.txt")).is_err());
        let binary = dir.join("binary.txt");
        std::fs::write(&binary, [0xff, 0xfe, b'\n']).unwrap();
        assert!(InstallJournal::load(&binary).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idempotency_mapping() {
        for module in ["partition", "luks"] {
            assert_eq!(job_idempotency(module), Idempotency::Destructive);
        }
        assert_eq!(job_idempotency("unpackfs"), Idempotency::Restartable);
        for module in ["mount", "umount"] {
            assert_eq!(job_idempotency(module), Idempotency::Transient);
        }
        for module in [
            "machineid",
            "fstab",
            "locale",
            "keyboard",
            "users",
            "displaymanager",
            "grub",
            "persistence",
        ] {
            assert_eq!(job_idempotency(module), Idempotency::Idempotent, "{module}");
        }
        assert_eq!(job_idempotency("frobnicate"), Idempotency::Unknown);
        assert_eq!(job_idempotency(""), Idempotency::Unknown);
    }

    #[test]
    fn classify_not_started_and_completed() {
        let journal = fixture();
        let facts = matching_facts(&journal);
        assert_eq!(classify(&journal, &facts), RecoveryVerdict::NotStarted);
        let mut journal = fixture();
        journal.phase = JournalPhase::Validated;
        assert_eq!(classify(&journal, &facts), RecoveryVerdict::NotStarted);
        let mut journal = fixture();
        journal.phase = JournalPhase::Completed;
        for job in &mut journal.jobs {
            job.phase = JobPhase::Done;
        }
        assert_eq!(classify(&journal, &facts), RecoveryVerdict::Completed);
        // Dispatched but nothing started resumes at job 0.
        let mut journal = fixture();
        journal.phase = JournalPhase::Dispatched;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 0 }
        );
    }

    #[test]
    fn classify_resume_skips_done_and_restarts_safe_jobs() {
        let facts = matching_facts(&fixture());
        // Destructive partition done, mount interrupted:
        // resume at mount, never re-run partition.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Started;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 1 }
        );
        // Restartable unpackfs interrupted: resume at it.
        journal.jobs[1].phase = JobPhase::Done;
        journal.jobs[2].phase = JobPhase::Started;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 2 }
        );
        // Idempotent grub failed after destructive work:
        // resume at grub.
        journal.jobs[2].phase = JobPhase::Done;
        journal.jobs[3].phase = JobPhase::Failed;
        journal.phase = JournalPhase::Failed;
        journal.failure_code = Some("grub-failed".into());
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 3 }
        );
        // Aborted after partition done, nothing started:
        // resume, do not start over a rewritten disk.
        let mut journal = fixture();
        journal.phase = JournalPhase::Aborted;
        journal.failure_code = Some("user-aborted".into());
        journal.jobs[0].phase = JobPhase::Done;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 1 }
        );
    }

    #[test]
    fn classify_manual_intervention_cases() {
        let facts = matching_facts(&fixture());
        // Started destructive job: manual, naming the module.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Started;
        match classify(&journal, &facts) {
            RecoveryVerdict::ManualIntervention { reason } => {
                assert!(reason.contains("destructive-job-interrupted"), "{reason}");
                assert!(reason.contains("partition"), "{reason}");
            }
            other => panic!("expected manual intervention, got {other:?}"),
        }
        // Failed destructive job: manual too.
        journal.phase = JournalPhase::Failed;
        journal.jobs[0].phase = JobPhase::Failed;
        journal.failure_code = Some("partition-failed".into());
        assert!(matches!(
            classify(&journal, &facts),
            RecoveryVerdict::ManualIntervention { .. }
        ));
        // Started unknown module: never guess.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].module = "frobnicate".into();
        journal.jobs[1].phase = JobPhase::Started;
        match classify(&journal, &facts) {
            RecoveryVerdict::ManualIntervention { reason } => {
                assert!(reason.contains("unknown-job-interrupted"), "{reason}");
                assert!(reason.contains("frobnicate"), "{reason}");
            }
            other => panic!("expected manual intervention, got {other:?}"),
        }
        // All jobs done but phase still running: inconsistent.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        for job in &mut journal.jobs {
            job.phase = JobPhase::Done;
        }
        match classify(&journal, &facts) {
            RecoveryVerdict::ManualIntervention { reason } => {
                assert!(reason.contains("journal-inconsistent"), "{reason}");
            }
            other => panic!("expected manual intervention, got {other:?}"),
        }
        // Target absent blocks a resume even with no sealed
        // serial to verify.
        let mut journal = fixture();
        journal.disk_serial.clear();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Done;
        let absent = RecoveryFacts {
            manifest_digest: Some(journal.manifest_digest.clone()),
            disk_serial: None,
            target_present: false,
            target_ambiguous: false,
        };
        match classify(&journal, &absent) {
            RecoveryVerdict::ManualIntervention { reason } => {
                assert!(reason.contains("target-absent"), "{reason}");
            }
            other => panic!("expected manual intervention, got {other:?}"),
        }
    }

    #[test]
    fn classify_identity_mismatches() {
        let journal = fixture();
        // Digest mismatch wins even before anything started.
        let facts = RecoveryFacts {
            manifest_digest: Some("b".repeat(64)),
            ..matching_facts(&journal)
        };
        match classify(&journal, &facts) {
            RecoveryVerdict::IdentityMismatch { reason } => {
                assert!(reason.contains("manifest-digest-mismatch"), "{reason}");
            }
            other => panic!("expected identity mismatch, got {other:?}"),
        }
        // Different serial on a present target.
        let facts = RecoveryFacts {
            disk_serial: Some("OTHER999".into()),
            ..matching_facts(&journal)
        };
        match classify(&journal, &facts) {
            RecoveryVerdict::IdentityMismatch { reason } => {
                assert!(reason.contains("disk-serial-mismatch"), "{reason}");
            }
            other => panic!("expected identity mismatch, got {other:?}"),
        }
        // No serial reported by a present target.
        let facts = RecoveryFacts {
            disk_serial: None,
            ..matching_facts(&journal)
        };
        assert!(matches!(
            classify(&journal, &facts),
            RecoveryVerdict::IdentityMismatch { .. }
        ));
        // Sealed serial but target absent: manual, not mismatch.
        let facts = RecoveryFacts {
            disk_serial: None,
            target_present: false,
            target_ambiguous: false,
            ..matching_facts(&journal)
        };
        match classify(&journal, &facts) {
            RecoveryVerdict::ManualIntervention { reason } => {
                assert!(reason.contains("target-absent"), "{reason}");
            }
            other => panic!("expected manual intervention, got {other:?}"),
        }
        // Unsealed serial + unprobed facts: nothing to
        // mismatch against.
        let mut journal = fixture();
        journal.disk_serial.clear();
        let facts = RecoveryFacts {
            manifest_digest: None,
            disk_serial: None,
            target_present: true,
            target_ambiguous: false,
        };
        assert_eq!(classify(&journal, &facts), RecoveryVerdict::NotStarted);
    }

    #[test]
    fn classify_failed_before_destructive_is_not_started() {
        let facts = matching_facts(&fixture());
        // Mount failed, partition never ran: start over.
        let mut journal = fixture();
        journal.phase = JournalPhase::Failed;
        journal.failure_code = Some("mount-failed".into());
        journal.jobs[1].phase = JobPhase::Failed;
        assert_eq!(classify(&journal, &facts), RecoveryVerdict::NotStarted);
        // Aborted while only a transient job was started and
        // no destructive job touched: start over.
        let mut journal = fixture();
        journal.phase = JournalPhase::Aborted;
        journal.failure_code = Some("user-aborted".into());
        journal.jobs[1].phase = JobPhase::Started;
        assert_eq!(classify(&journal, &facts), RecoveryVerdict::NotStarted);
        // But a done destructive-flagged job (grub) blocks
        // the start-over shortcut.
        journal.jobs[3].phase = JobPhase::Done;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 0 }
        );
    }

    #[test]
    fn resume_resets_interrupted_job_and_returns_resume_point() {
        // Crashed mid-unpackfs (Running, job Started).
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Done;
        journal.jobs[2].phase = JobPhase::Started;
        assert_eq!(journal.resume().unwrap(), 2);
        assert_eq!(journal.phase, JournalPhase::Running);
        assert_eq!(journal.jobs[2].phase, JobPhase::Pending);
        assert_eq!(journal.jobs[0].phase, JobPhase::Done);
        assert_eq!(journal.failure_code, None);
        // The reset job can start again through the normal
        // transition, exactly once.
        journal.job_started(2).unwrap();
        assert!(journal.resume().is_ok(), "started job resets again");

        // Failed job: failure code cleared, phase Running.
        let mut journal = fixture();
        journal.phase = JournalPhase::Failed;
        journal.failure_code = Some("grub-failed".into());
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Done;
        journal.jobs[2].phase = JobPhase::Done;
        journal.jobs[3].phase = JobPhase::Failed;
        assert_eq!(journal.resume().unwrap(), 3);
        assert_eq!(journal.phase, JournalPhase::Running);
        assert_eq!(journal.jobs[3].phase, JobPhase::Pending);
        assert_eq!(journal.failure_code, None);

        // Crash between jobs: nothing Started, resume at the
        // first Pending job.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Done;
        assert_eq!(journal.resume().unwrap(), 2);

        // Sandbox interruption shape: partition still Pending
        // (GPT write deferred to last) ahead of Done/Failed
        // tree jobs. Resume point is the partition index;
        // the Failed tree job resets, Done stays Done.
        let mut journal = fixture();
        journal.phase = JournalPhase::Failed;
        journal.failure_code = Some("sandbox-job-failed".into());
        journal.jobs[1].phase = JobPhase::Done;
        journal.jobs[2].phase = JobPhase::Failed;
        assert_eq!(journal.resume().unwrap(), 0);
        assert_eq!(journal.jobs[0].phase, JobPhase::Pending);
        assert_eq!(journal.jobs[1].phase, JobPhase::Done);
        assert_eq!(journal.jobs[2].phase, JobPhase::Pending);
        assert_eq!(journal.phase, JournalPhase::Running);
        assert_eq!(journal.failure_code, None);
    }

    #[test]
    fn resume_refuses_illegal_phases_without_mutating() {
        for phase in [
            JournalPhase::Planned,
            JournalPhase::Validated,
            // Dispatched with no job started is NotStarted
            // territory, not resume.
            JournalPhase::Dispatched,
            JournalPhase::Completed,
            JournalPhase::Aborted,
        ] {
            let mut journal = fixture();
            journal.phase = phase;
            let before = journal.clone();
            let err = journal.resume().unwrap_err();
            assert!(err.starts_with("journal-transition: "), "{phase:?}: {err}");
            assert_eq!(journal, before, "{phase:?} must not mutate");
        }
    }

    #[test]
    fn resume_refuses_inconsistent_job_states_without_mutating() {
        // Two interrupted jobs: ambiguous interruption point.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Started;
        journal.jobs[2].phase = JobPhase::Started;
        let before = journal.clone();
        let err = journal.resume().unwrap_err();
        assert!(err.contains("journal-inconsistent"), "{err}");
        assert_eq!(journal, before);

        // Done after a non-Done (non-partition) job.
        let mut journal = fixture();
        journal.phase = JournalPhase::Failed;
        journal.failure_code = Some("mount-failed".into());
        journal.jobs[0].phase = JobPhase::Done;
        journal.jobs[1].phase = JobPhase::Failed;
        journal.jobs[2].phase = JobPhase::Done;
        let before = journal.clone();
        let err = journal.resume().unwrap_err();
        assert!(err.contains("journal-inconsistent"), "{err}");
        assert_eq!(journal, before);

        // Started partition ahead of Done jobs gets no
        // deferred-partition exception.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        journal.jobs[0].phase = JobPhase::Started;
        journal.jobs[1].phase = JobPhase::Done;
        let before = journal.clone();
        assert!(journal.resume().is_err());
        assert_eq!(journal, before);

        // Every job Done but phase not Completed.
        let mut journal = fixture();
        journal.phase = JournalPhase::Running;
        for job in &mut journal.jobs {
            job.phase = JobPhase::Done;
        }
        let before = journal.clone();
        let err = journal.resume().unwrap_err();
        assert!(err.contains("journal-inconsistent"), "{err}");
        assert_eq!(journal, before);
    }

    #[test]
    fn classify_failed_with_done_tree_jobs_resumes() {
        // Interrupted sandbox run: partition Pending (GPT
        // deferred to last), mount Done, unpackfs Failed.
        // No destructive job was touched, but a partial tree
        // exists, so this resumes — it is not NotStarted.
        let facts = matching_facts(&fixture());
        let mut journal = fixture();
        journal.phase = JournalPhase::Failed;
        journal.failure_code = Some("sandbox-job-failed".into());
        journal.jobs[1].phase = JobPhase::Done;
        journal.jobs[2].phase = JobPhase::Failed;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 0 }
        );
        // Same shape aborted instead of failed.
        journal.phase = JournalPhase::Aborted;
        journal.jobs[2].phase = JobPhase::Pending;
        assert_eq!(
            classify(&journal, &facts),
            RecoveryVerdict::Resume { from_job: 0 }
        );
    }

    #[test]
    fn verdict_summaries_are_one_line() {
        let verdicts = [
            RecoveryVerdict::NotStarted,
            RecoveryVerdict::Resume { from_job: 2 },
            RecoveryVerdict::Completed,
            RecoveryVerdict::ManualIntervention {
                reason: "target-absent: gone".into(),
            },
            RecoveryVerdict::IdentityMismatch {
                reason: "disk-serial-mismatch: wrong disk".into(),
            },
        ];
        for verdict in &verdicts {
            let summary = verdict_summary(verdict);
            assert!(!summary.contains('\n'), "{summary:?}");
            assert!(!summary.is_empty());
        }
        assert!(verdict_summary(&RecoveryVerdict::Resume { from_job: 2 }).contains('2'));
    }
}
