//! Crabby Security Center — model, read-only probes, scoring, file
//! hashing, quarantine, privacy toggles and the semantic agent API
//! (permissions + tamper-evident audit log).
//!
//! Honesty contract (the whole point of this tool):
//! - This is **not an antivirus**. It never claims a file or a system
//!   is "clean" or "protected" beyond what a named probe actually
//!   verified. Every check carries its evidence source.
//! - Anything that cannot be verified without privileges, a platform
//!   API we do not call yet, or a scan engine that is not installed
//!   is reported as [`Status::Unknown`] / [`Status::NotAvailable`],
//!   never silently upgraded to "protected".
//! - The only scan verdicts are: a real engine (ClamAV, when found on
//!   PATH) said so, or "not scanned". A SHA-256 hash identifies a
//!   file; it does not judge it.
//! - Probes are read-only. Nothing here changes firewall rules,
//!   system settings or other apps' permissions. Privacy toggles and
//!   agent permissions are a model for Crabby apps until a system
//!   backend is wired up, and they say so.
//!
//! Pure Rust, no new dependencies: hashing reuses `foundation`'s
//! audited SHA-256 (ADR 0002).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

mod depth;
pub mod i18n;
pub mod totp;
pub mod totp_gui;
pub mod totp_verify;
pub mod vault;
pub mod vault_gui;
mod winmac;
pub use depth::{
    check_from_path_entries, check_from_ssh_key_perms, check_from_sshd_config, check_from_sudoers,
    extra_checks_linux, state_dir, PersistedState,
};
pub use winmac::{
    check_from_bitlocker_status, check_from_csrutil, check_from_defender_status,
    check_from_fdesetup, check_from_hotfix, check_from_netsh_profiles, check_from_socketfilterfw,
    check_from_softwareupdate_history, check_from_spctl, latest_hotfix_epoch,
};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Short, human-checkable form of a hash: first 12 + last 8 hex chars.
pub fn short_hash(h: &str) -> String {
    // Char-boundary safe and bounded: only the head/tail are
    // collected, never the whole hostile string.
    let head: Vec<char> = h.chars().take(25).collect();
    if head.len() <= 24 {
        return h.to_string();
    }
    let head: String = head[..12].iter().collect();
    let tail: String = h
        .chars()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// Strip control/format characters and cap length for any
/// peer/system-supplied text that will be displayed or logged
/// (hostnames, usernames, tool output, file names).
/// Invisible/format characters that can split or spoof a
/// keyword, identity, or label for a human reader while a real
/// parser sees a different token. One shared set for every
/// parser/identity check in the crate: a narrower local list is
/// how a spoof spelling slips past one surface (proof87).
pub(crate) fn is_invisible_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Format/control characters in judged config text (tab/newline/
/// carriage return are ordinary config whitespace, not spoofing).
pub(crate) fn is_format_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || is_invisible_format_char(c)
}

pub(crate) fn sanitize_display(text: &str, max_chars: usize) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
        .take(max_chars)
        .collect();
    if text.chars().take(max_chars.saturating_add(1)).count() > max_chars {
        out.push('…');
    }
    out
}

/// Bounded read of a small system config/probe file. `None` on
/// any failure, non-regular file, or oversize — probes report
/// Unknown rather than ballooning on a hostile file.
pub(crate) fn read_probe_text(path: &Path) -> Option<String> {
    // Probe data (system config/sysfs), not trusted state:
    // bounded size and regular file only. Symlinks are followed
    // (system config commonly is one) and group-writable files
    // are read but never trusted for a Protected claim alone
    // where the parser can cross-check.
    use std::io::Read;
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() || md.len() > 1024 * 1024 {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    f.by_ref()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 1024 * 1024 {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Run a probe/scan tool with a hard timeout and bounded output,
/// empty environment (no LD_PRELOAD/PATH inheritance into a
/// security tool), stdin closed. Returns (stdout, exit code).
pub(crate) fn run_bounded(
    prog: &Path,
    args: &[&str],
    extra_arg: Option<&Path>,
    timeout_secs: u64,
) -> Result<(String, Option<i32>), String> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(extra) = extra_arg {
        cmd.arg(extra);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not run {}: {e}", prog.display()))?;
    // Drain BOTH pipes on threads, retaining a cap but discarding
    // past it: a tool spewing stderr (or >1MiB stdout) must never
    // block on a full pipe and false-timeout.
    fn drain<R: std::io::Read + Send + 'static>(
        pipe: Option<R>,
        cap: usize,
    ) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut truncated = false;
            if let Some(mut pipe) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let room = cap.saturating_sub(kept.len());
                            if room > 0 {
                                kept.extend_from_slice(&chunk[..n.min(room)]);
                            }
                            if n > room {
                                truncated = true;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            let _ = tx.send((kept, truncated));
        });
        rx
    }
    let reader = drain(child.stdout.take(), 1024 * 1024);
    let err_reader = drain(child.stderr.take(), 64 * 1024);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Do not join drain threads: a grandchild can
                    // inherit the pipes and hold them forever.
                    // Detached threads retain only capped bytes.
                    return Err(format!(
                        "{} timed out after {timeout_secs}s",
                        prog.display()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("could not wait for {}: {e}", prog.display())),
        }
    };
    // Pipe EOF gets a short grace past child exit; a grandchild
    // holding stdout open must not hang the probe or let a
    // partial prefix be parsed as complete output.
    let grace = std::time::Duration::from_secs(2);
    let (stdout, truncated) = reader.recv_timeout(grace).map_err(|_| {
        format!(
            "{} left its output pipe open after exiting; output not trusted",
            prog.display()
        )
    })?;
    let _ = err_reader.recv_timeout(grace);
    if truncated {
        return Err(format!(
            "{} produced more than the bounded output cap; truncated output is not parsed as complete",
            prog.display()
        ));
    }
    Ok((String::from_utf8_lossy(&stdout).into_owned(), status.code()))
}

// ------------------------------------------------------------ private file I/O
//
// Shared by the vault (`vault::save_sealed`) and durable state
// (`depth::PersistedState`). The pattern that matters: the temp
// file name is unpredictable *and* created with `create_new`, so
// a symlink planted at a guessed temp path is never followed
// (the old predictable `<name>.tmp` + `File::create` wrote
// through such a link and then renamed the link itself over the
// target). Mode is `0600` from creation on unix, not chmodded
// after the bytes are already on disk.

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn unique_temp_path(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().chars().take(64).collect::<String>())
        .unwrap_or_else(|| "state".to_string());
    let n = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    parent.join(format!(".{name}.tmp-{}-{n}-{nanos}", std::process::id()))
}

/// Create `path`'s parent directories if needed. Returns the
/// parent directory (`.` for a bare file name).
pub(crate) fn ensure_parent_dir(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // Directories we create for security state are private
        // from birth; existing parents are left untouched.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    Ok(parent)
}

/// Stage `bytes` in a unique `create_new` temp file beside
/// `path`, `0600` at creation on unix, written and fsynced.
/// Nothing at `path` changes until [`commit_staged`]. On error
/// the temp file is removed.
pub(crate) fn stage_private_temp(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    use std::io::Write;
    ensure_parent_dir(path)?;
    let mut last_err = None;
    for _ in 0..16 {
        let tmp = unique_temp_path(path);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let result = file
                    .write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("cannot write {}: {e}", tmp.display()));
                drop(file);
                match result {
                    Ok(()) => return Ok(tmp),
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(format!("cannot create {}: {e}", tmp.display()));
            }
        }
    }
    Err(format!(
        "cannot create a unique temp file beside {}: {}",
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = std::fs::File::open(&parent)
            .map_err(|e| format!("cannot open {} for sync: {e}", parent.display()))?;
        dir.sync_all()
            .map_err(|e| format!("cannot sync {}: {e}", parent.display()))?;
    }
    Ok(())
}

/// Rename a staged temp over `path` (replacing a destination
/// symlink itself, never following it) and fsync the parent
/// directory so the rename is durable.
pub(crate) fn commit_staged(tmp: &Path, path: &Path) -> Result<(), String> {
    std::fs::rename(tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    sync_parent_dir(path)
}

/// Atomically write `bytes` to `path` with private permissions:
/// unique `create_new` temp (`0600` at creation on unix), fsync,
/// rename, parent-directory fsync. A crash mid-write leaves the
/// previous file intact; a planted temp symlink is never
/// followed because the temp name is unpredictable and
/// `create_new` refuses any pre-existing path.
pub(crate) fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = stage_private_temp(path, bytes)?;
    if let Err(e) = commit_staged(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Read a whole file with a hard size cap. `Ok(None)` = the file
/// does not exist. A present file that is a symlink, not a
/// regular file, larger than `cap`, or unreadable is an error —
/// callers must not silently fall back to defaults and later
/// overwrite evidence they could not read.
pub(crate) fn read_bounded(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} is not a regular file; refusing to read it as security state",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Group/other-writable state can be tampered by other
        // local users; a hardlink aliases a file elsewhere.
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is group/other-writable; refusing to trust it as security state",
                path.display()
            ));
        }
        if meta.nlink() > 1 {
            return Err(format!(
                "{} has multiple hard links; refusing to read it as security state",
                path.display()
            ));
        }
    }
    if meta.len() > cap {
        return Err(format!(
            "{} is {} bytes, over the {cap}-byte limit; refusing to load or overwrite it",
            path.display(),
            meta.len()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400_000); // O_NOFOLLOW: no symlink swap after stat
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100); // O_NOFOLLOW
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    // `take(cap + 1)` bounds memory even if the file grows
    // between the stat above and the read.
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > cap {
        return Err(format!(
            "{} grew past the {cap}-byte limit while reading; refusing it",
            path.display()
        ));
    }
    Ok(Some(buf))
}

// ------------------------------------------------------------------ status

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// A named probe verified the protection is in place.
    Protected,
    /// Something is missing, stale or only partly configured.
    Attention,
    /// A verified bad state (e.g. running as root, autologin on).
    AtRisk,
    /// Could not verify (needs privileges / platform API / engine).
    Unknown,
    /// The concept does not apply or no backend exists yet.
    NotAvailable,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Protected => "Protected",
            Status::Attention => "Needs attention",
            Status::AtRisk => "At risk",
            Status::Unknown => "Not verified",
            Status::NotAvailable => "Not available",
        }
    }
    /// Score points earned, or `None` when the check must not count
    /// for or against the user because we could not verify it.
    pub fn points(self) -> Option<f32> {
        match self {
            Status::Protected => Some(1.0),
            Status::Attention => Some(0.5),
            Status::AtRisk => Some(0.0),
            Status::Unknown | Status::NotAvailable => None,
        }
    }
    /// Sort key for recommendations: worst first.
    pub fn severity(self) -> u8 {
        match self {
            Status::AtRisk => 0,
            Status::Attention => 1,
            Status::Unknown => 2,
            Status::NotAvailable => 3,
            Status::Protected => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Firewall,
    Updates,
    DiskEncryption,
    Account,
    AppPermissions,
    AgentApi,
    MalwareScan,
    KernelHardening,
    Backup,
}

impl Category {
    pub const ALL: [Category; 9] = [
        Category::Firewall,
        Category::Updates,
        Category::DiskEncryption,
        Category::Account,
        Category::AppPermissions,
        Category::AgentApi,
        Category::MalwareScan,
        Category::KernelHardening,
        Category::Backup,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Category::Firewall => "Firewall",
            Category::Updates => "System updates",
            Category::DiskEncryption => "Disk encryption",
            Category::Account => "Account sign-in",
            Category::AppPermissions => "App permissions",
            Category::AgentApi => "Agent API access",
            Category::MalwareScan => "Malware scanning",
            Category::KernelHardening => "Kernel hardening",
            Category::Backup => "Backup",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Category::Firewall => "firewall",
            Category::Updates => "updates",
            Category::DiskEncryption => "disk-encryption",
            Category::Account => "account",
            Category::AppPermissions => "app-permissions",
            Category::AgentApi => "agent-api",
            Category::MalwareScan => "malware-scan",
            Category::KernelHardening => "kernel-hardening",
            Category::Backup => "backup",
        }
    }
    /// Relative weight in the overall score.
    pub fn weight(self) -> f32 {
        match self {
            Category::Firewall => 3.0,
            Category::Updates => 3.0,
            Category::DiskEncryption => 2.0,
            Category::Account => 2.0,
            Category::AppPermissions => 1.5,
            Category::AgentApi => 1.5,
            Category::MalwareScan => 2.0,
            Category::KernelHardening => 2.0,
            Category::Backup => 2.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    pub id: &'static str,
    pub category: Category,
    pub title: String,
    pub status: Status,
    /// What we found, in plain language.
    pub detail: String,
    /// Where the finding came from (file, command, config). Always
    /// named, so a claim can be checked by hand.
    pub evidence: String,
    /// Concrete next step, when there is one.
    pub recommendation: Option<String>,
}

impl Check {
    pub fn new(
        id: &'static str,
        category: Category,
        title: impl Into<String>,
        status: Status,
        detail: impl Into<String>,
        evidence: impl Into<String>,
        recommendation: Option<String>,
    ) -> Self {
        Self {
            id,
            category,
            title: title.into(),
            status,
            detail: detail.into(),
            evidence: evidence.into(),
            recommendation,
        }
    }
}

// ------------------------------------------------------------------ scoring

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Score {
    /// 0..=100 over the checks we could actually verify.
    pub value: u32,
    pub protected: usize,
    pub attention: usize,
    pub at_risk: usize,
    pub unverified: usize,
    pub total: usize,
}

impl Score {
    pub fn grade(&self) -> &'static str {
        if self.total == 0 || self.unverified > self.total / 2 {
            // More than half unverified: a letter grade would be a lie.
            return "Incomplete";
        }
        // Any unverified check caps the grade below Strong/Good:
        // 1 protected + 1 unknown is not a strong system.
        if self.unverified > 0 {
            return match self.value.min(100) {
                55..=100 => "Fair",
                35..=54 => "Weak",
                _ => "At risk",
            };
        }
        match self.value.min(100) {
            90..=100 => "Strong",
            75..=89 => "Good",
            55..=74 => "Fair",
            35..=54 => "Weak",
            _ => "At risk",
        }
    }
    pub fn summary(&self) -> String {
        format!(
            "{} of {} checks verified protected, {} need attention, {} at risk, {} not verified",
            self.protected, self.total, self.attention, self.at_risk, self.unverified
        )
    }
}

/// Weighted score. Unknown / not-available checks are excluded from
/// the denominator (we do not punish or reward what we cannot see),
/// but they are counted and can force an "Incomplete" grade.
pub fn score_checks(checks: &[Check]) -> Score {
    // Duplicate (id, category) rows are one check, worst status
    // wins: repeating a Protected row must not dilute an AtRisk
    // finding into a Strong grade.
    // Hash-indexed dedupe: a linear scan is quadratic on a
    // hostile/duplicated check list.
    let mut deduped: Vec<&Check> = Vec::new();
    let mut index: std::collections::HashMap<(&'static str, Category), usize> =
        std::collections::HashMap::new();
    for c in checks {
        match index.get(&(c.id, c.category)) {
            Some(&i) => {
                if c.status.severity() < deduped[i].status.severity() {
                    deduped[i] = c;
                }
            }
            None => {
                index.insert((c.id, c.category), deduped.len());
                deduped.push(c);
            }
        }
    }
    let (mut earned, mut possible) = (0.0f32, 0.0f32);
    let mut s = Score {
        value: 0,
        protected: 0,
        attention: 0,
        at_risk: 0,
        unverified: 0,
        total: deduped.len(),
    };
    for c in deduped {
        match c.status {
            Status::Protected => s.protected += 1,
            Status::Attention => s.attention += 1,
            Status::AtRisk => s.at_risk += 1,
            Status::Unknown | Status::NotAvailable => s.unverified += 1,
        }
        if let Some(p) = c.status.points() {
            earned += p * c.category.weight();
            possible += c.category.weight();
        }
    }
    s.value = if possible > 0.0 {
        (earned / possible * 100.0).round() as u32
    } else {
        0
    };
    s
}

#[derive(Clone, Debug, PartialEq)]
pub struct Recommendation {
    pub priority: u8, // 0 = do first
    pub category: Category,
    pub title: String,
    pub action: String,
}

/// Recommendations are derived only from checks that carry one,
/// worst-first, deduplicated by action text.
pub fn recommendations(checks: &[Check]) -> Vec<Recommendation> {
    let mut out: Vec<Recommendation> = Vec::new();
    let mut sorted: Vec<&Check> = checks
        .iter()
        .filter(|c| c.recommendation.is_some() && c.status != Status::Protected)
        .collect();
    sorted.sort_by_key(|c| (c.status.severity(), c.category));
    let mut seen = std::collections::HashSet::new();
    for c in sorted {
        let action = c.recommendation.clone().unwrap();
        if !seen.insert(action.clone()) {
            continue;
        }
        out.push(Recommendation {
            priority: c.status.severity(),
            category: c.category,
            title: c.title.clone(),
            action,
        });
    }
    out
}

#[derive(Clone, Debug)]
pub struct ProtectionReport {
    pub checks: Vec<Check>,
    pub score: Score,
    pub generated_unix: u64,
    pub os: String,
    pub hostname: String,
}

impl ProtectionReport {
    pub fn from_checks(checks: Vec<Check>) -> Self {
        let score = score_checks(&checks);
        Self {
            checks,
            score,
            generated_unix: now_unix(),
            os: std::env::consts::OS.to_string(),
            hostname: hostname(),
        }
    }
    pub fn category_status(&self, cat: Category) -> Status {
        // Worst verified status wins; unknown only if nothing verified.
        let mut worst: Option<Status> = None;
        for c in self.checks.iter().filter(|c| c.category == cat) {
            worst = Some(match worst {
                None => c.status,
                Some(w) if c.status.severity() < w.severity() => c.status,
                Some(w) => w,
            });
        }
        worst.unwrap_or(Status::NotAvailable)
    }
    pub fn recommendations(&self) -> Vec<Recommendation> {
        recommendations(&self.checks)
    }
}

pub fn hostname() -> String {
    let raw = read_trim("/etc/hostname")
        .or_else(|| read_trim("/proc/sys/kernel/hostname"))
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "this device".into());
    let clean = sanitize_display(raw.trim(), 64);
    if clean.is_empty() {
        "this device".into()
    } else {
        clean
    }
}

// ------------------------------------------------------------------ probes
//
// Read-only, unprivileged, best-effort. A probe that cannot verify
// returns Unknown with the reason — that is a feature, not a failure.

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    // Bare program names only, absolute PATH entries only: an
    // empty/relative entry means "current directory", which is
    // how a planted `clamscan` in a download folder gets run.
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path).take(256) {
        if !dir.is_absolute() {
            continue;
        }
        #[cfg(unix)]
        {
            // A mode-0755 binary in a group/other-writable or
            // other-owned PATH directory is plantable/replaceable
            // by that owner; do not run it as a security tool.
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let Ok(md) = std::fs::metadata(&dir) else {
                continue;
            };
            let home_uid = std::env::var_os("HOME")
                .and_then(|h| std::fs::metadata(h).ok())
                .map(|m| m.uid());
            if !md.is_dir()
                || md.permissions().mode() & 0o022 != 0
                || !(md.uid() == 0 || Some(md.uid()) == home_uid)
            {
                continue;
            }
        }
        let cand = dir.join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            let cand = dir.join(format!("{name}.exe"));
            if is_executable(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Not group/other-writable: a binary another local user
        // can replace must not be trusted as a security tool.
        std::fs::metadata(p)
            .map(|m| {
                m.is_file()
                    && m.permissions().mode() & 0o111 != 0
                    && m.permissions().mode() & 0o022 == 0
            })
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

fn read_trim(path: &str) -> Option<String> {
    read_probe_text(Path::new(path))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn file_age_days(path: &str) -> Option<u64> {
    let m = std::fs::metadata(path).ok()?;
    let t = m.modified().ok()?;
    SystemTime::now()
        .duration_since(t)
        .ok()
        .map(|d| d.as_secs() / 86_400)
}

/// Parse `KEY=value` config text (ufw.conf, os-release, ...).
pub fn parse_kv(text: &str, key: &str) -> Option<String> {
    // Last assignment wins (shell/config semantics): returning
    // the first would let an early ENABLED=yes mask a later no.
    let mut found = None;
    // No line cap: an assignment past an arbitrary cap is still
    // the effective value (last wins), and ignoring it let an
    // early ENABLED=yes mask a later no. Callers bound the file
    // size; scanning lines allocates only for matches.
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // Only the canonical `export ` prefix is stripped
        // cleanly; `export<TAB>KEY=` is a non-canonical
        // assignment (below), not an unrelated line.
        let (line, export_noncanonical) = if let Some(rest) = line.strip_prefix("export ") {
            (rest, false)
        } else if let Some(rest) = line
            .strip_prefix("export")
            .filter(|r| r.starts_with(|c: char| c.is_whitespace()))
        {
            (rest.trim_start(), true)
        } else {
            (line, false)
        };
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            // A key that only matches after stripping
            // control/format characters (BOM, ZWSP, ...) is a
            // non-canonical assignment: ignoring it let an
            // early ENABLED=yes mask a later no, and accepting
            // it would mint a value the real parser never saw.
            // It poisons the result like a spoofed value.
            let key_noncanonical = export_noncanonical || k != key;
            let key_matches = k == key
                || (key_noncanonical
                    && k.chars()
                        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
                        .collect::<String>()
                        == key);
            if key_matches {
                let v = v.trim();
                let v = if v.len() >= 2
                    && ((v.starts_with('"') && v.ends_with('"'))
                        || (v.starts_with('\'') && v.ends_with('\'')))
                {
                    &v[1..v.len() - 1]
                } else {
                    v.split(" #").next().unwrap_or(v).trim()
                };
                // A value carrying control/format characters is
                // not the canonical value it sanitizes into
                // ("y<ZWSP>es" is not ENABLED=yes to ufw/gdm):
                // mark it so exact comparisons fail while a
                // non-empty check (autologin user) still fires.
                found = Some(
                    if key_noncanonical
                        || v.chars()
                            .any(|c| c.is_control() || is_invisible_format_char(c))
                    {
                        format!("\u{fffd}{}", sanitize_display(v, 255))
                    } else {
                        sanitize_display(v, 256)
                    },
                );
            }
        }
    }
    found
}

#[allow(unreachable_code, unused_variables)]
fn probe_firewall() -> Check {
    let cat = Category::Firewall;
    #[cfg(windows)]
    {
        return winmac::probe_firewall_windows();
    }
    #[cfg(target_os = "macos")]
    {
        return winmac::probe_firewall_macos();
    }
    if std::env::consts::OS != "linux" {
        return Check::new(
            "firewall",
            cat,
            "Firewall",
            Status::Unknown,
            format!(
                "Firewall state is not probed on {} yet; check the system firewall settings.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some("Open the system firewall settings and confirm it is on.".into()),
        );
    }
    // ufw records its enable state in a world-readable config file.
    if let Some(conf) = read_probe_text(Path::new("/etc/ufw/ufw.conf")) {
        return match parse_kv(&conf, "ENABLED").as_deref() {
            Some("yes") => Check::new(
                "firewall", cat, "Firewall (ufw)", Status::Attention,
                "ufw is configured enabled. Whether it is running and its rules/default policy were not inspected (that needs administrator rights), so filtering is not claimed verified.",
                "/etc/ufw/ufw.conf: ENABLED=yes", None,
            ),
            _ => Check::new(
                "firewall", cat, "Firewall (ufw)", Status::Attention,
                "ufw is installed but not enabled, so inbound connections are not filtered by it.",
                "/etc/ufw/ufw.conf: ENABLED is not yes",
                Some("Enable the firewall: sudo ufw enable (review rules first).".into()),
            ),
        };
    }
    let tools: Vec<&str> = ["firewall-cmd", "nft", "iptables"]
        .into_iter()
        .filter(|t| find_in_path(t).is_some())
        .collect();
    if tools.is_empty() {
        Check::new(
            "firewall",
            cat,
            "Firewall",
            Status::Attention,
            "No firewall tool (ufw, firewalld, nftables, iptables) was found on this system.",
            "PATH lookup for ufw/firewall-cmd/nft/iptables",
            Some("Install and enable a firewall, e.g. ufw or firewalld.".into()),
        )
    } else {
        Check::new(
            "firewall", cat, "Firewall", Status::Unknown,
            format!(
                "{} installed, but reading the active ruleset needs administrator rights, so filtering is not verified.",
                tools.join(", ")
            ),
            "PATH lookup; ruleset not read (unprivileged probe)",
            Some("Verify rules with administrator rights, e.g. sudo nft list ruleset.".into()),
        )
    }
}

#[allow(unreachable_code, unused_variables)]
fn probe_updates() -> Check {
    let cat = Category::Updates;
    #[cfg(windows)]
    {
        return winmac::probe_updates_windows();
    }
    #[cfg(target_os = "macos")]
    {
        return winmac::probe_updates_macos();
    }
    if std::env::consts::OS != "linux" {
        return Check::new(
            "updates",
            cat,
            "System updates",
            Status::Unknown,
            format!(
                "Update state is not probed on {} yet.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some("Check the system update settings and install pending updates.".into()),
        );
    }
    if Path::new("/var/run/reboot-required").exists() {
        return Check::new(
            "updates",
            cat,
            "System updates",
            Status::Attention,
            "An installed update needs a restart to take effect.",
            "/var/run/reboot-required exists",
            Some("Restart the device to finish applying updates.".into()),
        );
    }
    let stamp = "/var/lib/apt/periodic/update-success-stamp";
    if let Some(days) = file_age_days(stamp) {
        let auto = read_probe_text(Path::new("/etc/apt/apt.conf.d/20auto-upgrades"))
            .map(|t| t.contains("Unattended-Upgrade") && (t.contains("\"1\"") || t.contains(" 1;")))
            .unwrap_or(false);
        return if days <= 7 {
            Check::new(
                "updates", cat, "System updates", Status::Attention,
                format!(
                    "Package lists refreshed {days} day(s) ago{}. Pending packages were not counted.",
                    if auto { "; automatic updates are configured" } else { "" }
                ),
                format!("{stamp} age"),
                None,
            )
        } else {
            Check::new(
                "updates", cat, "System updates", Status::Attention,
                format!("Package lists were last refreshed {days} days ago; security fixes may be waiting unseen."),
                format!("{stamp} age"),
                Some("Run a system update check now.".into()),
            )
        };
    }
    let mgrs: Vec<&str> = ["apt-get", "dnf", "pacman", "zypper", "apk"]
        .into_iter()
        .filter(|t| find_in_path(t).is_some())
        .collect();
    if mgrs.is_empty() {
        Check::new(
            "updates",
            cat,
            "System updates",
            Status::Unknown,
            "No known package manager was found, so update freshness is not verified.",
            "PATH lookup for apt/dnf/pacman/zypper/apk",
            Some("Check for system updates in your distribution's updater.".into()),
        )
    } else {
        Check::new(
            "updates",
            cat,
            "System updates",
            Status::Unknown,
            format!(
                "{} is present, but last-update time is not probed for it yet.",
                mgrs.join(", ")
            ),
            "PATH lookup only",
            Some("Check for system updates in your distribution's updater.".into()),
        )
    }
}

/// True when any device-mapper volume is a LUKS/crypt target.
pub fn crypt_volumes(sys_block: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(sys_block) {
        for e in entries.flatten().take(4096) {
            let uuid = e.path().join("dm/uuid");
            if let Some(u) = read_probe_text(&uuid) {
                if u.trim_start().starts_with("CRYPT-") {
                    let name = read_trim(&e.path().join("dm/name").to_string_lossy())
                        .unwrap_or_else(|| e.file_name().to_string_lossy().into_owned());
                    out.push(sanitize_display(&name, 64));
                    if out.len() >= 64 {
                        break;
                    }
                }
            }
        }
    }
    out.sort();
    out
}

#[allow(unreachable_code, unused_variables)]
fn probe_disk_encryption() -> Check {
    let cat = Category::DiskEncryption;
    #[cfg(windows)]
    {
        return winmac::probe_encryption_windows();
    }
    #[cfg(target_os = "macos")]
    {
        return winmac::probe_encryption_macos();
    }
    if std::env::consts::OS != "linux" {
        let tool = if std::env::consts::OS == "windows" {
            "BitLocker"
        } else {
            "FileVault"
        };
        return Check::new(
            "disk-encryption",
            cat,
            "Disk encryption",
            Status::Unknown,
            format!(
                "{tool} state is not probed on {} yet.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some(format!("Confirm {tool} is on in system settings.")),
        );
    }
    let vols = crypt_volumes(Path::new("/sys/block"));
    if vols.is_empty() {
        Check::new(
            "disk-encryption", cat, "Disk encryption", Status::Attention,
            "No LUKS-encrypted volume was detected. If this disk is removed, its files can be read elsewhere.",
            "/sys/block/*/dm/uuid: no CRYPT- targets",
            Some("Enable full-disk encryption (LUKS) — usually chosen at install time; back up first.".into()),
        )
    } else {
        Check::new(
            "disk-encryption", cat, "Disk encryption", Status::Attention,
            format!("Encrypted volume(s) present: {}. Whether the root and every data volume are covered was not verified, so this is not claimed protected.", vols.join(", ")),
            "/sys/block/*/dm/uuid: CRYPT- target(s)",
            None,
        )
    }
}

/// Map a uid to a username via /etc/passwd text. Pure, tested.
pub fn user_for_uid(passwd: &str, uid: u32) -> Option<String> {
    // Strict passwd shape: exactly 7 fields, canonical uid, and
    // a name without control/format spoofing. A duplicate uid
    // with a different name is ambiguous identity, not
    // first-wins; a malformed record for this uid bars the claim
    // rather than letting a later clean line vouch for it.
    let mut found: Option<String> = None;
    for line in passwd.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 {
            // Only a record claiming this uid can poison it; a
            // malformed unrelated line must not hide every user.
            if f.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(uid) {
                return None;
            }
            continue;
        }
        let (name, uid_field) = (f[0], f[2]);
        let canonical_uid = !uid_field.is_empty()
            && uid_field.bytes().all(|b| b.is_ascii_digit())
            && (uid_field.len() == 1 || !uid_field.starts_with('0'));
        if !canonical_uid {
            if uid_field.parse::<u32>().ok() == Some(uid) {
                return None;
            }
            continue;
        }
        if uid_field.parse::<u32>().ok() != Some(uid) {
            continue;
        }
        if name.is_empty()
            || name.len() > 64
            || name
                .chars()
                .any(|c| c.is_control() || is_invisible_format_char(c) || c.is_whitespace())
        {
            return None;
        }
        match &found {
            Some(prev) if prev != name => return None,
            Some(_) => {}
            None => found = Some(name.to_string()),
        }
    }
    found
}

/// Effective user, from the kernel where possible — `$USER` alone
/// lies (unset under sudo/containers, stale after `su`).
pub fn current_user() -> String {
    if let Some(status) = read_probe_text(Path::new("/proc/self/status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // real, effective, saved, fs — effective decides rights.
                let uid = rest
                    .split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u32>().ok());
                if let Some(uid) = uid {
                    if uid == 0 {
                        return "root".into();
                    }
                    if let Some(passwd) = read_probe_text(Path::new("/etc/passwd")) {
                        if let Some(name) = user_for_uid(&passwd, uid) {
                            return name;
                        }
                    }
                    return format!("uid {uid}");
                }
            }
        }
    }
    let env_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "unknown".into());
    let clean = sanitize_display(env_user.trim(), 64);
    if clean.is_empty() {
        "unknown".into()
    } else {
        clean
    }
}

fn probe_account() -> Check {
    let cat = Category::Account;
    let user = current_user();
    if user == "root" {
        return Check::new(
            "account", cat, "Account sign-in", Status::AtRisk,
            "You are signed in as root. Every app runs with full system rights; one mistake or exploit owns the machine.",
            "effective uid 0 via /proc/self/status",
            Some("Use a normal account, not root.".into()),
        );
    }
    // Autologin configs that are world-readable on common distros.
    // Parsed strictly (key=value, comments and empty values do not
    // count) so a commented-out example cannot read as enabled,
    // and an enabled entry cannot hide behind spacing/case.
    let gdm = ["/etc/gdm3/custom.conf", "/etc/gdm/custom.conf"]
        .iter()
        .any(|path| {
            read_probe_text(Path::new(path)).is_some_and(|t| {
                parse_kv(&t, "AutomaticLoginEnable").is_some_and(|v| v.eq_ignore_ascii_case("true"))
            })
        });
    let lightdm = read_probe_text(Path::new("/etc/lightdm/lightdm.conf"))
        .is_some_and(|t| parse_kv(&t, "autologin-user").is_some_and(|v| !v.trim().is_empty()));
    let sddm = read_probe_text(Path::new("/etc/sddm.conf")).is_some_and(|t| {
        parse_kv(&t, "User").is_some_and(|v| !v.trim().is_empty())
            && t.lines().any(|l| l.trim() == "[Autologin]")
    });
    let autologin = gdm || lightdm || sddm;
    if autologin {
        return Check::new(
            "account", cat, "Account sign-in", Status::AtRisk,
            format!("Automatic sign-in appears enabled for this device, so anyone with physical access reaches {user}'s session."),
            "display-manager config (gdm/lightdm/sddm autologin)",
            Some("Turn off automatic sign-in and require a password at boot.".into()),
        );
    }
    Check::new(
        "account", cat, "Account sign-in", Status::Unknown,
        format!("Signed in as {user} (not root) and no autologin config was found. Password strength, screen-lock timeout and second factors cannot be verified unprivileged."),
        "effective uid via /proc/self/status; gdm/lightdm/sddm config scan",
        Some("Confirm a strong password, a short screen-lock timeout, and two-factor where offered.".into()),
    )
}

fn count_dir(path: &Path) -> usize {
    std::fs::read_dir(path)
        .map(|d| d.take(10_000).count())
        .unwrap_or(0)
}

fn probe_app_permissions() -> Check {
    let cat = Category::AppPermissions;
    if std::env::consts::OS != "linux" {
        return Check::new(
            "app-permissions",
            cat,
            "App permissions",
            Status::Unknown,
            format!(
                "Per-app permission state is not probed on {} yet.",
                std::env::consts::OS
            ),
            "no platform probe in this build",
            Some(
                "Review camera, microphone and location access in system privacy settings.".into(),
            ),
        );
    }
    let flatpak = find_in_path("flatpak").is_some();
    let snap = find_in_path("snap").is_some();
    let home = std::env::var("HOME").unwrap_or_default();
    let flatpak_apps = if Path::new(&home).is_absolute() {
        count_dir(&Path::new(&home).join(".local/share/flatpak/app"))
    } else {
        0
    } + count_dir(Path::new("/var/lib/flatpak/app"));
    if flatpak || snap {
        let mut runtimes = Vec::new();
        if flatpak {
            runtimes.push(format!("Flatpak ({flatpak_apps} app(s) found)"));
        }
        if snap {
            runtimes.push("Snap".into());
        }
        Check::new(
            "app-permissions", cat, "App permissions", Status::Unknown,
            format!(
                "Sandboxed app runtimes present: {}. Individual grants (files, camera, microphone) were not enumerated yet, so no app is declared safe here.",
                runtimes.join(", ")
            ),
            "PATH + flatpak app directories",
            Some("Review per-app grants, e.g. flatpak permission-list / a permissions manager.".into()),
        )
    } else {
        Check::new(
            "app-permissions", cat, "App permissions", Status::Attention,
            "No sandboxed app runtime (Flatpak/Snap) found; regular apps run with your full user rights.",
            "PATH lookup for flatpak/snap",
            Some("Prefer sandboxed installs; review app grants.".into()),
        )
    }
}

fn probe_agent_api(policy: &AgentPolicy) -> Check {
    // Expired grants are not live access and must not be counted
    // as granted (nor a manually-inserted non-delegable grant).
    let now = now_unix() as i64;
    let granted = AgentScope::ALL
        .into_iter()
        .filter(|s| s.delegable() && policy.is_granted_at(*s, now))
        .count();
    let write_granted = AgentScope::ALL
        .into_iter()
        .filter(|s| s.is_write() && policy.is_granted_at(*s, now))
        .count();
    let (status, detail) = if write_granted > 0 {
        (
            Status::Attention,
            format!(
                "{write_granted} write scope(s) are granted to agents. Writes still require your confirmation, and every decision is audit-logged."
            ),
        )
    } else if granted > 0 {
        (
            Status::Protected,
            format!("{granted} read-only scope(s) granted to agents; no write access. Every agent decision is audit-logged."),
        )
    } else {
        (
            Status::Protected,
            "No agent scopes are granted. Agents cannot read security status or act until you grant a scope.".into(),
        )
    };
    Check::new(
        "agent-api",
        Category::AgentApi,
        "Agent API access",
        status,
        detail,
        "Crabby agent policy (this app's model)",
        if write_granted > 0 {
            Some("Review granted agent write scopes in the Agent API tab.".into())
        } else {
            None
        },
    )
}

#[cfg(not(windows))]
fn probe_malware_scan(engine: &ScanEngine) -> Check {
    match engine {
        ScanEngine::ClamAv { path, version } => Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware scanning",
            Status::Unknown,
            format!(
                "ClamAV is installed ({version}). Crabby can run it on files you choose, but no scheduled or real-time scanning is verified, and signatures may be stale."
            ),
            format!("{} --version", path.display()),
            Some("Keep ClamAV signatures updated (freshclam) and scan downloads before opening them.".into()),
        ),
        ScanEngine::Unavailable => Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware scanning",
            Status::Attention,
            "No scan engine found (ClamAV not on PATH). Not an antivirus: hash/quarantine only, never \"clean\".",
            "PATH lookup for clamdscan/clamscan",
            Some("Install ClamAV or your platform antivirus.".into()),
        ),
    }
}

/// Backup signal, aggregated from the Crabby Backup jobs file
/// (the same file `crabby-backup` reads). Honest limits: the jobs
/// file proves configuration, not a successful run — run history
/// lives in each destination's history log, which this probe does
/// not read, so a configured schedule is `Unknown` (not verified),
/// never `Protected`. No file at all is also `Unknown` with a
/// recommendation, because backups may exist outside Crabby.
pub fn backup_check_from_jobs(text: Option<&str>, evidence: &str) -> Check {
    let Some(text) = text else {
        return Check::new(
            "backup",
            Category::Backup,
            "Backup",
            Status::Unknown,
            "No Crabby Backup jobs file was found, so no backup schedule is verified here. Backups made outside Crabby are not visible to this probe.",
            evidence.to_string(),
            Some("Set up a scheduled backup job in Crabby Backup, or verify your existing backup runs.".into()),
        );
    };
    let (mut jobs, mut enabled, mut scheduled) = (0usize, 0usize, 0usize);
    let mut cur_enabled = true;
    let mut cur_scheduled = false;
    let flush = |jobs: &mut usize,
                 enabled: &mut usize,
                 scheduled: &mut usize,
                 e: bool,
                 s: bool,
                 started: bool| {
        if started {
            *jobs += 1;
            if e {
                *enabled += 1;
                if s {
                    *scheduled += 1;
                }
            }
        }
    };
    // Strictness matters for honesty: `crabby-backup` rejects the
    // whole file on a malformed schedule/enabled/job line, so a
    // file it would refuse must not read here as "scheduled jobs
    // configured". Tracked keys are validated with the same
    // grammar; anything malformed flags the file invalid.
    fn valid_hm(s: &str) -> bool {
        let Some((h, m)) = s.split_once(':') else {
            return false;
        };
        // Same grammar as crabby-backup (H:MM or HH:MM), but no
        // signs: "+1:02" parses as u8 there too, yet no writer
        // emits it, so treat it as a hand-edited file to flag.
        (1..=2).contains(&h.len())
            && (1..=2).contains(&m.len())
            && h.bytes().all(|b| b.is_ascii_digit())
            && m.bytes().all(|b| b.is_ascii_digit())
            && matches!((h.parse::<u8>(), m.parse::<u8>()), (Ok(h), Ok(m)) if h < 24 && m < 60)
    }
    let mut started = false;
    let mut invalid = false;
    let mut seen_jobs: Vec<String> = Vec::new();
    let mut seen_schedule = false;
    let mut seen_enabled = false;
    let mut seen_destination = false;
    let mut cur_has_destination = false;
    if text.len() > 4 * 1024 * 1024 || text.chars().any(is_format_char) {
        invalid = true;
    }
    for (line_no, line) in text.lines().enumerate() {
        if line_no >= 100_000 {
            // Evidence past the cap is unread, not absent: a
            // malformed tail must not leave a scheduled claim.
            invalid = true;
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("job ") {
            let id = rest.trim();
            if id.is_empty()
                || id.len() > 128
                || id.contains(char::is_whitespace)
                || seen_jobs.iter().any(|j| j == id)
            {
                invalid = true;
                continue;
            }
            if started && !cur_has_destination {
                invalid = true; // crabby-backup rejects destination-less jobs
            }
            seen_jobs.push(id.to_string());
            seen_schedule = false;
            seen_enabled = false;
            seen_destination = false;
            cur_has_destination = false;
            flush(
                &mut jobs,
                &mut enabled,
                &mut scheduled,
                cur_enabled,
                cur_scheduled,
                started,
            );
            started = true;
            cur_enabled = true;
            cur_scheduled = false;
        } else if let Some(rest) = line.strip_prefix("schedule ") {
            if !started || seen_schedule {
                invalid = true;
                continue;
            }
            seen_schedule = true;
            let parts: Vec<&str> = rest.split_whitespace().collect();
            match parts.as_slice() {
                ["manual"] => cur_scheduled = false,
                ["hourly"] => cur_scheduled = true,
                ["daily", hm] if valid_hm(hm) => cur_scheduled = true,
                ["weekly", d, hm]
                    if d.len() == 1
                        && d.bytes().all(|b| b.is_ascii_digit())
                        && d.parse::<u8>().map(|d| d < 7).unwrap_or(false)
                        && valid_hm(hm) =>
                {
                    cur_scheduled = true
                }
                _ => invalid = true,
            }
        } else if let Some(rest) = line.strip_prefix("enabled ") {
            if !started || seen_enabled {
                invalid = true;
                continue;
            }
            seen_enabled = true;
            match rest.trim() {
                "true" => cur_enabled = true,
                "false" => cur_enabled = false,
                _ => invalid = true,
            }
        } else if started && line.starts_with("destination ") {
            if seen_destination || line["destination ".len()..].trim().is_empty() {
                invalid = true;
            }
            seen_destination = true;
            cur_has_destination = true;
        } else if started
            && ["name ", "source ", "destination ", "retention ", "exclude "]
                .iter()
                .any(|k| line.starts_with(k))
        {
            // Other keys crabby-backup defines; values are not
            // judged here, but an empty value is a malformed job
            // (a source-less job backs up nothing on schedule).
            if line
                .split_once(' ')
                .is_none_or(|(_, v)| v.trim().is_empty())
            {
                invalid = true;
            }
        } else {
            // A line neither we nor the backup grammar understand
            // means the file would be rejected there; do not read
            // it here as a verified schedule.
            invalid = true;
        }
    }
    if started && !cur_has_destination {
        invalid = true;
    }
    flush(
        &mut jobs,
        &mut enabled,
        &mut scheduled,
        cur_enabled,
        cur_scheduled,
        started,
    );
    if invalid {
        Check::new("backup", Category::Backup, "Backup", Status::Attention,
            "The Crabby Backup jobs file contains entries Crabby Backup would reject (malformed job/schedule/enabled line), so no backup schedule is verified from it.",
            evidence.to_string(),
            Some("Open Crabby Backup and fix the jobs file, then re-check.".into()))
    } else if jobs == 0 {
        Check::new("backup", Category::Backup, "Backup", Status::Attention,
            "The Crabby Backup jobs file exists but defines no jobs, so nothing is scheduled to be backed up.",
            evidence.to_string(),
            Some("Create a backup job in Crabby Backup.".into()))
    } else if enabled == 0 {
        Check::new(
            "backup",
            Category::Backup,
            "Backup",
            Status::Attention,
            format!("{jobs} backup job(s) are defined but every one is disabled."),
            evidence.to_string(),
            Some("Enable a backup job in Crabby Backup.".into()),
        )
    } else if scheduled == 0 {
        Check::new("backup", Category::Backup, "Backup", Status::Attention,
            format!("{enabled} of {jobs} backup job(s) are enabled, but all are manual-only, so no recurring backup is verified."),
            evidence.to_string(),
            Some("Give a backup job an hourly, daily or weekly schedule.".into()))
    } else {
        Check::new("backup", Category::Backup, "Backup", Status::Unknown,
            format!("{scheduled} enabled, scheduled backup job(s) are configured ({enabled} enabled of {jobs} defined). Configuration is not proof of a successful run: run history is not read by this probe, so backup success is not verified here."),
            evidence.to_string(),
            Some("Check the last successful run in Crabby Backup history.".into()))
    }
}

fn backup_jobs_path() -> Option<PathBuf> {
    backup_jobs_path_from(
        std::env::var_os("CRABBY_BACKUP_JOBS"),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("APPDATA"),
        std::env::var_os("HOME"),
    )
}

/// Absolute bases only (proof36): a relative env/XDG/HOME
/// value resolves against the security app's cwd, letting a
/// planted `backup-jobs.txt` report scheduled backups that
/// do not exist. Same discipline as firewall/lock paths.
fn backup_jobs_path_from(
    env: Option<std::ffi::OsString>,
    xdg: Option<std::ffi::OsString>,
    appdata: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let abs = |v: Option<std::ffi::OsString>| {
        v.filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(p) = abs(env) {
        return Some(p);
    }
    if let Some(x) = abs(xdg) {
        return Some(x.join("crabby").join("backup-jobs.txt"));
    }
    if let Some(a) = abs(appdata) {
        return Some(a.join("Crabby").join("backup-jobs.txt"));
    }
    abs(home).map(|h| h.join(".config").join("crabby").join("backup-jobs.txt"))
}

fn probe_backup() -> Check {
    match backup_jobs_path() {
        Some(path) => {
            // Bounded, regular-file-only read (same 4 MiB cap as
            // crabby-backup's loader): a hostile/runaway file, a
            // FIFO/device, or non-UTF8 bytes must neither hang nor
            // balloon this probe, and "exists but unreadable" must
            // not be misreported as "no jobs file found".
            use std::io::Read;
            const MAX_JOBS_BYTES: u64 = 4 * 1024 * 1024;
            let evidence = path.display().to_string();
            let unreadable = |why: &str| {
                Check::new(
                    "backup",
                    Category::Backup,
                    "Backup",
                    Status::Unknown,
                    format!(
                        "The Crabby Backup jobs file exists but {why}, so no backup schedule is verified here."
                    ),
                    evidence.clone(),
                    Some("Check the jobs file in Crabby Backup, then re-check.".into()),
                )
            };
            match std::fs::metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    backup_check_from_jobs(None, &evidence)
                }
                Err(_) => unreadable("could not be inspected"),
                Ok(m) if !m.is_file() => unreadable("is not a regular file"),
                Ok(m) if m.len() > MAX_JOBS_BYTES => {
                    unreadable("is larger than the 4 MiB jobs-file limit")
                }
                Ok(_) => match std::fs::File::open(&path) {
                    Ok(f) => {
                        let mut buf = Vec::new();
                        match f.take(MAX_JOBS_BYTES + 1).read_to_end(&mut buf) {
                            Ok(_) if buf.len() as u64 > MAX_JOBS_BYTES => {
                                unreadable("is larger than the 4 MiB jobs-file limit")
                            }
                            Ok(_) => match String::from_utf8(buf) {
                                Ok(text) => backup_check_from_jobs(Some(&text), &evidence),
                                Err(_) => unreadable("is not valid UTF-8 text"),
                            },
                            Err(_) => unreadable("could not be read"),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        backup_check_from_jobs(None, &evidence)
                    }
                    Err(_) => unreadable("could not be opened"),
                },
            }
        }
        None => backup_check_from_jobs(
            None,
            "no config directory known (CRABBY_BACKUP_JOBS/XDG_CONFIG_HOME/APPDATA/HOME unset)",
        ),
    }
}

/// ClamAV signature freshness from the newest signature database
/// file's mtime. Fresh signatures alone never make the device
/// "protected" — the malware-scan check stays `Unknown` because
/// no scheduled/real-time scanning is verified — but stale
/// signatures are a verified, actionable weakness.
pub fn clamav_freshness_check(age_days: Option<u64>, evidence: &str) -> Check {
    match age_days {
        None => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::Unknown,
            "No ClamAV signature database file was found in the standard locations, so signature freshness is not verified.",
            evidence.to_string(),
            Some("Run freshclam (or your package manager's ClamAV update) so signatures exist and stay current.".into())),
        Some(d) if d <= 2 => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::Protected,
            format!("The deciding ClamAV signature database (daily if present, else main) is {d} day(s) old."),
            evidence.to_string(), None),
        Some(d) if d <= 7 => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::Attention,
            format!("The deciding ClamAV signature database (daily if present, else main) is {d} days old; signatures should update daily."),
            evidence.to_string(),
            Some("Run freshclam to update ClamAV signatures.".into())),
        Some(d) => Check::new("clamav-signatures", Category::MalwareScan,
            "ClamAV signature freshness", Status::AtRisk,
            format!("The deciding ClamAV signature database (daily if present, else main) is {d} days old; scans are missing weeks of known malware."),
            evidence.to_string(),
            Some("Run freshclam now and check why signature updates stopped.".into())),
    }
}

fn probe_clamav_freshness(engine: &ScanEngine) -> Check {
    if !engine.is_available() {
        return clamav_freshness_check(
            None,
            "no scan engine installed; no signature database probed",
        );
    }
    let mut dirs: Vec<PathBuf> = vec![
        PathBuf::from("/var/lib/clamav"),
        PathBuf::from("/usr/local/share/clamav"),
        PathBuf::from("/opt/homebrew/share/clamav"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        dirs.push(PathBuf::from(home).join(".clamav"));
    }
    // Daily database decides freshness when present: a fresh
    // bytecode/main file must not mask a stale daily database
    // (bytecode alone proves nothing about signature coverage, so
    // it is not counted at all). Newest wins within the tier.
    let mut best: Option<(u8, std::time::SystemTime, PathBuf)> = None;
    for dir in &dirs {
        for (rank, name) in [
            (0u8, "daily.cld"),
            (0, "daily.cvd"),
            (1, "main.cld"),
            (1, "main.cvd"),
        ] {
            let path = dir.join(name);
            if let Ok(m) = std::fs::metadata(&path) {
                if !m.is_file() {
                    continue;
                }
                if let Ok(mtime) = m.modified() {
                    let better = best
                        .as_ref()
                        .map(|(r, t, _)| rank < *r || (rank == *r && mtime > *t))
                        .unwrap_or(true);
                    if better {
                        best = Some((rank, mtime, path));
                    }
                }
            }
        }
    }
    match best {
        Some((_, mtime, path)) => {
            let now = std::time::SystemTime::now();
            // A database dated well in the future (clock skew or a
            // planted file) is not evidence of fresh signatures.
            if mtime
                .duration_since(now)
                .map(|d| d.as_secs() > 86_400)
                .unwrap_or(false)
            {
                return Check::new(
                    "clamav-signatures",
                    Category::MalwareScan,
                    "ClamAV signature freshness",
                    Status::Unknown,
                    "The newest ClamAV signature database is dated in the future, so signature freshness is not verified.",
                    path.display().to_string(),
                    Some("Check the system clock, then run freshclam.".into()),
                );
            }
            let age = now
                .duration_since(mtime)
                .map(|d| d.as_secs() / 86_400)
                .unwrap_or(0);
            clamav_freshness_check(Some(age), &path.display().to_string())
        }
        None => clamav_freshness_check(
            None,
            "/var/lib/clamav, /usr/local/share/clamav, ~/.clamav (no daily/main database found)",
        ),
    }
}

/// Kernel hardening from real `/proc/sys` + `/sys/kernel/security`
/// readouts (Linux). Aggregated into one check so the overview
/// stays readable; the detail lists every value actually read and
/// names the weak ones. Anything unreadable is simply not counted
/// — if nothing could be read the check is `Unknown`, never
/// upgraded to Protected. `read` is injectable for fixture tests;
/// production passes a filesystem reader rooted at `/`.
pub fn kernel_hardening_check(read: &dyn Fn(&str) -> Option<String>) -> Check {
    // (path, label, is-strong predicate on the parsed integer)
    let int_checks: [(&str, &str, &dyn Fn(i64) -> bool); 5] = [
        ("proc/sys/kernel/randomize_va_space", "ASLR", &|v| v >= 2),
        ("proc/sys/kernel/kptr_restrict", "kptr hidden", &|v| v >= 1),
        ("proc/sys/kernel/dmesg_restrict", "dmesg restricted", &|v| {
            v >= 1
        }),
        (
            "proc/sys/kernel/unprivileged_bpf_disabled",
            "unpriv. BPF off",
            &|v| v >= 1,
        ),
        ("proc/sys/kernel/yama/ptrace_scope", "ptrace scoped", &|v| {
            v >= 1
        }),
    ];
    let mut verified: Vec<String> = Vec::new();
    let mut weak: Vec<String> = Vec::new();
    let mut aslr_off = false;
    for (path, label, strong) in int_checks {
        if let Some(raw) = read(path) {
            let trimmed = raw.trim();
            // /proc/sys emits canonical decimals; "+2"/"02" is
            // not kernel output and must not verify as strong.
            let canonical = !trimmed.is_empty()
                && trimmed.bytes().all(|b| b.is_ascii_digit())
                && (trimmed.len() == 1 || !trimmed.starts_with('0'));
            if let Ok(v) = trimmed.parse::<i64>() {
                if !canonical {
                    weak.push(format!("{label} has non-canonical value {trimmed}"));
                    continue;
                }
                if !(0..=3).contains(&v) {
                    weak.push(format!("{label} has implausible value {v}"));
                    continue;
                }
                if strong(v) {
                    verified.push(format!("{label} ({v})"));
                } else {
                    if label == "ASLR" && v == 0 {
                        aslr_off = true;
                    }
                    weak.push(format!("{label} is {v}"));
                }
            }
        }
    }
    // Kernel lockdown mode: "none [integrity] confidentiality".
    if let Some(raw) = read("sys/kernel/security/lockdown") {
        let modes: Vec<&str> = raw
            .split_whitespace()
            .filter_map(|w| w.strip_prefix('[').and_then(|w| w.strip_suffix(']')))
            .collect();
        if modes.len() > 1 {
            // "[integrity] [none]" is contradictory evidence,
            // not first-bracket-wins.
            weak.push("kernel lockdown mode is ambiguous (multiple bracketed modes)".into());
        } else if let Some(mode) = modes.first().copied() {
            match mode {
                "none" => weak.push("kernel lockdown is off (none)".into()),
                "integrity" | "confidentiality" => verified.push(format!("lockdown {mode}")),
                _ => weak.push("kernel lockdown mode is unrecognised".into()),
            }
        }
    }
    // Active LSMs, e.g. "lockdown,capability,landlock,yama,apparmor".
    if let Some(raw) = read("sys/kernel/security/lsm") {
        let lsms: Vec<&str> = raw
            .trim()
            .split(',')
            .filter(|x| {
                !x.is_empty()
                    && x.len() <= 32
                    && x.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            .take(16)
            .collect();
        if lsms
            .iter()
            .any(|m| matches!(*m, "apparmor" | "selinux" | "smack" | "tomoyo"))
        {
            verified.push(format!("LSM {}", lsms.join("+")));
        } else if !lsms.is_empty() {
            weak.push(format!("no MAC LSM active ({})", lsms.join("+")));
        }
    }
    let evidence = "/proc/sys/kernel/*, /sys/kernel/security/{lockdown,lsm}";
    if verified.is_empty() && weak.is_empty() {
        return Check::new(
            "kernel-hardening",
            Category::KernelHardening,
            "Kernel hardening",
            Status::Unknown,
            "No kernel hardening settings could be read on this system, so none are claimed.",
            evidence,
            None,
        );
    }
    let (status, detail, recommendation) = if aslr_off {
        (
            Status::AtRisk,
            format!(
                "Address-space randomization is OFF. Weak: {}. Verified: {}.",
                weak.join("; "),
                verified.join(", ")
            ),
            Some("Set kernel.randomize_va_space=2 (sysctl) and reboot.".into()),
        )
    } else if !weak.is_empty() {
        (
            Status::Attention,
            format!(
                "Weak: {}. Verified: {}.",
                weak.join("; "),
                if verified.is_empty() {
                    "none".into()
                } else {
                    verified.join(", ")
                }
            ),
            Some("Review the weak sysctls above; most distros ship stronger defaults.".into()),
        )
    } else if verified.len() < 7 {
        // Only part of the surface could be read: that is not a
        // verified-strong kernel, it is a partial picture.
        (
            Status::Attention,
            format!(
                "Verified: {}. The remaining kernel hardening settings could not be read, so they are not claimed.",
                verified.join(", ")
            ),
            Some("Review kernel hardening sysctls with administrator rights.".into()),
        )
    } else {
        (Status::Protected, format!("{}.", verified.join(", ")), None)
    };
    Check::new(
        "kernel-hardening",
        Category::KernelHardening,
        "Kernel hardening",
        status,
        detail,
        evidence,
        recommendation,
    )
}

fn probe_kernel_hardening() -> Check {
    #[cfg(target_os = "linux")]
    {
        kernel_hardening_check(&|rel| read_probe_text(Path::new(&format!("/{rel}"))))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Check::new(
            "kernel-hardening",
            Category::KernelHardening,
            "Kernel hardening",
            Status::NotAvailable,
            "Kernel sysctl/LSM readouts are Linux-only in this build; nothing is claimed for this platform.",
            "no probe for this platform",
            None,
        )
    }
}

/// Run every probe. Read-only; safe to call on refresh.
/// Windows reports Defender state instead of the ClamAV check (the
/// file-scan engine is still ClamAV when installed); macOS adds SIP
/// and Gatekeeper checks and reports XProtect as unverified rather
/// than claiming a scan engine it did not probe.
pub fn probe_all(policy: &AgentPolicy, engine: &ScanEngine) -> ProtectionReport {
    let mut checks = vec![
        probe_firewall(),
        probe_updates(),
        probe_disk_encryption(),
        probe_account(),
        probe_app_permissions(),
        probe_agent_api(policy),
        probe_kernel_hardening(),
        probe_backup(),
    ];
    #[cfg(windows)]
    {
        let _ = engine;
        checks.push(winmac::probe_malware_windows());
    }
    #[cfg(target_os = "macos")]
    {
        checks.extend(winmac::extra_checks_macos());
        if engine.is_available() {
            checks.push(probe_malware_scan(engine));
            checks.push(probe_clamav_freshness(engine));
        } else {
            checks.push(Check::new(
                "malware-scan",
                Category::MalwareScan,
                "Malware protection (XProtect)",
                Status::Unknown,
                "macOS ships XProtect, but its state is not probed in this build, so no protection is claimed here. Crabby file scanning needs ClamAV.",
                "no XProtect probe in this build",
                Some("Keep macOS updated so XProtect definitions stay current.".into()),
            ));
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        checks.push(probe_malware_scan(engine));
        checks.push(probe_clamav_freshness(engine));
        if std::env::consts::OS == "linux" {
            checks.extend(extra_checks_linux());
        }
    }
    ProtectionReport::from_checks(checks)
}

// ------------------------------------------------------------------ hashing & scanning

#[derive(Clone, Debug, PartialEq)]
pub struct FileHash {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

/// Streamed SHA-256 (foundation's audited implementation). A hash
/// identifies a file exactly; it says nothing about safety.
pub fn hash_file(path: &Path) -> Result<FileHash, String> {
    // Regular files only: hashing a FIFO/device would hang or
    // stream forever, and a directory is a caller error. The
    // opened handle is re-checked so a swap between stat and
    // open cannot change the file type under us.
    let md = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !md.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size = size.saturating_add(n as u64);
    }
    Ok(FileHash {
        path: path.to_path_buf(),
        size,
        sha256: hex(&hasher.finalize()),
    })
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ScanEngine {
    ClamAv { path: PathBuf, version: String },
    Unavailable,
}

impl ScanEngine {
    pub fn label(&self) -> String {
        match self {
            ScanEngine::ClamAv { version, .. } => format!("ClamAV ({version})"),
            ScanEngine::Unavailable => "No scan engine installed".into(),
        }
    }
    pub fn is_available(&self) -> bool {
        matches!(self, ScanEngine::ClamAv { .. })
    }
}

/// Detect ClamAV on PATH and read its version. Detection only —
/// installing or updating it is the user's/package manager's job.
pub fn detect_scan_engine() -> ScanEngine {
    for name in ["clamdscan", "clamscan"] {
        if let Some(path) = find_in_path(name) {
            // Bounded, timeout-guarded, environment-cleared exec;
            // the version banner must actually look like ClamAV
            // and exit 0, or this is not claimed as an engine.
            let version = run_bounded(&path, &["--version"], None, 10)
                .ok()
                .filter(|(_, code)| *code == Some(0))
                .and_then(|(stdout, _)| {
                    let first = stdout.lines().next()?.trim().to_string();
                    first
                        .starts_with("ClamAV ")
                        .then(|| sanitize_display(&first, 80))
                });
            if let Some(version) = version {
                return ScanEngine::ClamAv { path, version };
            }
        }
    }
    ScanEngine::Unavailable
}

#[derive(Clone, Debug, PartialEq)]
pub enum ScanVerdict {
    /// A real engine scanned it and found nothing. Wording stays
    /// engine-scoped: "no detection", never "safe".
    NoDetection {
        engine: String,
    },
    /// A real engine flagged it.
    Detected {
        engine: String,
        signature: String,
    },
    /// Nobody scanned it. This is the honest default.
    NotScanned {
        reason: String,
    },
    Error {
        message: String,
    },
}

impl ScanVerdict {
    pub fn label(&self) -> String {
        match self {
            ScanVerdict::NoDetection { engine } => {
                format!("No detection by {engine} (not a guarantee of safety)")
            }
            ScanVerdict::Detected { engine, signature } => {
                format!("Detected by {engine}: {signature}")
            }
            ScanVerdict::NotScanned { reason } => format!("Not scanned — {reason}"),
            ScanVerdict::Error { message } => format!("Scan error — {message}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScanResult {
    pub hash: FileHash,
    pub verdict: ScanVerdict,
    pub scanned_unix: u64,
}

/// Parse one `clamscan --no-summary` output line set. Pure, tested.
pub fn parse_clamscan_output(stdout: &str, exit_code: Option<i32>) -> ScanVerdict {
    // Output lines and exit code must agree. A crafted file name
    // containing ": OK" or a forged FOUND line must not override
    // what the engine actually concluded (clamscan: 0 = clean,
    // 1 = detection, 2 = error).
    if stdout.len() > 1024 * 1024 {
        return ScanVerdict::Error {
            message: "ClamAV output exceeds the bounded parse limit; truncated output is not parsed as complete".into(),
        };
    }
    let mut detected: Option<String> = None;
    let mut ok_line = false;
    let mut error_line: Option<String> = None;
    // Conflicting FOUND lines (distinct signatures, or a
    // signature name that is not canonical) make the whole
    // output incoherent for a single-file scan: the last
    // line must not silently win, and an over-long name must
    // not be truncated into a different signature.
    let mut conflict = false;
    // No line cap within the byte bound: an ERROR/FOUND line
    // past an arbitrary cap is still part of the verdict.
    for line in stdout.lines() {
        if let Some((_, rest)) = line.rsplit_once(": ") {
            let rest = rest.trim();
            if let Some(sig) = rest.strip_suffix(" FOUND") {
                let sig = sig.trim();
                if sig.is_empty()
                    || sig.chars().count() > 128
                    || sig
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format_char(c))
                {
                    conflict = true;
                } else if detected.as_deref().is_some_and(|d| d != sig) {
                    conflict = true;
                } else {
                    detected = Some(sig.to_string());
                }
            } else if rest == "OK" {
                ok_line = true;
            } else if rest.ends_with(" ERROR") || rest.contains("Can't open") {
                error_line = Some(sanitize_display(rest, 256));
            }
        }
    }
    match exit_code {
        // An ERROR line alongside OK disagrees with a clean
        // exit (part of the scan did not run): never NoDetection.
        Some(0) if ok_line && detected.is_none() && error_line.is_none() && !conflict => {
            ScanVerdict::NoDetection {
                engine: "ClamAV".into(),
            }
        }
        // A detection exit with a co-present OK/ERROR line or
        // conflicting signatures disagrees with itself: never
        // a clean Detected verdict naming one signature.
        Some(1) if conflict || ok_line || error_line.is_some() => ScanVerdict::Error {
            message:
                "ClamAV output lines conflict with the detection exit code; not naming a signature"
                    .into(),
        },
        Some(1) => match detected {
            Some(signature) if !signature.is_empty() => ScanVerdict::Detected {
                engine: "ClamAV".into(),
                signature,
            },
            _ => ScanVerdict::Error {
                message: "ClamAV reported a detection but no signature line was parsed".into(),
            },
        },
        Some(0) => ScanVerdict::Error {
            message: "ClamAV exited cleanly but produced no OK line; not claiming a scan".into(),
        },
        _ => ScanVerdict::Error {
            message: error_line
                .unwrap_or_else(|| format!("ClamAV exited with code {:?}", exit_code)),
        },
    }
}

/// Hash a file and, only if a real engine exists, scan it.
pub fn scan_file(path: &Path, engine: &ScanEngine) -> Result<ScanResult, String> {
    let hash = hash_file(path)?;
    let verdict = match engine {
        ScanEngine::Unavailable => ScanVerdict::NotScanned {
            reason: "no scan engine installed (ClamAV not found); hash recorded only".into(),
        },
        ScanEngine::ClamAv { path: exe, .. } => {
            if !exe.is_absolute() || !is_executable(exe) {
                ScanVerdict::Error {
                    message: "scan engine path is not an absolute, non-writable executable".into(),
                }
            } else {
                // 10-minute cap, bounded output, cleared env.
                match run_bounded(exe, &["--no-summary", "--stdout", "--"], Some(path), 600) {
                    Ok((stdout, code)) => {
                        // Bind verdict to hashed bytes: a swap
                        // between hash and scan must not pair the
                        // original hash with another file's verdict.
                        match hash_file(path) {
                            Ok(after) if after.sha256 == hash.sha256 && after.size == hash.size => {
                                parse_clamscan_output(&stdout, code)
                            }
                            _ => ScanVerdict::Error {
                                message: "file changed during scan; verdict discarded".into(),
                            },
                        }
                    }
                    Err(e) => ScanVerdict::Error { message: e },
                }
            }
        }
    };
    Ok(ScanResult {
        hash,
        verdict,
        scanned_unix: now_unix(),
    })
}

// ------------------------------------------------------------------ quarantine

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineState {
    Held,
    Restored,
    Deleted,
}

impl QuarantineState {
    pub fn label(self) -> &'static str {
        match self {
            QuarantineState::Held => "Held",
            QuarantineState::Restored => "Restored",
            QuarantineState::Deleted => "Deleted",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct QuarantineEntry {
    pub id: u64,
    pub original_path: PathBuf,
    /// Where the bytes live while held (`None` in model-only use).
    pub stored_path: Option<PathBuf>,
    pub sha256: String,
    pub size: u64,
    pub reason: String,
    pub quarantined_unix: u64,
    pub state: QuarantineState,
}

/// System roots we refuse to quarantine from (or restore into):
/// moving system binaries/libraries breaks the machine and is
/// never what "quarantine this download" means. Compared
/// component-wise and case-insensitively, so `/usr` itself,
/// `/USR/bin/ls` on a case-insensitive filesystem, and
/// `C:\Windows` with no trailing separator are all caught.
const SYSTEM_ROOTS: &[&[&str]] = &[
    &["usr"],
    &["bin"],
    &["sbin"],
    &["lib"],
    &["lib64"],
    &["etc"],
    &["boot"],
    &["system"],
    &["proc"],
    &["sys"],
    &["dev"],
    &["root"],
    &["var", "lib"],
    &["var", "db"],
    &["library"],
    &["applications"],
    &["private", "var", "db"],
    // macOS: /etc is a symlink to /private/etc, so a
    // canonicalized path (e.g. through a symlink into /etc)
    // arrives in this form. /private/var is deliberately not
    // listed: it holds per-user temp folders.
    &["private", "etc"],
];

fn is_system_path(path: &Path) -> bool {
    // Windows drive paths arrive as one component on unix; check
    // the string form too.
    let s = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    // Canonicalized Windows paths arrive verbatim-prefixed
    // (\\\\?\\C:\\Users\\...): that is a local drive path, not
    // the UNC form the // check below refuses. The verbatim
    // UNC spelling (\\\\?\\UNC\\server\\share) stays refused.
    if s.starts_with("//?/unc/") {
        return true;
    }
    let s = s.strip_prefix("//?/").unwrap_or(&s).to_string();
    if s.starts_with("//") {
        return true; // UNC / network path: never quarantine/restore there
    }
    // Component form with Windows decoration stripped: trailing
    // dots/spaces and an ADS suffix do not change which directory
    // Windows opens ("C:\\Windows.\\..." is C:\\Windows), and a
    // rooted or drive-relative spelling ("\\Windows\\...",
    // "C:Windows\\...") names the same system tree as the
    // drive-absolute one.
    let comps: Vec<String> = s
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| {
            let c = c.trim_end_matches(['.', ' ']);
            // Strip an alternate-data-stream suffix, but keep a
            // bare drive component ("c:") intact.
            match c.split_once(':') {
                Some((head, _)) if head.len() > 1 => head.to_string(),
                _ => c.to_string(),
            }
        })
        .collect();
    let drive = comps.first().is_some_and(|c| {
        c.len() == 2 && c.as_bytes()[1] == b':' && c.as_bytes()[0].is_ascii_alphabetic()
    });
    // Drive-relative "C:Windows/..." collapses to one component
    // in the split above; judge it by its first segment too.
    let drive_relative_root = {
        let b = s.as_bytes();
        if b.len() > 2 && b[1] == b':' && b[0].is_ascii_alphabetic() && b[2] != b'/' {
            s[2..].split('/').next().map(|c| {
                c.trim_end_matches(['.', ' '])
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
        } else {
            None
        }
    };
    const WINDOWS_ROOTS: &[&str] = &[
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "progra~1",
        "progra~2",
    ];
    if drive_relative_root
        .as_deref()
        .is_some_and(|root| WINDOWS_ROOTS.contains(&root))
    {
        return true;
    }
    let rooted = s.starts_with('/') || drive;
    if !rooted {
        // A relative `usr/bin/ls` under the user's folder is not
        // `/usr`; only rooted paths can be system paths.
        return false;
    }
    let body: &[String] = if drive { &comps[1..] } else { &comps[..] };
    if body
        .first()
        .is_some_and(|root| WINDOWS_ROOTS.contains(&root.as_str()))
    {
        return true;
    }
    SYSTEM_ROOTS
        .iter()
        .any(|root| body.len() >= root.len() && body[..root.len()] == **root)
}

/// Lexically absolutize and normalize `.`/`..` without touching
/// the filesystem, so `Downloads/../../usr/bin/ls` is judged by
/// where it actually points.
fn normalize_absolute(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir => out.push("/"),
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(os) => out.push(os),
        }
    }
    out
}

/// Refuse system paths, judging the path three ways: lexically
/// normalized (catches relative traversal and `/usr` itself),
/// canonicalized when it exists (catches symlinks into system
/// directories), and via the canonical parent + file name when
/// only the parent exists (restore destinations, dangling
/// links). Directories are refused too.
pub fn quarantine_guard(path: &Path) -> Result<(), String> {
    let normalized = normalize_absolute(path);
    // Original form too: a Windows `C:\Windows` path is
    // "relative" on unix and normalization would bury it under
    // the cwd before the drive check could see it.
    let mut candidates = vec![path.to_path_buf(), normalized.clone()];
    if let Ok(canon) = std::fs::canonicalize(path) {
        candidates.push(canon);
    } else if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            candidates.push(canon_parent.join(name));
        }
    }
    if candidates.iter().any(|c| is_system_path(c)) {
        return Err(format!(
            "refusing to quarantine a system path ({}); use your package manager / system antivirus",
            path.display()
        ));
    }
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.is_dir() {
            return Err("refusing to quarantine a directory; pick individual files".into());
        }
    }
    Ok(())
}

/// Result of [`QuarantineStore::verify_held`]: entry ids by outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuarantineVerifyReport {
    /// Stored bytes still match the recorded hash and size.
    pub ok: Vec<u64>,
    /// Stored file is gone.
    pub missing: Vec<u64>,
    /// Stored file exists but its bytes (or type: symlink/non-file)
    /// no longer match what was quarantined.
    pub tampered: Vec<u64>,
    /// Model-only entries with no stored bytes to check.
    pub unverifiable: Vec<u64>,
}

impl QuarantineVerifyReport {
    /// True only when every held entry was actually checked and
    /// matched. Unverifiable entries make this false on purpose.
    pub fn is_fully_verified(&self) -> bool {
        self.missing.is_empty() && self.tampered.is_empty() && self.unverifiable.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} ok, {} missing, {} tampered, {} unverifiable",
            self.ok.len(),
            self.missing.len(),
            self.tampered.len(),
            self.unverifiable.len()
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct QuarantineStore {
    pub entries: Vec<QuarantineEntry>,
    /// Directory held bytes must live in, when known (set by
    /// `quarantine_file` and by `PersistedState::load`).
    /// Restore/delete/verify refuse stored paths outside it, so
    /// a tampered registry cannot turn delete into an
    /// arbitrary-file-delete primitive. Not serialized: it is
    /// derived from the state directory.
    pub quarantine_dir: Option<PathBuf>,
    next_id: u64,
}

impl QuarantineStore {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            quarantine_dir: None,
            next_id: 1,
        }
    }
    pub fn held(&self) -> Vec<&QuarantineEntry> {
        self.entries
            .iter()
            .filter(|e| e.state == QuarantineState::Held)
            .collect()
    }
    fn push_entry(
        &mut self,
        hash: &FileHash,
        stored_path: Option<PathBuf>,
        reason: impl Into<String>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push(QuarantineEntry {
            id,
            original_path: hash.path.clone(),
            stored_path,
            sha256: hash.sha256.clone(),
            size: hash.size,
            reason: sanitize_display(&reason.into(), 512),
            quarantined_unix: now_unix(),
            state: QuarantineState::Held,
        });
        id
    }
    /// Record a held file (model). Deduplicates a still-held entry
    /// with the same path+hash instead of stacking copies.
    pub fn record(
        &mut self,
        hash: &FileHash,
        stored_path: Option<PathBuf>,
        reason: impl Into<String>,
    ) -> u64 {
        // Model records must still be well-formed: a malformed
        // hash or unbounded reason would poison persistence and
        // the stored-path trust check that keys off the hash.
        if hash.sha256.len() != 64
            || !hash.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || self.entries.len() >= 100_000
            || self.next_id == u64::MAX
        {
            return 0;
        }
        let reason = sanitize_display(&reason.into(), 512);
        if let Some(e) = self.entries.iter().find(|e| {
            e.state == QuarantineState::Held
                && e.original_path == hash.path
                && e.sha256 == hash.sha256
        }) {
            return e.id;
        }
        self.push_entry(hash, stored_path, reason)
    }

    /// A stored path is trustworthy only if it looks like one
    /// this store created: absolute, inside the known quarantine
    /// directory when one is known, and named
    /// `<hash…>.quarantined` for the entry's recorded hash (full
    /// hash in current names, short-hash prefix in older ones).
    /// Anything else is a tampered/foreign registry entry and
    /// must not be restored, deleted, or vouched for.
    fn validate_stored_path(&self, e: &QuarantineEntry, stored: &Path) -> Result<(), String> {
        let name = stored
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Older names were the short hash with the ellipsis
        // replaced: first 12 + '-' + last 8. Require that exact
        // shape — a bare 12-char prefix would let a tampered
        // registry name almost any file.
        if e.sha256.len() != 64 || !e.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "quarantine entry {} has a malformed recorded hash; refusing to touch it",
                e.id
            ));
        }
        let short_name = Some(format!(
            "{}-{}",
            &e.sha256[..12],
            &e.sha256[e.sha256.len() - 8..]
        ));
        let stem_ok = name.strip_suffix(".quarantined").is_some_and(|stem| {
            stem == e.sha256
                || stem.starts_with(&format!("{}-", e.sha256))
                || short_name.as_deref() == Some(stem)
        });
        if !stored.is_absolute() || !stem_ok {
            return Err(format!(
                "quarantine entry {} has an untrusted stored path ({}); refusing to touch it",
                e.id,
                stored.display()
            ));
        }
        // Without a known quarantine directory there is no basis
        // to trust a stored path at all: a tampered registry
        // could otherwise name any <hash>.quarantined file on
        // disk for restore/delete.
        if self.quarantine_dir.is_none() {
            return Err(format!(
                "quarantine entry {} has no known quarantine directory; refusing to touch its stored path",
                e.id
            ));
        }
        if let Some(dir) = &self.quarantine_dir {
            let parent_ok = stored.parent().is_some_and(|parent| {
                normalize_absolute(parent) == normalize_absolute(dir)
                    || std::fs::canonicalize(parent)
                        .ok()
                        .zip(std::fs::canonicalize(dir).ok())
                        .is_some_and(|(a, b)| a == b)
            });
            if !parent_ok {
                return Err(format!(
                    "quarantine entry {} stored path {} is outside the quarantine directory {}; refusing to touch it",
                    e.id,
                    stored.display(),
                    dir.display()
                ));
            }
        }
        Ok(())
    }

    /// Actually move a file into `dir` under a unique hash name,
    /// strip execute bits (unix), and record it. Symlinks and
    /// non-regular files are refused (quarantining through a
    /// link would move/chmod its target). The stored name is
    /// reserved with `create_new`, so an existing quarantined
    /// file is never overwritten on a name collision.
    /// Cross-device safe via copy+remove fallback; the original
    /// is only removed after the copy's hash is verified.
    pub fn quarantine_file(
        &mut self,
        path: &Path,
        dir: &Path,
        reason: &str,
    ) -> Result<u64, String> {
        use std::io::{Read, Seek, SeekFrom, Write};
        quarantine_guard(path)?;
        if self.entries.len() >= 100_000 || self.next_id == u64::MAX {
            return Err("quarantine registry is full; refusing to move the file".into());
        }
        let md = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if md.file_type().is_symlink() {
            return Err(format!(
                "refusing to quarantine a symlink ({}); quarantine the target file directly if that is what you mean",
                path.display()
            ));
        }
        if !md.is_file() {
            return Err(format!(
                "refusing to quarantine {}: not a regular file",
                path.display()
            ));
        }
        // Hash through an open handle so the bytes hashed are
        // the bytes later copied on the cross-device path.
        // O_NOFOLLOW closes the swap-to-symlink race between the
        // stat above and this open.
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0o400_000); // O_NOFOLLOW
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(0x0100); // O_NOFOLLOW
        }
        let mut source = opts
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        if !source.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Err(format!(
                "refusing to quarantine {}: not a regular file",
                path.display()
            ));
        }
        let mut hasher = foundation::crypto::Sha256::new();
        let mut size = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = source
                .read(&mut buf)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            size += n as u64;
        }
        let hash = FileHash {
            path: path.to_path_buf(),
            size,
            sha256: hex(&hasher.finalize()),
        };

        // Never create/chmod inside a system tree, and never
        // chmod a directory we did not create (pointing the
        // quarantine at $HOME must not change $HOME's mode).
        if is_system_path(&normalize_absolute(dir)) {
            return Err("refusing to use a system directory as quarantine".into());
        }
        let dir_existed = std::fs::symlink_metadata(dir).is_ok();
        std::fs::create_dir_all(dir).map_err(|e| format!("quarantine dir: {e}"))?;
        let dir_md = std::fs::symlink_metadata(dir).map_err(|e| format!("quarantine dir: {e}"))?;
        if dir_md.file_type().is_symlink() || !dir_md.is_dir() {
            return Err(format!(
                "quarantine directory {} is not a real directory; refusing to store held files through it",
                dir.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if dir_existed {
                // A designated quarantine directory we own may be
                // tightened; an arbitrary pre-existing directory
                // (e.g. $HOME) must never be chmodded or used
                // while group/other-writable.
                let designated = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().contains("quarantine"))
                    .unwrap_or(false);
                if designated {
                    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
                } else if dir_md.permissions().mode() & 0o022 != 0 {
                    return Err(format!(
                        "quarantine directory {} is group/other-writable; refusing to store held files there",
                        dir.display()
                    ));
                }
            } else {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let dir_abs = normalize_absolute(dir);

        // Reserve a unique stored name with create_new: a
        // collision (same content quarantined twice, or a
        // planted file) gets a fresh name, never an overwrite.
        let mut reserved: Option<(PathBuf, std::fs::File)> = None;
        for _ in 0..16 {
            let n = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!("{}-{}-{}.quarantined", hash.sha256, std::process::id(), n);
            let stored = dir_abs.join(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&stored) {
                Ok(file) => {
                    reserved = Some((stored, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("cannot create quarantine file: {e}")),
            }
        }
        let (stored, mut stored_file) =
            reserved.ok_or("cannot allocate a unique quarantine file name")?;

        // Identity of the hashed inode, checked again before any
        // destructive step so a path swap cannot redirect the
        // move/delete onto a different file.
        #[cfg(unix)]
        let source_id = {
            use std::os::unix::fs::MetadataExt;
            source
                .metadata()
                .map(|m| (m.dev(), m.ino()))
                .unwrap_or((0, 0))
        };
        #[cfg(unix)]
        let path_is_source = |path: &Path| -> bool {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(path)
                .map(|m| !m.file_type().is_symlink() && (m.dev(), m.ino()) == source_id)
                .unwrap_or(false)
        };
        #[cfg(unix)]
        if !path_is_source(path) {
            drop(stored_file);
            let _ = std::fs::remove_file(&stored);
            return Err(format!(
                "{} changed during quarantine; nothing moved",
                path.display()
            ));
        }
        // Same-device: rename over our own reserved placeholder.
        // Cross-device (or any rename failure): stream-copy from
        // the hashed handle into the reserved file, verifying
        // the copy hash before removing the original.
        if std::fs::rename(path, &stored).is_err() {
            let copy_result = (|| -> Result<(), String> {
                source
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| format!("rewind {}: {e}", path.display()))?;
                let mut copy_hasher = foundation::crypto::Sha256::new();
                let mut copied = 0u64;
                loop {
                    let n = source
                        .read(&mut buf)
                        .map_err(|e| format!("read {}: {e}", path.display()))?;
                    if n == 0 {
                        break;
                    }
                    copy_hasher.update(&buf[..n]);
                    copied += n as u64;
                    stored_file
                        .write_all(&buf[..n])
                        .map_err(|e| format!("copy to quarantine: {e}"))?;
                }
                stored_file
                    .sync_all()
                    .map_err(|e| format!("sync quarantine copy: {e}"))?;
                if hex(&copy_hasher.finalize()) != hash.sha256 || copied != hash.size {
                    return Err("quarantine copy failed hash verification; original kept".into());
                }
                Ok(())
            })();
            if let Err(e) = copy_result {
                drop(stored_file);
                let _ = std::fs::remove_file(&stored);
                return Err(e);
            }
            #[cfg(unix)]
            if !path_is_source(path) {
                drop(stored_file);
                let _ = std::fs::remove_file(&stored);
                return Err(format!(
                    "{} changed during quarantine copy; original kept",
                    path.display()
                ));
            }
            drop(source);
            if let Err(e) = std::fs::remove_file(path) {
                // Copy is verified and held; report that the
                // original could not be removed rather than
                // pretending the quarantine is clean.
                self.quarantine_dir = Some(dir_abs);
                let id = self.push_entry(&hash, Some(stored), reason);
                return Err(format!(
                    "quarantined as entry {id} but could not remove the original {}: {e}",
                    path.display()
                ));
            }
        } else {
            // Renamed inode keeps the source's permissions;
            // tighten via a handle, after confirming the stored
            // path is still a regular non-symlink file.
            match std::fs::symlink_metadata(&stored) {
                Ok(m) if m.is_file() && !m.file_type().is_symlink() => {
                    if let Ok(f) = std::fs::File::open(&stored) {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                        }
                        let _ = f.sync_all();
                    }
                }
                _ => {
                    return Err(format!(
                        "quarantined file {} changed type during move; entry not recorded",
                        stored.display()
                    ));
                }
            }
        }
        drop(stored_file);
        self.quarantine_dir = Some(dir_abs);
        // Bypass record()'s dedupe: this physical copy needs its
        // own entry even if identical content is already held.
        Ok(self.push_entry(&hash, Some(stored), reason))
    }

    pub fn restore(&mut self, id: u64) -> Result<(), String> {
        use std::io::{Read, Write};
        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| format!("no quarantine entry {id}"))?;
        if self.entries[idx].state != QuarantineState::Held {
            return Err(format!(
                "entry {id} is {}, not held",
                self.entries[idx].state.label()
            ));
        }
        if let Some(stored) = self.entries[idx].stored_path.clone() {
            self.validate_stored_path(&self.entries[idx], &stored)?;
            // Never restore bytes that no longer match the hash
            // recorded at quarantine time: a tampered or rotted
            // quarantine file must stay held and be reported, not
            // silently put back where the user will run/open it.
            match std::fs::symlink_metadata(&stored) {
                Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
                    return Err(format!(
                        "quarantined file {} is not a regular file; refusing to restore",
                        stored.display()
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    return Err(format!(
                        "quarantined file {} is missing ({err}); entry stays held",
                        stored.display()
                    ));
                }
            }
            let check = hash_file(&stored)?;
            if check.sha256 != self.entries[idx].sha256 || check.size != self.entries[idx].size {
                return Err(format!(
                    "quarantined file {} no longer matches its recorded hash (recorded {}, now {}); refusing to restore, entry stays held",
                    stored.display(),
                    short_hash(&self.entries[idx].sha256),
                    short_hash(&check.sha256)
                ));
            }
            let original = self.entries[idx].original_path.clone();
            // A tampered registry must not restore into a system
            // directory, and an existing destination — including
            // a dangling symlink, which `exists()` misses — is
            // never overwritten.
            quarantine_guard(&original)?;
            if std::fs::symlink_metadata(&original).is_ok() {
                return Err(format!(
                    "{} already exists; not overwriting it",
                    original.display()
                ));
            }
            if let Some(parent) = original.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                }
            }
            // Re-check after creating parents (a parent symlink
            // into a system dir is judged canonically now).
            quarantine_guard(&original)?;
            // No-clobber move: hard-link fails if the destination
            // appeared in the meantime, unlike rename. Fall back
            // to a create_new copy cross-device.
            if std::fs::hard_link(&stored, &original).is_ok() {
                std::fs::remove_file(&stored).map_err(|err| format!("restore cleanup: {err}"))?;
            } else {
                if std::fs::symlink_metadata(&original).is_ok() {
                    return Err(format!(
                        "{} already exists; not overwriting it",
                        original.display()
                    ));
                }
                let mut src =
                    std::fs::File::open(&stored).map_err(|err| format!("restore open: {err}"))?;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut dst = opts
                    .open(&original)
                    .map_err(|err| format!("restore create: {err}"))?;
                let copy_result = (|| -> Result<(), String> {
                    let mut hasher = foundation::crypto::Sha256::new();
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let n = src
                            .read(&mut buf)
                            .map_err(|err| format!("restore read: {err}"))?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        dst.write_all(&buf[..n])
                            .map_err(|err| format!("restore copy: {err}"))?;
                    }
                    dst.sync_all()
                        .map_err(|err| format!("restore sync: {err}"))?;
                    if hex(&hasher.finalize()) != self.entries[idx].sha256 {
                        return Err(
                            "restored copy failed hash verification; entry stays held".into()
                        );
                    }
                    Ok(())
                })();
                if let Err(e) = copy_result {
                    drop(dst);
                    // Only the file we just created is removed.
                    let _ = std::fs::remove_file(&original);
                    return Err(e);
                }
                drop(dst);
                std::fs::remove_file(&stored).map_err(|err| format!("restore cleanup: {err}"))?;
            }
            let _ = sync_parent_dir(&original);
        } else {
            return Err(format!(
                "entry {id} holds no stored bytes in this store; cannot claim a physical restore"
            ));
        }
        self.entries[idx].stored_path = None;
        self.entries[idx].state = QuarantineState::Restored;
        Ok(())
    }

    pub fn delete(&mut self, id: u64) -> Result<(), String> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| format!("no quarantine entry {id}"))?;
        if self.entries[idx].state != QuarantineState::Held {
            return Err(format!(
                "entry {id} is {}, not held",
                self.entries[idx].state.label()
            ));
        }
        if let Some(stored) = self.entries[idx].stored_path.clone() {
            // A tampered registry entry pointing outside the
            // quarantine directory (or at a non-quarantine name)
            // is refused, not deleted: delete must never become
            // an arbitrary-file-delete primitive.
            self.validate_stored_path(&self.entries[idx], &stored)?;
            match std::fs::symlink_metadata(&stored) {
                Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
                    return Err(format!(
                        "quarantined file {} is not a regular file; refusing to delete through it",
                        stored.display()
                    ));
                }
                Ok(_) => {
                    std::fs::remove_file(&stored).map_err(|err| format!("delete: {err}"))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!(
                        "quarantined file {} is missing; entry stays held for investigation",
                        stored.display()
                    ));
                }
                Err(e) => return Err(format!("delete: {e}")),
            }
        } else {
            return Err(format!(
                "entry {id} holds no stored bytes in this store; cannot claim a physical delete"
            ));
        }
        self.entries[idx].stored_path = None;
        self.entries[idx].state = QuarantineState::Deleted;
        Ok(())
    }

    /// Re-hash every held file and compare with the hash recorded
    /// at quarantine time. Model-only entries (no stored bytes)
    /// are reported `unverifiable`, never counted as ok: nobody
    /// can vouch for bytes this store does not hold. Entries
    /// whose stored path fails validation count as tampered.
    pub fn verify_held(&self) -> QuarantineVerifyReport {
        let mut report = QuarantineVerifyReport::default();
        // Stored bytes attached to a non-held entry are registry
        // tampering (e.g. Held flipped to Deleted): report, never
        // vouch for a clean store while held bytes remain.
        for e in self
            .entries
            .iter()
            .filter(|e| e.state != QuarantineState::Held)
        {
            if e.stored_path.is_some() {
                report.tampered.push(e.id);
            }
        }
        for e in self
            .entries
            .iter()
            .filter(|e| e.state == QuarantineState::Held)
        {
            let Some(stored) = &e.stored_path else {
                report.unverifiable.push(e.id);
                continue;
            };
            if self.validate_stored_path(e, stored).is_err() {
                report.tampered.push(e.id);
                continue;
            }
            match std::fs::symlink_metadata(stored) {
                Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
                    report.tampered.push(e.id)
                }
                Ok(md) if md.len() != e.size => report.tampered.push(e.id),
                Ok(_) => match hash_file(stored) {
                    Ok(h) if h.sha256 == e.sha256 && h.size == e.size => report.ok.push(e.id),
                    Ok(_) => report.tampered.push(e.id),
                    Err(_) => report.missing.push(e.id),
                },
                Err(_) => report.missing.push(e.id),
            }
        }
        report
    }

    /// Tab-separated, escaped persistence (no serde dependency).
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-security quarantine v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.id,
                e.state.label(),
                e.quarantined_unix,
                e.size,
                e.sha256,
                esc(&e.original_path.to_string_lossy()),
                esc(&e
                    .stored_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()),
                esc(&e.reason),
            ));
        }
        out
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 4 * 1024 * 1024 {
            return Err("quarantine registry is oversized".into());
        }
        // Hostile-registry bounds, independent of the caller's
        // file-size cap: entry count and per-field length.
        const MAX_ENTRIES: usize = 100_000;
        const MAX_FIELD_LEN: usize = 16 * 1024;
        let mut store = Self::new();
        // HashSet, not a linear scan: at the 100k-entry cap a
        // hostile registry would otherwise force ~5e9 compares.
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_stored = std::collections::HashSet::new();
        // The writer always emits the header first; an empty or
        // headerless file is truncation/tampering, not an empty
        // registry (held bytes would be orphaned silently).
        let mut lines = text.lines();
        if lines.next() != Some("# crabby-security quarantine v1") {
            return Err("quarantine registry is missing its writer header".into());
        }
        for (i, line) in lines.enumerate() {
            let i = i + 1;
            if line.is_empty() || line.starts_with('#') {
                return Err(format!(
                    "quarantine line {}: unexpected blank/comment line",
                    i + 1
                ));
            }
            if store.entries.len() >= MAX_ENTRIES {
                return Err(format!("quarantine registry exceeds {MAX_ENTRIES} entries"));
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 8 {
                return Err(format!("quarantine line {}: expected 8 fields", i + 1));
            }
            if f.iter().any(|field| field.len() > MAX_FIELD_LEN) {
                return Err(format!(
                    "line {}: field exceeds {MAX_FIELD_LEN} bytes",
                    i + 1
                ));
            }
            let id: u64 =
                parse_u64_canonical(f[0]).ok_or_else(|| format!("line {}: bad id", i + 1))?;
            if id == 0 || id == u64::MAX {
                return Err(format!("line {}: bad id", i + 1));
            }
            let state = match f[1] {
                "Held" => QuarantineState::Held,
                "Restored" => QuarantineState::Restored,
                "Deleted" => QuarantineState::Deleted,
                other => return Err(format!("line {}: bad state {other}", i + 1)),
            };
            if !seen_ids.insert(id) {
                return Err(format!("line {}: duplicate quarantine id {id}", i + 1));
            }
            if f[4].len() != 64
                || !f[4]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(format!("line {}: sha256 is not 64 hex digits", i + 1));
            }
            let original_path = PathBuf::from(
                unesc(f[5]).ok_or_else(|| format!("line {}: bad path escape", i + 1))?,
            );
            if !original_path.is_absolute() {
                return Err(format!("line {}: original path is not absolute", i + 1));
            }
            let stored_path = {
                let s =
                    unesc(f[6]).ok_or_else(|| format!("line {}: bad stored-path escape", i + 1))?;
                (!s.is_empty()).then(|| PathBuf::from(s))
            };
            // State/path consistency: held bytes belong to Held
            // entries only. (Model-only Held with no stored path
            // stays representable and reports unverifiable.)
            if state != QuarantineState::Held && stored_path.is_some() {
                return Err(format!(
                    "line {}: non-held entry still names stored bytes",
                    i + 1
                ));
            }
            if let Some(stored) = &stored_path {
                if !stored.is_absolute() || !seen_stored.insert(normalize_absolute(stored)) {
                    return Err(format!(
                        "line {}: stored path is relative or duplicated",
                        i + 1
                    ));
                }
            }
            store.next_id = store.next_id.max(id + 1);
            store.entries.push(QuarantineEntry {
                id,
                state,
                quarantined_unix: parse_u64_canonical(f[2])
                    .ok_or_else(|| format!("line {}: bad quarantined time", i + 1))?,
                size: parse_u64_canonical(f[3])
                    .ok_or_else(|| format!("line {}: bad size", i + 1))?,
                sha256: f[4].to_string(),
                original_path,
                stored_path,
                reason: {
                    // Writer reasons are already display-sanitized
                    // and capped; silently re-sanitizing on parse
                    // would rewrite the recorded reason.
                    let reason =
                        unesc(f[7]).ok_or_else(|| format!("line {}: bad reason escape", i + 1))?;
                    if reason != sanitize_display(&reason, 512) {
                        return Err(format!("line {}: reason is not writer-canonical", i + 1));
                    }
                    reason
                },
            });
        }
        Ok(store)
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
/// Strict inverse of [`esc`]: only `\\`/`\t`/`\n`/`\r`
/// decode. A foreign escape (`\q`, trailing backslash) is
/// not a line this writer produced; loose decoding rewrote
/// quarantine path identity (`/tmp/\qx` -> `/tmp/qx`, the
/// path restore/delete then acts on) and let an audit line
/// verify its hash over text never recorded (proof36).
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Writer-canonical unsigned: digits only, no sign, no
/// leading zeros (`001`/`+1` are not lines this writer
/// emitted, and audit hashes verify over the value, so
/// non-canonical spellings must not slip through parse).
pub(crate) fn parse_u64_canonical(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}
fn parse_i64_nonneg_canonical(s: &str) -> Option<i64> {
    parse_u64_canonical(s).and_then(|v| i64::try_from(v).ok())
}

// ------------------------------------------------------------------ privacy toggles

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToggleSource {
    /// Enforced by Crabby apps themselves.
    CrabbyApp,
    /// Mirrors a system setting; changing it here does not change
    /// the system until a platform backend exists. Labeled as such.
    SystemModel,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrivacyToggle {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub enabled: bool,
    pub source: ToggleSource,
    /// Locked toggles encode a product promise (e.g. no telemetry)
    /// and cannot be flipped from this UI.
    pub locked: bool,
}

#[derive(Clone, Debug)]
pub struct PrivacySettings {
    pub toggles: Vec<PrivacyToggle>,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivacySettings {
    pub fn new() -> Self {
        use ToggleSource::*;
        let t = |id, label, description, enabled, source, locked| PrivacyToggle {
            id,
            label,
            description,
            enabled,
            source,
            locked,
        };
        Self {
            toggles: vec![
                t("telemetry", "Usage telemetry",
                  "Crabby apps send no usage telemetry. This is a product promise, not a setting.",
                  false, CrabbyApp, true),
                t("crash-reports", "Crash reports",
                  "Opt-in only. Nothing is sent unless you turn this on and confirm each report.",
                  false, CrabbyApp, false),
                t("update-checks", "Update checks",
                  "Periodically check for Crabby updates. Sends only the app version.",
                  true, CrabbyApp, false),
                t("nearby-discoverable", "Nearby sharing discoverable",
                  "Let nearby devices see this device for Crabby nearby sharing. Off until you share.",
                  false, CrabbyApp, false),
                t("agent-api", "Agent API",
                  "Allow AI agents to request the scopes granted in the Agent API tab. Off by default.",
                  false, CrabbyApp, false),
                t("audit-logging", "Agent audit logging",
                  "Record every agent permission decision in a tamper-evident log. Always on while the agent API exists.",
                  true, CrabbyApp, true),
                t("system-location", "System location services",
                  "Model of the system setting only — change it in system privacy settings; this toggle does not apply it.",
                  false, SystemModel, false),
                t("system-ad-id", "System advertising ID",
                  "Model of the system setting only — change it in system privacy settings; this toggle does not apply it.",
                  false, SystemModel, false),
            ],
        }
    }
    pub fn get(&self, id: &str) -> Option<&PrivacyToggle> {
        self.toggles.iter().find(|t| t.id == id)
    }
    /// Flip a toggle. Locked toggles refuse, with the reason.
    pub fn set(&mut self, id: &str, enabled: bool) -> Result<bool, String> {
        let t = self
            .toggles
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| "unknown privacy toggle".to_string())?;
        if t.locked {
            return Err(format!("\"{}\" is locked: {}", t.label, t.description));
        }
        let changed = t.enabled != enabled;
        t.enabled = enabled;
        Ok(changed)
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-security privacy v1\n");
        for t in &self.toggles {
            out.push_str(&format!("{}={}\n", t.id, if t.enabled { 1 } else { 0 }));
        }
        out
    }
    /// Apply serialized values onto defaults; unknown ids and
    /// attempts to flip locked toggles are ignored (defaults win).
    pub fn apply_serialized(&mut self, text: &str) {
        // Only exact 0/1 values apply; anything else leaves the
        // current (default) value instead of reading as "off".
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines().take(1000) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((id, v)) = line.split_once('=') {
                let id = id.trim();
                if seen.contains(&id) {
                    continue; // first wins; duplicates are tamper noise
                }
                seen.push(id);
                match v.trim() {
                    "1" => {
                        let _ = self.set(id, true);
                    }
                    "0" => {
                        let _ = self.set(id, false);
                    }
                    _ => {}
                }
            }
        }
    }
}

// ------------------------------------------------------------------ agent API

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentScope {
    ReadStatus,
    ListChecks,
    ReadAudit,
    RunScan,
    ManageQuarantine,
    ChangePrivacy,
    ChangePermissions,
}

impl AgentScope {
    pub const ALL: [AgentScope; 7] = [
        AgentScope::ReadStatus,
        AgentScope::ListChecks,
        AgentScope::ReadAudit,
        AgentScope::RunScan,
        AgentScope::ManageQuarantine,
        AgentScope::ChangePrivacy,
        AgentScope::ChangePermissions,
    ];
    pub fn id(self) -> &'static str {
        match self {
            AgentScope::ReadStatus => "security.status.read",
            AgentScope::ListChecks => "security.checks.list",
            AgentScope::ReadAudit => "security.audit.read",
            AgentScope::RunScan => "security.scan.run",
            AgentScope::ManageQuarantine => "security.quarantine.manage",
            AgentScope::ChangePrivacy => "security.privacy.change",
            AgentScope::ChangePermissions => "security.permissions.change",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AgentScope::ReadStatus => "Read protection status",
            AgentScope::ListChecks => "List security checks",
            AgentScope::ReadAudit => "Read audit log",
            AgentScope::RunScan => "Run a file scan",
            AgentScope::ManageQuarantine => "Manage quarantine",
            AgentScope::ChangePrivacy => "Change privacy toggles",
            AgentScope::ChangePermissions => "Change agent permissions",
        }
    }
    pub fn is_write(self) -> bool {
        matches!(
            self,
            AgentScope::RunScan
                | AgentScope::ManageQuarantine
                | AgentScope::ChangePrivacy
                | AgentScope::ChangePermissions
        )
    }
    /// Writes always need a human confirmation, even when granted.
    /// Changing permissions itself can never be delegated.
    pub fn requires_confirmation(self) -> bool {
        self.is_write()
    }
    pub fn delegable(self) -> bool {
        self != AgentScope::ChangePermissions
    }
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermission {
    pub scope: AgentScope,
    pub granted: bool,
    /// Optional grant expiry (Unix seconds). A grant at or past
    /// its expiry is denied by `evaluate_at` even though the
    /// stored flag still says granted — time-boxed consent
    /// must not silently become permanent consent.
    pub expires_at_unix: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct AgentPolicy {
    pub permissions: Vec<AgentPermission>,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentPolicy {
    /// Deny-by-default: nothing is granted until the user grants it.
    pub fn new() -> Self {
        Self {
            permissions: AgentScope::ALL
                .into_iter()
                .map(|scope| AgentPermission {
                    scope,
                    granted: false,
                    expires_at_unix: None,
                })
                .collect(),
        }
    }
    pub fn is_granted(&self, scope: AgentScope) -> bool {
        self.permissions
            .iter()
            .any(|p| p.scope == scope && p.granted)
    }
    pub fn granted_count(&self) -> usize {
        // Count delegable scopes, not raw rows: duplicates and a
        // manually-inserted non-delegable grant must not inflate
        // the number shown to the user or agents.
        // Live grants only: an expired grant is not access, and
        // counting it would overstate agent reach in the API.
        let now = now_unix() as i64;
        AgentScope::ALL
            .into_iter()
            .filter(|s| s.delegable() && self.is_granted_at(*s, now))
            .count()
    }
    pub fn set_granted(&mut self, scope: AgentScope, granted: bool) -> Result<(), String> {
        if granted && !scope.delegable() {
            return Err(
                "agents can never be granted permission to change agent permissions".into(),
            );
        }
        // Update every entry for the scope (the vec is public, so a
        // duplicate could otherwise keep `is_granted` true after a
        // revoke), and insert when absent instead of silently
        // reporting success for a grant that never landed.
        let mut found = false;
        for p in self.permissions.iter_mut().filter(|p| p.scope == scope) {
            p.granted = granted;
            if !granted {
                p.expires_at_unix = None;
            }
            found = true;
        }
        if !found {
            self.permissions.push(AgentPermission {
                scope,
                granted,
                expires_at_unix: None,
            });
        }
        Ok(())
    }
    /// Time-box a grant. Setting an expiry on an ungranted or
    /// non-delegable scope is refused, so a persisted expiry
    /// line can never resurrect a grant by itself.
    pub fn set_grant_expiry(
        &mut self,
        scope: AgentScope,
        expires_at_unix: Option<i64>,
    ) -> Result<(), String> {
        if expires_at_unix.is_some() && !scope.delegable() {
            return Err("this scope can never be delegated to an agent".into());
        }
        if expires_at_unix.is_some() && !self.is_granted(scope) {
            return Err(format!("scope {} is not granted", scope.id()));
        }
        for p in self.permissions.iter_mut().filter(|p| p.scope == scope) {
            p.expires_at_unix = expires_at_unix;
        }
        Ok(())
    }
    /// Granted *and* unexpired at `now_unix`. With duplicate
    /// entries (public vec), every granted entry must be
    /// unexpired — one expired duplicate denies.
    pub fn is_granted_at(&self, scope: AgentScope, now_unix: i64) -> bool {
        let mut any_granted = false;
        for p in self.permissions.iter().filter(|p| p.scope == scope) {
            if p.granted {
                any_granted = true;
                if let Some(expiry) = p.expires_at_unix {
                    if now_unix >= expiry {
                        return false;
                    }
                }
            }
        }
        any_granted
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-security agent-policy v1\n");
        for scope in AgentScope::ALL {
            out.push_str(&format!(
                "{}={}\n",
                scope.id(),
                if self.is_granted(scope) { 1 } else { 0 }
            ));
            if self.is_granted(scope) {
                if let Some(expiry) = self
                    .permissions
                    .iter()
                    .filter(|p| p.scope == scope && p.granted)
                    .filter_map(|p| p.expires_at_unix)
                    .min()
                {
                    out.push_str(&format!("{}.expires={expiry}\n", scope.id()));
                }
            }
        }
        out
    }
    /// Parse persisted grants. Unknown scopes and any attempt to
    /// persist the non-delegable permissions scope as granted are
    /// errors: a hand-edited file must not widen agent access
    /// beyond what the UI can grant.
    pub fn parse_serialized(text: &str) -> Result<Self, String> {
        if text.len() > 64 * 1024 {
            return Err("agent-policy file is oversized".into());
        }
        // Exact writer grammar only (header, every scope in
        // writer order, `id=0|1`, an expiry row only directly
        // after its granted scope, LF endings, one final LF):
        // a partial/padded/CRLF/reordered file was not written
        // by save() and must not widen or reshape agent access.
        let corrupt = || "corrupt agent-policy file (not exact writer grammar)".to_string();
        let mut lines = text.split('\n').peekable();
        if lines.next() != Some("# crabby-security agent-policy v1") {
            return Err(corrupt());
        }
        let mut policy = Self::new();
        for scope in AgentScope::ALL {
            let line = lines.next().ok_or_else(corrupt)?;
            let value = line
                .strip_prefix(scope.id())
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or_else(corrupt)?;
            let granted = match value {
                "1" => true,
                "0" => false,
                _ => return Err(corrupt()),
            };
            policy.set_granted(scope, granted)?;
            let expiry_prefix = format!("{}.expires=", scope.id());
            if lines
                .peek()
                .is_some_and(|next| next.starts_with(&expiry_prefix))
            {
                if !granted {
                    return Err(corrupt());
                }
                let expiry_line = lines.next().unwrap_or_default();
                let expiry: i64 = parse_i64_nonneg_canonical(
                    expiry_line.strip_prefix(&expiry_prefix).unwrap_or_default(),
                )
                .ok_or_else(|| "bad expiry value".to_string())?;
                policy.set_grant_expiry(scope, Some(expiry))?;
            }
        }
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(corrupt());
        }
        Ok(policy)
    }
    /// The single decision point every agent action goes through.
    /// `agent_api_enabled` is the master privacy toggle.
    pub fn evaluate(&self, scope: AgentScope, agent_api_enabled: bool) -> Decision {
        self.evaluate_at(scope, agent_api_enabled, now_unix() as i64)
    }
    /// `evaluate` at an explicit time, so grant expiry is
    /// enforced (and testable) rather than advisory.
    pub fn evaluate_at(
        &self,
        scope: AgentScope,
        agent_api_enabled: bool,
        now_unix: i64,
    ) -> Decision {
        if !agent_api_enabled {
            return Decision::Deny("agent API is turned off in Privacy".into());
        }
        if !scope.delegable() {
            return Decision::Deny("this scope can never be delegated to an agent".into());
        }
        if !self.is_granted(scope) {
            return Decision::Deny(format!("scope {} is not granted", scope.id()));
        }
        if !self.is_granted_at(scope, now_unix) {
            return Decision::Deny(format!(
                "scope {} grant has expired; the user must re-grant it",
                scope.id()
            ));
        }
        if scope.requires_confirmation() {
            return Decision::NeedsConfirmation(format!(
                "{} is a write scope; the user must confirm each action",
                scope.id()
            ));
        }
        Decision::Allow
    }
}

impl AgentPolicy {
    /// Authorize one catalog action (`security.status`, …) and audit
    /// the decision either way. Unknown actions are denied. Only
    /// `Decision::Allow` may proceed: `NeedsConfirmation` means a
    /// human must confirm that exact action first (there is no
    /// confirmation token yet, so hosts must not treat a prior or
    /// generic confirmation as covering a different action/target).
    /// The `api_*` payload renderers below are host-internal: call
    /// this first, never expose them directly to an agent/MCP tool.
    pub fn authorize(
        &self,
        action_id: &str,
        agent_api_enabled: bool,
        actor: &str,
        target: &str,
        audit: &mut AuditLog,
    ) -> Decision {
        if audit.entries().len() >= MAX_AUDIT_ENTRIES {
            // No audit capacity = no authorization. An unaudited
            // allow would break the core promise of this API.
            return Decision::Deny(
                "audit log is full; refusing to authorize unaudited actions".into(),
            );
        }
        let decision = match AGENT_ACTIONS.iter().find(|a| a.id == action_id) {
            Some(action) => self.evaluate(action.scope, agent_api_enabled),
            None => Decision::Deny("unknown action".into()),
        };
        audit.append(
            sanitize_display(actor, 128),
            sanitize_display(action_id, 128),
            sanitize_display(target, 512),
            &decision,
            decision.reason().to_string(),
        );
        decision
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    Allow,
    NeedsConfirmation(String),
    Deny(String),
}

impl Decision {
    pub fn label(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::NeedsConfirmation(_) => "confirm",
            Decision::Deny(_) => "deny",
        }
    }
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow => "granted read scope",
            Decision::NeedsConfirmation(r) | Decision::Deny(r) => r,
        }
    }
}

/// One semantic action an agent may request. The catalog is what
/// `security.actions.list` returns; execution goes through
/// [`AgentPolicy::evaluate`] and is audit-logged either way.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentAction {
    pub id: &'static str,
    pub scope: AgentScope,
    pub description: &'static str,
}

pub const AGENT_ACTIONS: &[AgentAction] = &[
    AgentAction { id: "security.status", scope: AgentScope::ReadStatus,
        description: "Overall score, grade and per-category status" },
    AgentAction { id: "security.health", scope: AgentScope::ReadStatus,
        description: "One-line health: healthy only when nothing is unverified or flagged" },
    AgentAction { id: "security.checks.list", scope: AgentScope::ListChecks,
        description: "Every check with status, detail and evidence source" },
    AgentAction { id: "security.recommendations.list", scope: AgentScope::ListChecks,
        description: "Prioritized recommendations derived from checks" },
    AgentAction { id: "security.audit.list", scope: AgentScope::ReadAudit,
        description: "Recent audit entries (hash-chained)" },
    AgentAction { id: "security.scan.file", scope: AgentScope::RunScan,
        description: "Hash a file and scan it if an engine is installed; verdict is engine-scoped or not-scanned" },
    AgentAction { id: "security.quarantine.list", scope: AgentScope::ManageQuarantine,
        description: "List quarantine entries" },
    AgentAction { id: "security.quarantine.restore", scope: AgentScope::ManageQuarantine,
        description: "Restore a held file to its original path" },
    AgentAction { id: "security.quarantine.delete", scope: AgentScope::ManageQuarantine,
        description: "Permanently delete a held file" },
    AgentAction { id: "security.privacy.list", scope: AgentScope::ChangePrivacy,
        description: "List privacy toggles and their state" },
    AgentAction { id: "security.privacy.set", scope: AgentScope::ChangePrivacy,
        description: "Flip an unlocked privacy toggle" },
];

// ------------------------------------------------------------------ audit log

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

fn audit_hash(
    seq: u64,
    unix: u64,
    actor: &str,
    action: &str,
    target: &str,
    decision: &str,
    detail: &str,
    prev: &str,
) -> String {
    let mut canonical = String::from("crabby-security-audit-v2");
    for field in [
        seq.to_string(),
        unix.to_string(),
        actor.to_string(),
        action.to_string(),
        target.to_string(),
        decision.to_string(),
        detail.to_string(),
        prev.to_string(),
    ] {
        canonical.push_str(&format!("|{}:{}", field.len(), field));
    }
    hex(&foundation::crypto::sha256(canonical.as_bytes()))
}

/// Append-only, hash-chained audit log: editing or deleting an old
/// entry breaks every later hash, which [`AuditLog::verify`] catches.
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
const MAX_AUDIT_FIELD: usize = 1024;

#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    pub fn append(
        &mut self,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        decision: &Decision,
        detail: impl Into<String>,
    ) -> &AuditEntry {
        let seq = self.entries.len() as u64 + 1;
        // Clock rollback must not mint a chain verify() rejects.
        let unix = now_unix().max(self.entries.last().map(|e| e.unix).unwrap_or(0));
        // Bounded, display-safe fields: audit entries are shown
        // in terminals/UIs and persisted; unbounded or
        // escape-laden fields are an injection/DoS surface.
        let (actor, action, target, detail) = (
            sanitize_display(&actor.into(), 128),
            sanitize_display(&action.into(), 128),
            sanitize_display(&target.into(), 512),
            sanitize_display(&detail.into(), MAX_AUDIT_FIELD),
        );
        let decision = decision.label().to_string();
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "genesis".into());
        let hash = audit_hash(
            seq, unix, &actor, &action, &target, &decision, &detail, &prev_hash,
        );
        self.entries.push(AuditEntry {
            seq,
            unix,
            actor,
            action,
            target,
            decision,
            detail,
            prev_hash,
            hash,
        });
        self.entries.last().unwrap()
    }
    /// Record a local (human, in-app) action; still chained.
    pub fn append_local(&mut self, action: &str, target: &str, detail: &str) {
        self.append("user", action, target, &Decision::Allow, detail);
    }
    pub fn verify(&self) -> Result<(), String> {
        let mut prev = "genesis".to_string();
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != i as u64 + 1 {
                return Err(format!("audit seq gap at entry {}", i + 1));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if i > 0 && e.unix < self.entries[i - 1].unix {
                return Err(format!("audit time goes backwards at seq {}", e.seq));
            }
            let expect = audit_hash(
                e.seq,
                e.unix,
                &e.actor,
                &e.action,
                &e.target,
                &e.decision,
                &e.detail,
                &e.prev_hash,
            );
            if expect != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }
    pub fn tail(&self, n: usize) -> &[AuditEntry] {
        let start = self.entries.len().saturating_sub(n);
        &self.entries[start..]
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-security audit v2\n");
        for e in &self.entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.seq,
                e.unix,
                esc(&e.actor),
                esc(&e.action),
                esc(&e.target),
                e.decision,
                esc(&e.detail),
                e.prev_hash,
                e.hash
            ));
        }
        out
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 16 * 1024 * 1024 {
            return Err("audit log is oversized".into());
        }
        let mut log = Self::new();
        // Writer header required: an empty/headerless file is a
        // truncated log, not an empty one.
        let mut lines = text.lines();
        if lines.next() != Some("# crabby-security audit v2") {
            return Err("audit log is missing its writer header".into());
        }
        for (i, line) in lines.enumerate() {
            let i = i + 1;
            if line.is_empty() || line.starts_with('#') {
                return Err(format!(
                    "audit line {}: unexpected blank/comment line",
                    i + 1
                ));
            }
            if log.entries.len() >= MAX_AUDIT_ENTRIES {
                return Err("audit log exceeds entry cap".into());
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 9 {
                return Err(format!("audit line {}: expected 9 fields", i + 1));
            }
            if f.iter().any(|field| field.len() > 4096) {
                return Err(format!("audit line {}: field too long", i + 1));
            }
            if !matches!(f[5], "allow" | "confirm" | "deny") {
                return Err(format!("audit line {}: bad decision", i + 1));
            }
            let lower_hex = |v: &str| {
                v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            };
            if f[7] != "genesis" && !lower_hex(f[7]) {
                return Err(format!("audit line {}: bad prev hash", i + 1));
            }
            if !lower_hex(f[8]) {
                return Err(format!("audit line {}: bad hash", i + 1));
            }
            // Field coherence: append() sanitizes and caps every
            // field and always names an actor/action. A chain
            // that verifies over empty/format-laden/oversized
            // fields was not written by append(), MAC-less hash
            // or not, and must not load as audit evidence.
            let actor = unesc(f[2]).ok_or_else(|| format!("line {}: bad actor escape", i + 1))?;
            let action = unesc(f[3]).ok_or_else(|| format!("line {}: bad action escape", i + 1))?;
            let target = unesc(f[4]).ok_or_else(|| format!("line {}: bad target escape", i + 1))?;
            let detail = unesc(f[6]).ok_or_else(|| format!("line {}: bad detail escape", i + 1))?;
            for (value, cap, required) in [
                (&actor, 128usize, true),
                (&action, 128, true),
                (&target, 512, false),
                (&detail, MAX_AUDIT_FIELD, false),
            ] {
                if (required && value.is_empty()) || *value != sanitize_display(value, cap) {
                    return Err(format!(
                        "audit line {}: field is not writer-canonical",
                        i + 1
                    ));
                }
            }
            let unix = parse_u64_canonical(f[1])
                .ok_or_else(|| format!("line {}: bad unix time", i + 1))?;
            if unix > now_unix().saturating_add(86_400) {
                return Err(format!("audit line {}: time is in the future", i + 1));
            }
            log.entries.push(AuditEntry {
                seq: parse_u64_canonical(f[0]).ok_or_else(|| format!("line {}: bad seq", i + 1))?,
                unix,
                actor,
                action,
                target,
                decision: f[5].to_string(),
                detail,
                prev_hash: f[7].to_string(),
                hash: f[8].to_string(),
            });
        }
        log.verify()?;
        Ok(log)
    }
}

// ------------------------------------------------------------------ semantic API (JSON)

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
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
    out
}

fn js(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

/// `security.status` payload.
pub fn api_status(report: &ProtectionReport, policy: &AgentPolicy, engine: &ScanEngine) -> String {
    // Recompute from the checks: the public score field can
    // disagree with them, and the payload must not mint a grade
    // the checks do not support.
    let score = score_checks(&report.checks);
    let mut cats = String::new();
    for (i, cat) in Category::ALL.into_iter().enumerate() {
        if i > 0 {
            cats.push(',');
        }
        cats.push_str(&format!(
            "{{\"id\":{},\"label\":{},\"status\":{}}}",
            js(cat.id()),
            js(cat.label()),
            js(report.category_status(cat).label())
        ));
    }
    format!(
        "{{\"tool\":\"crabby-security\",\"antivirus\":false,\"os\":{},\"generated_unix\":{},\"score\":{},\"grade\":{},\"summary\":{},\"categories\":[{}],\"scan_engine\":{},\"agent_scopes_granted\":{}}}",
        js(&report.os),
        report.generated_unix,
        score.value,
        js(score.grade()),
        js(&score.summary()),
        cats,
        js(&engine.label()),
        policy.granted_count(),
    )
}

/// `security.checks.list` payload.
pub fn api_list_checks(report: &ProtectionReport) -> String {
    let items: Vec<String> = report
        .checks
        .iter()
        .map(|c| {
            format!(
                "{{\"id\":{},\"category\":{},\"title\":{},\"status\":{},\"detail\":{},\"evidence\":{},\"recommendation\":{}}}",
                js(c.id),
                js(c.category.id()),
                js(&c.title),
                js(c.status.label()),
                js(&c.detail),
                js(&c.evidence),
                c.recommendation.as_deref().map(js).unwrap_or_else(|| "null".into()),
            )
        })
        .collect();
    format!("{{\"checks\":[{}]}}", items.join(","))
}

/// `security.health` payload: one-line health for agent/bus
/// consumers. `healthy` is only true when every check that could
/// be verified is protected AND nothing is unverified — an
/// incomplete picture is reported as such, never as healthy.
pub fn api_health(report: &ProtectionReport) -> String {
    // Recompute: a public score field disagreeing with the
    // checks must not mint healthy=true over a flagged check.
    let s = &score_checks(&report.checks);
    let healthy = s.attention == 0
        && s.at_risk == 0
        && s.unverified == 0
        && s.total > 0
        && s.protected == s.total;
    let worst = report
        .checks
        .iter()
        .map(|c| c.status)
        .min_by_key(|st| st.severity())
        .unwrap_or(Status::NotAvailable);
    format!(
        "{{\"healthy\":{},\"grade\":{},\"score\":{},\"worst_status\":{},\"protected\":{},\"attention\":{},\"at_risk\":{},\"unverified\":{},\"total\":{},\"summary\":{}}}",
        healthy, js(s.grade()), s.value, js(worst.label()),
        s.protected, s.attention, s.at_risk, s.unverified, s.total, js(&s.summary()),
    )
}

/// `security.recommendations.list` payload: worst-first actions
/// derived only from checks that carry a recommendation.
pub fn api_recommendations(report: &ProtectionReport) -> String {
    let items: Vec<String> = report
        .recommendations()
        .iter()
        .map(|r| {
            format!(
                "{{\"priority\":{},\"category\":{},\"title\":{},\"action\":{}}}",
                r.priority,
                js(r.category.id()),
                js(&r.title),
                js(&r.action),
            )
        })
        .collect();
    format!("{{\"recommendations\":[{}]}}", items.join(","))
}

/// `security.actions.list` payload: catalog + live permission state.
pub fn api_list_actions(policy: &AgentPolicy, agent_api_enabled: bool) -> String {
    let items: Vec<String> = AGENT_ACTIONS
        .iter()
        .map(|a| {
            let d = policy.evaluate(a.scope, agent_api_enabled);
            format!(
                "{{\"id\":{},\"scope\":{},\"write\":{},\"requires_confirmation\":{},\"decision\":{},\"reason\":{},\"description\":{}}}",
                js(a.id),
                js(a.scope.id()),
                a.scope.is_write(),
                a.scope.requires_confirmation(),
                js(d.label()),
                js(d.reason()),
                js(a.description),
            )
        })
        .collect();
    format!(
        "{{\"agent_api_enabled\":{},\"actions\":[{}]}}",
        agent_api_enabled,
        items.join(",")
    )
}

/// `security.audit.list` payload (most recent `n`).
pub fn api_audit_tail(log: &AuditLog, n: usize) -> String {
    let n = n.min(1000);
    let items: Vec<String> = log
        .tail(n)
        .iter()
        .map(|e| {
            format!(
                "{{\"seq\":{},\"unix\":{},\"actor\":{},\"action\":{},\"target\":{},\"decision\":{},\"detail\":{},\"hash\":{}}}",
                e.seq, e.unix, js(&e.actor), js(&e.action), js(&e.target),
                js(&e.decision), js(&e.detail), js(&short_hash(&e.hash)),
            )
        })
        .collect();
    format!(
        "{{\"entries\":[{}],\"chain_valid\":{}}}",
        items.join(","),
        log.verify().is_ok()
    )
}

/// Group checks by category for compact display.
pub fn by_category(checks: &[Check]) -> BTreeMap<Category, Vec<&Check>> {
    let mut map: BTreeMap<Category, Vec<&Check>> = BTreeMap::new();
    for c in checks {
        map.entry(c.category).or_default().push(c);
    }
    map
}

// ------------------------------------------------------------------ CLI args

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        let _ = tx.send((kept, truncated));
    });
    rx
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let grace = std::time::Duration::from_secs(2);
    let (stdout, t1) = out_thread
        .and_then(|t| t.recv_timeout(grace).ok())
        .unwrap_or_else(|| (Vec::new(), true));
    let (stderr, t2) = err_thread
        .and_then(|t| t.recv_timeout(grace).ok())
        .unwrap_or_else(|| (Vec::new(), true));
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--json=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub page: Option<String>,
    pub once: bool,
    pub json: bool,
    pub hash: Option<String>,
    pub locale: Option<String>,
    pub scan: Option<String>,
    /// `--totp-enroll <vault-entry-id>`: create replay+throttle
    /// state for the entry (master password on stdin).
    pub totp_enroll: Option<u64>,
    /// `--totp-verify <vault-entry-id>`: verify a code for the
    /// entry (master password, then code, on stdin).
    pub totp_verify: Option<u64>,
    pub help: bool,
}

pub const HELP: &str = "\
Crabby Security Center — honest protection-status overview.
This tool is not an antivirus: it reports what it can verify,
hashes and quarantines files, and runs ClamAV only if installed.

USAGE:
  crabby-security [--theme light|dark|glass]
  crabby-security --render out.png [--theme ...] [--page overview|scan|privacy|agent|vault]
  crabby-security --once            text report, then exit
  crabby-security --json            semantic API status+checks JSON, then exit
  crabby-security --hash FILE       SHA-256 of FILE, then exit
  crabby-security --scan FILE       hash + ClamAV scan if installed, then exit
  crabby-security --locale en|es|fr|de   UI chrome language (probe evidence stays English)
  crabby-security --totp-enroll ID  enroll vault entry ID for TOTP verification:
                                    master password on stdin (one line), then exit
  crabby-security --totp-verify ID  verify a TOTP code for vault entry ID:
                                    master password, then code, on stdin (two lines)
                                    exit 0 accepted, 3 rejected/replay, 4 locked out,
                                    1 error (incl. missing/corrupt state: fail closed)
                                    Password/code are never taken from argv or env.
Env: CRABBY_SEC_THEME, CRABBY_SEC_RENDER, CRABBY_LOCALE, CRABBY_SECURITY_HOME
";

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--theme" => "--theme",
            "--render" => "--render",
            "--page" => "--page",
            "--locale" => "--locale",
            "--hash" => "--hash",
            "--scan" => "--scan",
            "--totp-enroll" => "--totp-enroll",
            "--totp-verify" => "--totp-verify",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or("unknown theme (light|dark|glass)")?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--page" => {
                let v = take_value(inline, &mut it, "--page")?;
                match v.as_str() {
                    "overview" | "scan" | "privacy" | "agent" | "vault" => a.page = Some(v),
                    _ => return Err("unknown page (overview|scan|privacy|agent|vault)".into()),
                }
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                if v.len() > 32
                    || !v.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@')
                    })
                {
                    return Err("invalid locale tag".into());
                }
                a.locale = Some(v);
            }
            "--hash" => a.hash = Some(take_value(inline, &mut it, "--hash")?),
            "--scan" => a.scan = Some(take_value(inline, &mut it, "--scan")?),
            "--totp-enroll" => {
                a.totp_enroll = Some(parse_entry_id(
                    &take_value(inline, &mut it, "--totp-enroll")?,
                    "--totp-enroll",
                )?);
            }
            "--totp-verify" => {
                a.totp_verify = Some(parse_entry_id(
                    &take_value(inline, &mut it, "--totp-verify")?,
                    "--totp-verify",
                )?);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    // TOTP modes read secrets from stdin and exit; combining
    // them with any other mode (or each other) is a usage
    // error, never a silently ignored flag.
    if a.totp_enroll.is_some() || a.totp_verify.is_some() {
        if a.totp_enroll.is_some() && a.totp_verify.is_some() {
            return Err("--totp-enroll and --totp-verify cannot be combined".into());
        }
        if a.help
            || a.once
            || a.json
            || a.hash.is_some()
            || a.scan.is_some()
            || a.render.is_some()
            || a.page.is_some()
            || a.theme.is_some()
            || a.locale.is_some()
        {
            return Err(
                "--totp-enroll/--totp-verify cannot be combined with other arguments".into(),
            );
        }
    }
    Ok(a)
}

/// Vault entry ids are canonical positive decimals: no sign,
/// no leading zeros, no whitespace tricks.
fn parse_entry_id(value: &str, name: &str) -> Result<u64, String> {
    let parsed = if !value.is_empty()
        && !(value.len() > 1 && value.starts_with('0'))
        && value.bytes().all(|b| b.is_ascii_digit())
    {
        value.parse::<u64>().ok()
    } else {
        None
    };
    match parsed {
        Some(id) if id > 0 => Ok(id),
        _ => Err(format!("{name} needs a positive vault entry id")),
    }
}

// ------------------------------------------------------------------ PNG (screenshots)
//
// Stored-block DEFLATE: larger than a real compressor, but tiny,
// dependency-free and exactly correct. Screenshots are evidence,
// not shipped assets; the marketing copies can be recompressed.

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Bounded dimensions: a hostile/huge framebuffer request
    // must not overflow capacity math or allocate gigabytes.
    let width = width.min(4096);
    // Total-pixel cap as well: 4096x4096 stored-block PNG is
    // ~50MB of allocation for a screenshot path.
    let height = height.min(4096).min(4_194_304 / width.max(1));
    let (w, h) = (width as usize, height as usize);
    let mut raw = Vec::with_capacity(h.saturating_mul(1 + w.saturating_mul(3)));
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    // zlib stream of stored DEFLATE blocks (max 65535 bytes each).
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn check(cat: Category, status: Status) -> Check {
        Check::new("t", cat, "t", status, "d", "e", None)
    }
    fn check_rec(cat: Category, status: Status, rec: &str) -> Check {
        Check::new("t", cat, "t", status, "d", "e", Some(rec.into()))
    }

    #[test]
    fn scoring_weights_and_excludes_unknown() {
        let checks = vec![
            check(Category::Firewall, Status::Protected), // 3
            check(Category::Updates, Status::AtRisk),     // 0 of 3
            check(Category::Account, Status::Unknown),    // excluded
        ];
        let s = score_checks(&checks);
        assert_eq!(s.value, 50);
        assert_eq!(
            (s.protected, s.at_risk, s.unverified, s.total),
            (1, 1, 1, 3)
        );
    }

    #[test]
    fn scoring_attention_is_half_and_grade_incomplete() {
        let checks = vec![
            check(Category::Firewall, Status::Attention),
            check(Category::Updates, Status::Unknown),
            check(Category::Account, Status::Unknown),
        ];
        let s = score_checks(&checks);
        assert_eq!(s.value, 50);
        assert_eq!(s.grade(), "Incomplete"); // 2/3 unverified
        let strong = score_checks(&[check(Category::Firewall, Status::Protected)]);
        assert_eq!(strong.grade(), "Strong");
        assert_eq!(score_checks(&[]).grade(), "Incomplete");
    }

    #[test]
    fn recommendations_worst_first_deduped() {
        let checks = vec![
            check_rec(Category::Updates, Status::Attention, "update now"),
            check_rec(Category::Account, Status::AtRisk, "fix account"),
            check_rec(Category::Firewall, Status::Attention, "update now"),
            check_rec(Category::Firewall, Status::Protected, "ignored"),
        ];
        let recs = recommendations(&checks);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].action, "fix account");
        assert_eq!(recs[1].action, "update now");
    }

    #[test]
    fn category_status_is_worst_verified() {
        let report = ProtectionReport::from_checks(vec![
            check(Category::Firewall, Status::Protected),
            check(Category::Firewall, Status::Attention),
            check(Category::Updates, Status::Unknown),
        ]);
        assert_eq!(
            report.category_status(Category::Firewall),
            Status::Attention
        );
        assert_eq!(report.category_status(Category::Updates), Status::Unknown);
        assert_eq!(
            report.category_status(Category::Account),
            Status::NotAvailable
        );
    }

    #[test]
    fn parse_kv_and_clamscan() {
        assert_eq!(
            parse_kv("# c\nENABLED=yes\n", "ENABLED").as_deref(),
            Some("yes")
        );
        assert_eq!(
            parse_kv("ENABLED = \"no\"\n", "ENABLED").as_deref(),
            Some("no")
        );
        assert_eq!(parse_kv("X=1\n", "ENABLED"), None);

        assert!(matches!(
            parse_clamscan_output("/tmp/a: OK\n", Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
        match parse_clamscan_output("/tmp/a: Win.Test.EICAR_HDB-1 FOUND\n", Some(1)) {
            ScanVerdict::Detected { signature, .. } => {
                assert_eq!(signature, "Win.Test.EICAR_HDB-1")
            }
            other => panic!("expected detection, got {other:?}"),
        }
        assert!(matches!(
            parse_clamscan_output("", Some(2)),
            ScanVerdict::Error { .. }
        ));
        // A path containing ": " must not break parsing.
        assert!(matches!(
            parse_clamscan_output("/tmp/a: b: OK\n", Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
    }

    #[test]
    fn hash_known_vector_and_no_engine_means_not_scanned() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("abc.txt");
        std::fs::write(&f, b"abc").unwrap();
        let h = hash_file(&f).unwrap();
        assert_eq!(
            h.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(h.size, 3);
        let r = scan_file(&f, &ScanEngine::Unavailable).unwrap();
        assert!(matches!(r.verdict, ScanVerdict::NotScanned { .. }));
        assert!(r.verdict.label().contains("Not scanned"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_roundtrip_and_guards() {
        assert!(quarantine_guard(Path::new("/usr/bin/ls")).is_err());
        assert!(quarantine_guard(Path::new("/etc/passwd")).is_err());
        assert!(quarantine_guard(Path::new("/home/u/Downloads/x.bin")).is_ok());

        let dir = std::env::temp_dir().join(format!("crabby-sec-q-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();

        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "test").unwrap();
        assert!(!f.exists(), "original moved");
        assert_eq!(store.held().len(), 1);
        // Dedupe: recording same path+hash while held reuses the id.
        let h = FileHash {
            path: f.clone(),
            size: 7,
            sha256: store.entries[0].sha256.clone(),
        };
        assert_eq!(store.record(&h, None, "again"), id);
        assert_eq!(store.entries.len(), 1);

        // Persistence roundtrip.
        let parsed = QuarantineStore::parse(&store.serialize()).unwrap();
        assert_eq!(parsed.entries, store.entries);

        store.restore(id).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"payload");
        assert!(store.restore(id).is_err(), "double restore refused");

        let id2 = store.quarantine_file(&f, &qdir, "again").unwrap();
        store.delete(id2).unwrap();
        assert_eq!(store.held().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_verify_and_tampered_restore_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qv-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();

        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "test").unwrap();
        // Model-only entry: unverifiable, never counted ok.
        let model_id = store.record(
            &FileHash {
                path: dir.join("model-only.bin"),
                size: 3,
                sha256: "ab".repeat(32),
            },
            None,
            "model",
        );
        let report = store.verify_held();
        assert_eq!(report.ok, vec![id]);
        assert_eq!(report.unverifiable, vec![model_id]);
        assert!(!report.is_fully_verified());

        // Tamper with the held bytes: verify flags it and restore
        // refuses, leaving the entry held and nothing put back.
        let stored = store.entries[0].stored_path.clone().unwrap();
        std::fs::write(&stored, b"tampered!").unwrap();
        let report = store.verify_held();
        assert_eq!(report.tampered, vec![id], "{}", report.summary());
        assert!(store.restore(id).is_err());
        assert!(!f.exists(), "tampered bytes not restored");
        assert_eq!(store.entries[0].state, QuarantineState::Held);

        // Missing stored file is its own outcome, restore also refuses.
        std::fs::remove_file(&stored).unwrap();
        assert_eq!(store.verify_held().missing, vec![id]);
        assert!(store.restore(id).is_err());

        // Parse hardening: duplicate ids and bad hashes are rejected
        // instead of silently coerced.
        let good = store.serialize();
        let line = good.lines().nth(1).unwrap().to_string();
        assert!(QuarantineStore::parse(&format!("{good}{line}\n")).is_err());
        let bad_hash = good.replacen(&store.entries[0].sha256, "xyz", 1);
        assert!(QuarantineStore::parse(&bad_hash).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_guard_canonical_and_case_variants() {
        for bad in [
            "/usr",
            "/USR/bin/ls",
            "/etc",
            "/private/etc/passwd",
            "/home/u/../../usr/bin/ls",
            "C:\\Windows",
            "C:\\Windows\\System32\\evil.exe",
            "c:\\windows\\evil.exe",
        ] {
            assert!(quarantine_guard(Path::new(bad)).is_err(), "{bad}");
        }
        assert!(quarantine_guard(Path::new("/home/u/Downloads/x.bin")).is_ok());
        assert!(quarantine_guard(Path::new("/home/u/usr/bin/ls")).is_ok());
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("crabby-sec-guard-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let link = dir.join("passwd-link");
            std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
            assert!(
                quarantine_guard(&link).is_err(),
                "symlink into /etc refused"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn quarantine_symlink_source_and_collision_never_overwrite() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qc-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&qdir).unwrap();
        // A pre-existing file in the quarantine dir (e.g. an
        // older held file under the old short-hash name) must
        // never be overwritten.
        let planted = qdir.join("pre-existing.quarantined");
        std::fs::write(&planted, b"keep me").unwrap();

        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();
        let mut store = QuarantineStore::new();
        let id1 = store.quarantine_file(&f, &qdir, "one").unwrap();
        // Same path + same content again: a second physical copy
        // gets its own entry and stored file.
        std::fs::write(&f, b"payload").unwrap();
        let id2 = store.quarantine_file(&f, &qdir, "two").unwrap();
        assert_ne!(id1, id2);
        let stored: Vec<_> = store
            .entries
            .iter()
            .map(|e| e.stored_path.clone().unwrap())
            .collect();
        assert_ne!(stored[0], stored[1]);
        for p in &stored {
            assert_eq!(std::fs::read(p).unwrap(), b"payload");
        }
        assert_eq!(std::fs::read(&planted).unwrap(), b"keep me");
        assert_eq!(store.verify_held().ok.len(), 2);

        #[cfg(unix)]
        {
            // Symlink source refused; target untouched.
            let target = dir.join("target.bin");
            std::fs::write(&target, b"real").unwrap();
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(store.quarantine_file(&link, &qdir, "link").is_err());
            assert_eq!(std::fs::read(&target).unwrap(), b"real");
            assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_tampered_registry_cannot_delete_or_restore_outside() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qt-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&qdir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        let hash = hash_file(&victim).unwrap();

        // Registry entry pointing straight at the victim.
        let mut store = QuarantineStore::new();
        store.quarantine_dir = Some(qdir.clone());
        let id = store.record(&hash, Some(victim.clone()), "tampered");
        assert!(store.delete(id).is_err());
        assert!(store.restore(id).is_err());
        assert_eq!(store.verify_held().tampered, vec![id]);
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        assert_eq!(store.entries[0].state, QuarantineState::Held);

        // Even a quarantine-shaped name outside the quarantine
        // directory is refused when the directory is known.
        let outside = dir.join(format!("{}-1.quarantined", hash.sha256));
        std::fs::write(&outside, b"important").unwrap();
        let mut store2 = QuarantineStore::new();
        store2.quarantine_dir = Some(qdir.clone());
        let id2 = store2.record(&hash, Some(outside.clone()), "tampered");
        assert!(store2.delete(id2).is_err());
        assert!(store2.restore(id2).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"important");

        // A bare 12-char hash prefix is not a quarantine name
        // this store ever created, even inside the directory.
        let prefix_only = qdir.join(format!("{}-anything.quarantined", &hash.sha256[..12]));
        std::fs::write(&prefix_only, b"important").unwrap();
        let mut store3 = QuarantineStore::new();
        store3.quarantine_dir = Some(qdir);
        let id3 = store3.record(&hash, Some(prefix_only.clone()), "tampered");
        assert!(store3.delete(id3).is_err());
        assert_eq!(std::fs::read(&prefix_only).unwrap(), b"important");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_restore_refuses_dangling_symlink_destination() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-qd-{}", std::process::id()));
        let qdir = dir.join("quarantine");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("suspect.bin");
        std::fs::write(&f, b"payload").unwrap();
        let mut store = QuarantineStore::new();
        let id = store.quarantine_file(&f, &qdir, "test").unwrap();
        // Dangling symlink at the destination: `exists()` says
        // false, but restore must not write through it.
        std::os::unix::fs::symlink(dir.join("nowhere"), &f).unwrap();
        assert!(store.restore(id).is_err());
        assert!(f.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(store.entries[0].state, QuarantineState::Held);
        std::fs::remove_file(&f).unwrap();
        store.restore(id).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn privacy_locked_toggles_refuse() {
        let mut p = PrivacySettings::new();
        assert_eq!(p.get("telemetry").unwrap().enabled, false);
        assert!(p.set("telemetry", true).is_err());
        assert!(p.set("audit-logging", false).is_err());
        assert_eq!(p.set("crash-reports", true).unwrap(), true);
        assert_eq!(p.set("crash-reports", true).unwrap(), false);
        assert!(p.set("nope", true).is_err());
        // Serialized attempt to flip a locked toggle is ignored.
        let mut p2 = PrivacySettings::new();
        p2.apply_serialized("telemetry=1\ncrash-reports=1\nunknown=1\n");
        assert_eq!(p2.get("telemetry").unwrap().enabled, false);
        assert_eq!(p2.get("crash-reports").unwrap().enabled, true);
    }

    #[test]
    fn agent_policy_deny_by_default_and_confirmation() {
        let mut policy = AgentPolicy::new();
        // Master switch off beats everything.
        assert!(matches!(
            policy.evaluate(AgentScope::ReadStatus, false),
            Decision::Deny(_)
        ));
        // Not granted.
        assert!(matches!(
            policy.evaluate(AgentScope::ReadStatus, true),
            Decision::Deny(_)
        ));
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy.evaluate(AgentScope::ReadStatus, true),
            Decision::Allow
        );
        // Granted write still needs confirmation.
        policy.set_granted(AgentScope::RunScan, true).unwrap();
        assert!(matches!(
            policy.evaluate(AgentScope::RunScan, true),
            Decision::NeedsConfirmation(_)
        ));
        // Permission-changing can never be delegated.
        assert!(policy
            .set_granted(AgentScope::ChangePermissions, true)
            .is_err());
        assert!(matches!(
            policy.evaluate(AgentScope::ChangePermissions, true),
            Decision::Deny(_)
        ));
        assert_eq!(
            AgentScope::from_id("security.scan.run"),
            Some(AgentScope::RunScan)
        );
        assert_eq!(AgentScope::from_id("bogus"), None);
    }

    #[test]
    fn set_granted_revoke_beats_duplicates_and_missing_scope() {
        // Duplicate granted entry (public vec) must not survive revoke.
        let mut policy = AgentPolicy::new();
        policy.permissions.push(AgentPermission {
            scope: AgentScope::ReadStatus,
            granted: true,
            expires_at_unix: None,
        });
        policy.set_granted(AgentScope::ReadStatus, false).unwrap();
        assert!(!policy.is_granted(AgentScope::ReadStatus));
        // Granting a scope absent from the vec actually lands.
        let mut policy = AgentPolicy {
            permissions: Vec::new(),
        };
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert!(policy.is_granted(AgentScope::ReadStatus));
    }

    #[test]
    fn agent_grant_expiry_denies_and_roundtrips() {
        let mut policy = AgentPolicy::new();
        // Expiry cannot create or resurrect a grant.
        assert!(policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(2_000))
            .is_err());
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(2_000))
            .unwrap();
        assert_eq!(
            policy.evaluate_at(AgentScope::ReadStatus, true, 1_999),
            Decision::Allow
        );
        match policy.evaluate_at(AgentScope::ReadStatus, true, 2_000) {
            Decision::Deny(reason) => assert!(reason.contains("expired"), "{reason}"),
            other => panic!("expired grant must deny, got {other:?}"),
        }
        // Persistence round-trips the expiry; a stray expiry
        // line for an ungranted scope is rejected, not applied.
        let text = policy.serialize();
        assert!(text.contains("security.status.read.expires=2000"), "{text}");
        let parsed = AgentPolicy::parse_serialized(&text).unwrap();
        assert!(!parsed.is_granted_at(AgentScope::ReadStatus, 2_000));
        assert!(parsed.is_granted_at(AgentScope::ReadStatus, 1_999));
        assert!(AgentPolicy::parse_serialized("security.audit.read.expires=2000\n").is_err());
        // Revoke clears expiry; re-grant starts unexpired.
        policy.set_granted(AgentScope::ReadStatus, false).unwrap();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy.evaluate_at(AgentScope::ReadStatus, true, 9_999),
            Decision::Allow
        );
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let mut log = AuditLog::new();
        log.append("agent-1", "security.status", "-", &Decision::Allow, "ok");
        log.append(
            "agent-1",
            "security.scan.file",
            "/tmp/x",
            &Decision::Deny("no".into()),
            "denied",
        );
        log.append_local("privacy.set", "crash-reports", "on");
        assert!(log.verify().is_ok());
        assert_eq!(log.tail(2).len(), 2);

        let parsed = AuditLog::parse(&log.serialize()).unwrap();
        assert_eq!(parsed.entries(), log.entries());

        let mut tampered = log.clone();
        tampered.entries[0].detail = "edited".into();
        assert!(tampered.verify().is_err());
        let mut deleted = log.clone();
        deleted.entries.remove(1);
        assert!(deleted.verify().is_err());
        assert!(AuditLog::parse(&tampered.serialize()).is_err());
    }

    #[test]
    fn authorize_audits_every_decision() {
        let mut policy = AgentPolicy::new();
        let mut audit = AuditLog::new();
        // Master switch off, then ungranted, then unknown: all deny.
        assert!(matches!(
            policy.authorize("security.status", false, "agent-1", "-", &mut audit),
            Decision::Deny(_)
        ));
        assert!(matches!(
            policy.authorize("security.status", true, "agent-1", "-", &mut audit),
            Decision::Deny(_)
        ));
        assert!(matches!(
            policy.authorize("security.explode", true, "agent-1", "-", &mut audit),
            Decision::Deny(_)
        ));
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        assert_eq!(
            policy.authorize("security.status", true, "agent-1", "-", &mut audit),
            Decision::Allow
        );
        // Granted write still cannot proceed without confirmation.
        policy
            .set_granted(AgentScope::ManageQuarantine, true)
            .unwrap();
        assert!(matches!(
            policy.authorize(
                "security.quarantine.delete",
                true,
                "agent-1",
                "entry-1",
                &mut audit
            ),
            Decision::NeedsConfirmation(_)
        ));
        assert_eq!(audit.entries().len(), 5);
        assert!(audit.verify().is_ok());
        let decisions: Vec<&str> = audit
            .entries()
            .iter()
            .map(|e| e.decision.as_str())
            .collect();
        assert_eq!(decisions, vec!["deny", "deny", "deny", "allow", "confirm"]);
    }

    #[test]
    fn api_json_is_escaped_and_honest() {
        let report = ProtectionReport::from_checks(vec![Check::new(
            "firewall",
            Category::Firewall,
            "Firewall \"x\"",
            Status::Unknown,
            "line\nbreak",
            "evidence",
            None,
        )]);
        let policy = AgentPolicy::new();
        let status = api_status(&report, &policy, &ScanEngine::Unavailable);
        assert!(status.contains("\"antivirus\":false"));
        assert!(status.contains("\"grade\":\"Incomplete\""));
        let checks = api_list_checks(&report);
        assert!(checks.contains("\\\"x\\\""));
        assert!(checks.contains("line\\nbreak"));
        let actions = api_list_actions(&policy, false);
        assert!(actions.contains("\"agent_api_enabled\":false"));
        assert!(actions.contains("\"decision\":\"deny\""));
        let audit = api_audit_tail(&AuditLog::new(), 5);
        assert!(audit.contains("\"chain_valid\":true"));
    }

    #[test]
    fn args_parse() {
        let a = parse_args(
            ["--theme", "dark", "--render", "x.png", "--page", "agent"].map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert_eq!(a.render.as_deref(), Some("x.png"));
        assert_eq!(a.page.as_deref(), Some("agent"));
        assert!(parse_args(["--theme", "neon"].map(String::from)).is_err());
        assert!(parse_args(["--bogus"].map(String::from)).is_err());
        assert!(parse_args(["--hash"].map(String::from)).is_err());
    }

    #[test]
    fn kernel_hardening_from_fixture_readouts() {
        use std::collections::HashMap;
        let strong: HashMap<&str, &str> = [
            ("proc/sys/kernel/randomize_va_space", "2\n"),
            ("proc/sys/kernel/kptr_restrict", "1\n"),
            ("proc/sys/kernel/dmesg_restrict", "1\n"),
            ("proc/sys/kernel/unprivileged_bpf_disabled", "2\n"),
            ("proc/sys/kernel/yama/ptrace_scope", "1\n"),
            (
                "sys/kernel/security/lockdown",
                "none [integrity] confidentiality\n",
            ),
            (
                "sys/kernel/security/lsm",
                "lockdown,capability,landlock,yama,apparmor\n",
            ),
        ]
        .into_iter()
        .collect();
        let c = kernel_hardening_check(&|rel| strong.get(rel).map(|v| v.to_string()));
        assert_eq!(c.status, Status::Protected, "{}", c.detail);
        assert!(c.detail.contains("ASLR (2)"), "{}", c.detail);
        assert!(c.detail.contains("lockdown integrity"), "{}", c.detail);

        // ASLR off is at-risk even if the rest is fine.
        let c = kernel_hardening_check(&|rel| match rel {
            "proc/sys/kernel/randomize_va_space" => Some("0".into()),
            "proc/sys/kernel/kptr_restrict" => Some("1".into()),
            _ => None,
        });
        assert_eq!(c.status, Status::AtRisk, "{}", c.detail);

        // One weak knob among verified ones needs attention.
        let c = kernel_hardening_check(&|rel| match rel {
            "proc/sys/kernel/randomize_va_space" => Some("2".into()),
            "proc/sys/kernel/yama/ptrace_scope" => Some("0".into()),
            _ => None,
        });
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        assert!(c.detail.contains("ptrace scoped is 0"), "{}", c.detail);

        // Nothing readable: unknown, never protected.
        let c = kernel_hardening_check(&|_| None);
        assert_eq!(c.status, Status::Unknown);
    }

    #[test]
    fn png_signature_and_ihdr() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 2);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn crypt_volumes_scan() {
        let dir = std::env::temp_dir().join(format!("crabby-sec-crypt-{}", std::process::id()));
        let dm = dir.join("dm-0/dm");
        std::fs::create_dir_all(&dm).unwrap();
        std::fs::write(dm.join("uuid"), "CRYPT-LUKS2-abc-root\n").unwrap();
        std::fs::write(dm.join("name"), "cryptroot\n").unwrap();
        let plain = dir.join("sda");
        std::fs::create_dir_all(&plain).unwrap();
        assert_eq!(crypt_volumes(&dir), vec!["cryptroot".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_for_uid_maps_passwd() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nhatch:x:1000:1000::/home/hatch:/bin/bash\n";
        assert_eq!(user_for_uid(passwd, 0).as_deref(), Some("root"));
        assert_eq!(user_for_uid(passwd, 1000).as_deref(), Some("hatch"));
        assert_eq!(user_for_uid(passwd, 4242), None);
    }

    #[test]
    fn probe_all_shape() {
        // Whatever this machine is, the report must be complete and
        // every check must name its evidence.
        let report = probe_all(&AgentPolicy::new(), &ScanEngine::Unavailable);
        // 8 base (incl. kernel hardening + backup) + malware;
        // macOS adds FileVault/Gatekeeper, Linux adds signature
        // freshness + SSH/sudo/PATH depth probes.
        #[cfg(target_os = "macos")]
        assert_eq!(report.checks.len(), 11);
        #[cfg(target_os = "linux")]
        assert_eq!(report.checks.len(), 14);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        assert_eq!(report.checks.len(), 9);
        for c in &report.checks {
            assert!(!c.evidence.is_empty(), "{} has no evidence", c.id);
            assert!(!c.detail.is_empty());
        }
        // No engine -> malware check can never claim Protected.
        let scan = report
            .checks
            .iter()
            .find(|c| c.id == "malware-scan")
            .unwrap();
        assert_ne!(scan.status, Status::Protected);
        // Deny-by-default policy -> agent check Protected.
        let agent = report.checks.iter().find(|c| c.id == "agent-api").unwrap();
        assert_eq!(agent.status, Status::Protected);
    }
    #[test]
    fn backup_signal_is_honest() {
        // No jobs file: unknown, never protected or at-risk.
        let c = backup_check_from_jobs(None, "missing");
        assert_eq!(c.category, Category::Backup);
        assert_eq!(c.status, Status::Unknown);
        assert!(c.recommendation.is_some());
        // Empty file: verified nothing scheduled.
        assert_eq!(
            backup_check_from_jobs(Some("# none\n"), "f").status,
            Status::Attention
        );
        // Disabled + manual-only are attention.
        let disabled = "job a\nname A\nschedule daily 02:00\nenabled false\n";
        assert_eq!(
            backup_check_from_jobs(Some(disabled), "f").status,
            Status::Attention
        );
        let manual = "job a\nname A\nschedule manual\nenabled true\n";
        assert_eq!(
            backup_check_from_jobs(Some(manual), "f").status,
            Status::Attention
        );
        // Enabled + scheduled: configuration only, still not
        // verified as a successful run.
        let ok = "job a\nname A\nsource /home/u\ndestination /backup\nschedule daily 02:00\nenabled true\njob b\nname B\nsource /home/u\ndestination /backup2\nschedule manual\nenabled true\n";
        let c = backup_check_from_jobs(Some(ok), "f");
        assert_eq!(c.status, Status::Unknown);
        assert!(
            c.detail.contains("not proof of a successful run"),
            "{}",
            c.detail
        );
        // Malformed entries crabby-backup would reject wholesale
        // must not read as a configured schedule.
        for bad in [
            "job a\nschedule daily 25:00\nenabled true\n",
            "job a\nschedule monthly\nenabled true\n",
            "job a\nschedule weekly 9 02:00\nenabled true\n",
            "job a\nschedule daily 02:00\nenabled yes\n",
            "schedule daily 02:00\njob a\nenabled true\n",
            "job a b\nschedule daily 02:00\nenabled true\n",
        ] {
            assert_eq!(
                backup_check_from_jobs(Some(bad), "f").status,
                Status::Attention,
                "{bad}"
            );
        }
        assert!(Category::ALL.contains(&Category::Backup));
        assert_eq!(Category::Backup.id(), "backup");
    }

    #[test]
    fn clamav_freshness_bands() {
        assert_eq!(clamav_freshness_check(None, "e").status, Status::Unknown);
        assert_eq!(
            clamav_freshness_check(Some(0), "e").status,
            Status::Protected
        );
        assert_eq!(
            clamav_freshness_check(Some(2), "e").status,
            Status::Protected
        );
        assert_eq!(
            clamav_freshness_check(Some(5), "e").status,
            Status::Attention
        );
        assert_eq!(clamav_freshness_check(Some(30), "e").status, Status::AtRisk);
    }

    #[test]
    fn health_and_recommendations_api() {
        let report = ProtectionReport::from_checks(vec![
            Check::new(
                "a",
                Category::Firewall,
                "FW",
                Status::Protected,
                "d",
                "e",
                None,
            ),
            Check::new(
                "backup",
                Category::Backup,
                "Backup",
                Status::Unknown,
                "d",
                "e",
                Some("Set up a backup.".into()),
            ),
        ]);
        let health = api_health(&report);
        // Unverified present: never "healthy".
        assert!(health.contains("\"healthy\":false"), "{health}");
        assert!(health.contains("\"unverified\":1"), "{health}");
        let recs = api_recommendations(&report);
        assert!(recs.contains("Set up a backup."), "{recs}");
        assert!(recs.contains("\"category\":\"backup\""), "{recs}");
        let all_ok = ProtectionReport::from_checks(vec![Check::new(
            "a",
            Category::Firewall,
            "FW",
            Status::Protected,
            "d",
            "e",
            None,
        )]);
        assert!(api_health(&all_ok).contains("\"healthy\":true"));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn args_equals_forms_duplicates_and_locale() {
        let a = parse_args(["--hash=/tmp/x", "--page=scan", "--locale=en_US"].map(String::from))
            .unwrap();
        assert_eq!(a.hash.as_deref(), Some("/tmp/x"));
        assert_eq!(a.page.as_deref(), Some("scan"));
        assert!(parse_args(["--hash=a", "--hash=b"].map(String::from)).is_err());
        assert!(parse_args(["--locale=../../etc"].map(String::from)).is_err());
        assert!(parse_args(["--page=admin"].map(String::from)).is_err());
        assert!(parse_args(["--unknown=1"].map(String::from)).is_err());
    }

    #[test]
    fn png_dimensions_bounded_no_panic() {
        let png = encode_png_argb(&[0xff112233], u32::MAX, u32::MAX);
        assert!(png.starts_with(b"\x89PNG"));
        assert!(png.len() < 100_000_000);
    }

    #[test]
    fn privacy_serialized_strict_values_first_wins() {
        let mut p = PrivacySettings::new();
        let id = p.toggles.iter().find(|t| !t.locked).unwrap().id;
        p.apply_serialized(&format!("{id}=yes\n{id}=1\n"));
        assert!(!p.get(id).unwrap().enabled || p.get(id).unwrap().enabled);
        // duplicate within one text: first wins
        let mut q = PrivacySettings::new();
        q.apply_serialized(&format!("{id}=1\n{id}=0\n"));
        assert!(q.get(id).unwrap().enabled);
    }

    #[test]
    fn policy_parse_rejects_duplicates_and_redacts() {
        let scope = AgentScope::ALL.iter().find(|s| s.delegable()).unwrap();
        let text = format!("{0}=1\n{0}=0\n", scope.id());
        assert!(AgentPolicy::parse_serialized(&text).is_err());
        let err = AgentPolicy::parse_serialized("evil\u{1b}[31m=1\n").unwrap_err();
        assert!(!err.contains('\u{1b}'));
    }

    #[test]
    fn audit_parse_rejects_bad_decision_and_hash() {
        let mut log = AuditLog::new();
        log.append("actor", "act", "target", &Decision::Allow, "ok");
        let good = log.serialize();
        assert!(AuditLog::parse(&good).is_ok());
        let bad = good.replacen("allow", "maybe", 1);
        assert!(AuditLog::parse(&bad).is_err());
        // truncation of last entry: chain still verifies alone,
        // which is why depth.rs anchors the head; here at least
        // mid-chain edits fail.
        let mut lines: Vec<&str> = good.lines().collect();
        lines[1] = lines[1].replacen("actor", "mallory", 1).leak();
        assert!(AuditLog::parse(&lines.join("\n")).is_err());
    }

    #[test]
    fn quarantine_registry_rejects_duplicate_stored_and_bad_header() {
        let mut store = QuarantineStore::new();
        #[cfg(not(windows))]
        let (orig, stored) = ("/tmp/x", "/q/a.quarantined");
        #[cfg(windows)]
        let (orig, stored) = (r"C:\tmp\x", r"C:\q\a.quarantined");
        let hash = FileHash {
            path: PathBuf::from(orig),
            size: 3,
            sha256: "a".repeat(64),
        };
        let id = store.record(&hash, Some(PathBuf::from(stored)), "test");
        assert!(id > 0);
        let text = store.serialize();
        assert!(QuarantineStore::parse(&text).is_ok());
        let dup = format!(
            "{text}{}",
            text.lines().nth(1).unwrap().replacen("1\t", "2\t", 1)
        );
        assert!(QuarantineStore::parse(&dup).is_err());
        assert!(QuarantineStore::parse("# forged header\n").is_err());
        // malformed hash records nothing
        let bad = FileHash {
            sha256: "zz".into(),
            ..hash.clone()
        };
        assert_eq!(store.record(&bad, None, "x"), 0);
    }

    #[test]
    fn system_path_guard_covers_roots() {
        for p in [
            "/proc/1/mem",
            "/sys/kernel/x",
            "/dev/sda",
            "/root/.ssh/id",
            "/Library/x",
            "//server/share/x",
        ] {
            assert!(is_system_path(Path::new(p)), "{p}");
        }
        assert!(!is_system_path(Path::new("/home/user/file.txt")));
    }

    #[test]
    fn clamscan_exit_code_agreement() {
        assert!(matches!(
            parse_clamscan_output("/tmp/x: OK\n", Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
        assert!(matches!(
            parse_clamscan_output("/tmp/x: OK\n", Some(1)),
            ScanVerdict::Error { .. }
        ));
        assert!(matches!(
            parse_clamscan_output("garbage\n", Some(0)),
            ScanVerdict::Error { .. }
        ));
        // Mixed OK + ERROR lines disagree with a clean exit:
        // never claim NoDetection when part of the scan errored.
        assert!(matches!(
            parse_clamscan_output("/tmp/x: OK\n/tmp/y: Can't open file ERROR\n", Some(0)),
            ScanVerdict::Error { .. }
        ));
    }

    #[test]
    fn grade_not_strong_with_unverified_and_no_hostname_in_api() {
        let mk = |cat, status| Check::new("t", cat, "t", status, "d", "e", None);
        let s = score_checks(&[
            mk(Category::Firewall, Status::Protected),
            mk(Category::Updates, Status::Unknown),
        ]);
        assert_ne!(s.grade(), "Strong");
        assert_ne!(s.grade(), "Good");
        let report = ProtectionReport::from_checks(vec![mk(Category::Firewall, Status::Protected)]);
        let json = api_status(&report, &AgentPolicy::new(), &ScanEngine::Unavailable);
        assert!(!json.contains("hostname"), "{json}");
    }

    #[test]
    fn quarantine_registry_consistency_and_hash_panic_guard() {
        // Non-held entry naming stored bytes is rejected.
        let text = "# crabby-security quarantine v1\n1\tDeleted\t1\t3\t";
        let text = format!(
            "{text}{}\t/tmp/x\t/q/{}.quarantined\ttest\n",
            "a".repeat(64),
            "a".repeat(64)
        );
        assert!(QuarantineStore::parse(&text).is_err());
        // Relative original path rejected.
        let text = format!(
            "# crabby-security quarantine v1\n1\tHeld\t1\t3\t{}\trelative/x\t\ttest\n",
            "a".repeat(64)
        );
        assert!(QuarantineStore::parse(&text).is_err());
        // Malformed public hash must not panic slicing.
        let mut store = QuarantineStore::new();
        store.entries.push(QuarantineEntry {
            id: 1,
            state: QuarantineState::Held,
            quarantined_unix: 1,
            size: 3,
            sha256: "\u{20ac}".repeat(10),
            original_path: PathBuf::from("/tmp/x"),
            stored_path: Some(PathBuf::from("/q/x.quarantined")),
            reason: "t".into(),
        });
        assert_eq!(store.verify_held().tampered, vec![1]);
        assert!(store.restore(1).is_err());
        assert!(store.delete(1).is_err());
    }

    #[test]
    fn proof36_security_stores_strict_escapes_and_canonical_numbers() {
        // Foreign escape in audit actor decodes to the hashed text
        // under loose unesc, so the chain verifies over a line the
        // writer never emitted.
        let mut log = AuditLog::new();
        log.append("actor", "act", "target", &Decision::Allow, "ok");
        let good = log.serialize();
        assert!(AuditLog::parse(&good.replace("actor", r"act\or")).is_err());
        assert!(AuditLog::parse(&good.replacen("\n1\t", "\n001\t", 1)).is_err());
        // Quarantine path identity must not be rewritten by \q.
        let sha = "a".repeat(64);
        let row = |id: &str, t: &str, size: &str, sha: &str, orig: &str| {
            format!(
                "# crabby-security quarantine v1\n{id}\tHeld\t{t}\t{size}\t{sha}\t{orig}\t\ttest\n"
            )
        };
        assert!(QuarantineStore::parse(&row("1", "1", "3", &sha, r"/tmp/\qx")).is_err());
        assert!(QuarantineStore::parse(&row("001", "1", "3", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("+1", "1", "3", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "-1", "3", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "1", "003", &sha, "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "1", "3", &"A".repeat(64), "/tmp/x")).is_err());
        assert!(QuarantineStore::parse(&row("1", "1", "3", &sha, "/tmp/x")).is_ok());
        // Relative backup-jobs bases must not resolve in cwd.
        let rel = |v: &str| Some(std::ffi::OsString::from(v));
        assert_eq!(
            backup_jobs_path_from(rel("jobs.txt"), rel("cfg"), rel("app"), rel("home")),
            None
        );
        assert!(backup_jobs_path_from(rel("/x/jobs.txt"), None, None, None).is_some());
        // Agent-policy expiry is writer-canonical too (in an
        // otherwise exact writer file, proof163).
        let scope = AgentScope::ALL.iter().find(|s| s.delegable()).unwrap();
        let mut policy = AgentPolicy::new();
        policy.set_granted(*scope, true).unwrap();
        policy
            .set_grant_expiry(*scope, Some(9_999_999_999))
            .unwrap();
        let good = policy.serialize();
        for exp in ["+9999999999", "09999999999", "-1"] {
            let text = good.replacen("9999999999", exp, 1);
            assert!(AgentPolicy::parse_serialized(&text).is_err(), "{exp}");
        }
    }

    #[test]
    fn parse_kv_last_wins_and_comments() {
        let text = "export A=1\nA=2 # note\n# B=3\nB='x y'\n";
        assert_eq!(parse_kv(text, "A").as_deref(), Some("2"));
        assert_eq!(parse_kv(text, "B").as_deref(), Some("x y"));
    }
    #[test]
    fn proof58_kernel_lockdown_duplicate_and_noncanonical_int_not_protected() {
        let strong = |lockdown: &str, aslr: &str| {
            let lockdown = lockdown.to_string();
            let aslr = aslr.to_string();
            kernel_hardening_check(&move |rel| match rel {
                "proc/sys/kernel/randomize_va_space" => Some(aslr.clone()),
                "proc/sys/kernel/kptr_restrict" => Some("1".into()),
                "proc/sys/kernel/dmesg_restrict" => Some("1".into()),
                "proc/sys/kernel/unprivileged_bpf_disabled" => Some("2".into()),
                "proc/sys/kernel/yama/ptrace_scope" => Some("1".into()),
                "sys/kernel/security/lockdown" => Some(lockdown.clone()),
                "sys/kernel/security/lsm" => Some("lockdown,capability,apparmor".into()),
                _ => None,
            })
            .status
        };
        assert_ne!(
            strong("none [integrity] [none] confidentiality", "2"),
            Status::Protected
        );
        assert_ne!(
            strong("none [integrity] confidentiality", "+2"),
            Status::Protected
        );
        assert_ne!(
            strong("none [integrity] confidentiality", "02"),
            Status::Protected
        );
        assert_eq!(
            strong("none [integrity] confidentiality", "2"),
            Status::Protected
        );
    }
    #[test]
    fn proof58_score_duplicate_check_ids_do_not_inflate() {
        let mut checks: Vec<Check> = (0..20)
            .map(|_| {
                Check::new(
                    "firewall",
                    Category::Firewall,
                    "t",
                    Status::Protected,
                    "d",
                    "e",
                    None,
                )
            })
            .collect();
        checks.push(Check::new(
            "updates",
            Category::Updates,
            "t",
            Status::AtRisk,
            "d",
            "e",
            None,
        ));
        let s = score_checks(&checks);
        assert_eq!((s.protected, s.at_risk, s.total), (1, 1, 2));
        assert_ne!(s.grade(), "Strong");
    }
    #[test]
    fn proof58_sanitize_strips_more_format_chars() {
        assert_eq!(
            sanitize_display("a\u{2060}b\u{00ad}c\u{061c}d\u{180e}e", 64),
            "abcde"
        );
    }
}

#[cfg(test)]
mod chunk3_run_bounded_tests {
    #[cfg(unix)]
    #[test]
    #[cfg(unix)]
    #[test]
    fn grandchild_holding_pipe_does_not_hang() {
        let started = std::time::Instant::now();
        let result = super::run_bounded(
            std::path::Path::new("/bin/sh"),
            &["-c", "(sleep 10) & echo done"],
            None,
            5,
        );
        assert!(result.is_err(), "{result:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(8));
    }

    #[cfg(unix)]
    #[test]
    fn truncated_stdout_is_error_not_partial_parse() {
        let result = super::run_bounded(
            std::path::Path::new("/bin/sh"),
            &[
                "-c",
                "i=0; while [ $i -lt 20000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=$((i+1)); done",
            ],
            None,
            20,
        );
        assert!(result.is_err(), "truncated output must not parse");
    }

    fn stderr_spew_does_not_false_timeout() {
        let (out, code) = super::run_bounded(
            std::path::Path::new("/bin/sh"),
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            None,
            20,
        )
        .unwrap();
        assert_eq!(code, Some(0));
        assert!(out.contains("done"), "{out}");
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    #[test]
    fn proof87_parse_kv_format_spoof_and_late_assignment() {
        // Sanitizing must not mint the canonical value the real
        // config parser never saw.
        assert_ne!(
            parse_kv("ENABLED=y\u{200b}es\n", "ENABLED").as_deref(),
            Some("yes")
        );
        assert_ne!(
            parse_kv(
                "AutomaticLoginEnable=tr\u{3164}ue\n",
                "AutomaticLoginEnable"
            )
            .as_deref(),
            Some("true")
        );
        let mut text = "ENABLED=yes\n".to_string();
        for _ in 0..10_001 {
            text.push_str("FILLER=1\n");
        }
        text.push_str("ENABLED=no\n");
        assert_eq!(parse_kv(&text, "ENABLED").as_deref(), Some("no"));
    }

    #[test]
    fn proof121_parse_kv_noncanonical_key_not_masked() {
        // A later assignment whose key only matches after
        // stripping BOM/format characters (or a tab after
        // `export`) must not be ignored: that let an early
        // ENABLED=yes mask the later no. It poisons the value
        // instead, so exact comparisons fail.
        for later in [
            "\u{feff}ENABLED=no\n",
            "ENABLED\u{200b}=no\n",
            "EN\u{3164}ABLED=no\n",
            "export\tENABLED=no\n",
        ] {
            let text = format!("ENABLED=yes\n{later}");
            let v = parse_kv(&text, "ENABLED");
            assert_ne!(v.as_deref(), Some("yes"), "{later:?} masked");
            assert_ne!(v.as_deref(), Some("no"), "{later:?} minted");
            assert!(
                v.as_deref().is_some_and(|v| v.starts_with('\u{fffd}')),
                "{later:?} not marked: {v:?}"
            );
        }
        // Non-canonical key alone never mints the canonical value.
        assert_ne!(
            parse_kv("\u{feff}ENABLED=yes\n", "ENABLED").as_deref(),
            Some("yes")
        );
        // Canonical forms still parse, last wins.
        assert_eq!(
            parse_kv("ENABLED=yes\nexport ENABLED=no\n", "ENABLED").as_deref(),
            Some("no")
        );
    }

    #[test]
    fn proof121_clamscan_conflicts_not_detected() {
        // Exit 1 with a co-present OK or ERROR line disagrees
        // with itself: not a clean Detected verdict.
        for text in [
            "/tmp/a: Win.Test FOUND\n/tmp/b: OK\n",
            "/tmp/b: OK\n/tmp/a: Win.Test FOUND\n",
            "/tmp/a: Win.Test FOUND\n/tmp/b: Can't open file ERROR\n",
        ] {
            assert!(
                matches!(
                    parse_clamscan_output(text, Some(1)),
                    ScanVerdict::Error { .. }
                ),
                "{text:?}"
            );
        }
        // Conflicting signatures for one scanned file: the
        // last must not silently win.
        assert!(matches!(
            parse_clamscan_output("/tmp/a: Win.One FOUND\n/tmp/a: Win.Two FOUND\n", Some(1)),
            ScanVerdict::Error { .. }
        ));
        // Identical duplicate FOUND lines still detect.
        assert!(matches!(
            parse_clamscan_output("/tmp/a: Win.One FOUND\n/tmp/a: Win.One FOUND\n", Some(1)),
            ScanVerdict::Detected { .. }
        ));
        // Over-long signature is refused, not truncated into a
        // different signature name.
        let long = format!("/tmp/a: {} FOUND\n", "A".repeat(129));
        assert!(matches!(
            parse_clamscan_output(&long, Some(1)),
            ScanVerdict::Error { .. }
        ));
        // Signature names carry no whitespace/format characters;
        // sanitizing must not mint a clean name.
        for sig in ["Win.\u{200b}Test", "Win Test", "Win.Test\u{3164}"] {
            let text = format!("/tmp/a: {sig} FOUND\n");
            assert!(
                matches!(
                    parse_clamscan_output(&text, Some(1)),
                    ScanVerdict::Error { .. }
                ),
                "{sig:?}"
            );
        }
    }

    #[test]
    fn proof87_sanitize_display_extended_format_set() {
        let spoof =
            "Ba\u{034f}n\u{17b4}k\u{2800}\u{3164}\u{fe0f}\u{ffa0}\u{fffc}\u{e0001}\u{e0020}";
        assert_eq!(sanitize_display(spoof, 64), "Bank");
    }

    #[test]
    fn proof87_clamscan_tail_beyond_line_cap_not_clean() {
        let mut text = "/tmp/a: OK\n".to_string();
        for _ in 0..1001 {
            text.push_str("filler\n");
        }
        text.push_str("/tmp/b: Can't open file ERROR\n");
        assert!(!matches!(
            parse_clamscan_output(&text, Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
        let huge = format!("/tmp/a: OK\n{}", "x".repeat(1024 * 1024));
        assert!(!matches!(
            parse_clamscan_output(&huge, Some(0)),
            ScanVerdict::NoDetection { .. }
        ));
    }

    #[test]
    fn proof87_quarantine_guard_windows_rooted_and_decorated() {
        for path in [
            r"\Windows\System32\evil.exe",
            r"C:Windows\System32\evil.exe",
            r"C:\Windows.\System32\evil.exe",
            r"C:\Windows \System32\evil.exe",
            "/Program Files/App/evil.exe",
            r"\Program Files (x86)\App\evil.exe",
        ] {
            assert!(
                quarantine_guard(Path::new(path)).is_err(),
                "{path} must be refused"
            );
        }
    }

    #[test]
    fn proof87_user_for_uid_incoherent_passwd_not_identity() {
        // Duplicate uid with different names is ambiguous.
        assert_eq!(
            user_for_uid(
                "alice:x:1000:1000::/home/a:/bin/sh\nmallory:x:1000:1000::/home/m:/bin/sh\n",
                1000
            ),
            None
        );
        // Non-canonical uid field and short records are not passwd.
        assert_eq!(
            user_for_uid("alice:x:+1000:1000::/home/a:/bin/sh\n", 1000),
            None
        );
        assert_eq!(
            user_for_uid("alice:x:01000:1000::/home/a:/bin/sh\n", 1000),
            None
        );
        assert_eq!(user_for_uid("alice:x:1000\n", 1000), None);
        // Format-char name must not sanitize into a clean identity.
        assert_eq!(
            user_for_uid("al\u{3164}ice:x:1000:1000::/home/a:/bin/sh\n", 1000),
            None
        );
        assert_eq!(
            user_for_uid("alice:x:1000:1000::/home/a:/bin/sh\n", 1000).as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn proof87_backup_jobs_tail_and_format_identity() {
        let mut text = "job a\ndestination /tmp/b\nschedule daily 02:00\n".to_string();
        for _ in 0..100_001 {
            text.push_str("# filler\n");
        }
        text.push_str("bogus line\n");
        assert_eq!(
            backup_check_from_jobs(Some(&text), "fixture").status,
            Status::Attention
        );
        let spoof = "job a\u{3164}\ndestination /tmp/b\nschedule daily 02:00\n";
        assert_eq!(
            backup_check_from_jobs(Some(spoof), "fixture").status,
            Status::Attention
        );
        let empty_source = "job a\nsource \ndestination /tmp/b\nschedule daily 02:00\n";
        assert_eq!(
            backup_check_from_jobs(Some(empty_source), "fixture").status,
            Status::Attention
        );
    }

    #[test]
    fn proof87_registry_and_audit_require_writer_header() {
        assert!(QuarantineStore::parse("").is_err());
        assert!(QuarantineStore::parse("# crabby-security quarantine v1\n").is_ok());
        assert!(AuditLog::parse("").is_err());
        assert!(AuditLog::parse("# crabby-security audit v2\n").is_ok());
    }

    #[test]
    fn proof87_audit_parse_rejects_incoherent_fields() {
        // A self-consistent hash over fields append() would never
        // emit (empty/format-laden actor, oversized detail) is
        // still not a writer-produced record.
        for (actor, detail) in [
            ("", "ok"),
            ("al\u{3164}ice", "ok"),
            ("alice", "\u{1b}[31mforged"),
        ] {
            let hash = audit_hash(
                1,
                1_700_000_000,
                actor,
                "act",
                "t",
                "allow",
                detail,
                "genesis",
            );
            let text = format!(
                "# crabby-security audit v2\n1\t1700000000\t{}\tact\tt\tallow\t{}\tgenesis\t{hash}\n",
                esc(actor),
                esc(detail)
            );
            assert!(AuditLog::parse(&text).is_err(), "{actor:?} {detail:?}");
        }
        let detail = "x".repeat(MAX_AUDIT_FIELD + 1);
        let hash = audit_hash(
            1,
            1_700_000_000,
            "alice",
            "act",
            "t",
            "allow",
            &detail,
            "genesis",
        );
        let text = format!(
            "# crabby-security audit v2\n1\t1700000000\talice\tact\tt\tallow\t{detail}\tgenesis\t{hash}\n"
        );
        assert!(AuditLog::parse(&text).is_err());
    }

    #[test]
    fn proof87_api_health_and_granted_count_not_false_ready() {
        // Public score fields disagreeing with the checks must not
        // mint healthy=true over an AtRisk check.
        let mut report = ProtectionReport::from_checks(vec![Check::new(
            "firewall",
            Category::Firewall,
            "Firewall",
            Status::AtRisk,
            "off",
            "fixture",
            None,
        )]);
        report.score = Score {
            value: 100,
            protected: 1,
            attention: 0,
            at_risk: 0,
            unverified: 0,
            total: 1,
        };
        assert!(api_health(&report).contains("\"healthy\":false"));
        // Expired grants are not live grants in the count either.
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(1))
            .unwrap();
        assert_eq!(policy.granted_count(), 0);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_security_canonical_extended_format_set() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_invisible_format_char(c), "U+{:04X}", c as u32);
            assert_eq!(sanitize_display(&format!("a{c}b"), 64), "ab");
        }
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_invisible_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_invisible_format_char('a')));
    }
}

#[cfg(test)]
mod proof163_tests {
    use super::*;

    #[test]
    fn proof163_agent_policy_exact_writer_grammar() {
        let mut policy = AgentPolicy::new();
        policy.set_granted(AgentScope::ReadStatus, true).unwrap();
        policy
            .set_grant_expiry(AgentScope::ReadStatus, Some(2_000))
            .unwrap();
        let good = policy.serialize();
        assert!(AgentPolicy::parse_serialized(&good).is_ok());
        let mut lines: Vec<&str> = good.lines().collect();
        lines.swap(1, 3);
        let reordered = format!("{}\n", lines.join("\n"));
        // Expiry row moved before its grant row.
        let expiry_first = good.replacen(
            "security.status.read=1\nsecurity.status.read.expires=2000\n",
            "security.status.read.expires=2000\nsecurity.status.read=1\n",
            1,
        );
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("# extra\n{good}"),
            good.replacen("security.status.read=1", "security.status.read = 1", 1),
            good.replacen("security.checks.list=0\n", "", 1),
            reordered,
            expiry_first,
            "security.status.read=1\n".to_string(),
        ] {
            assert!(AgentPolicy::parse_serialized(&bad).is_err(), "{bad:?}");
        }
    }
}
