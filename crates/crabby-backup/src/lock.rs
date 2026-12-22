//! Per-job inter-process lock for mutating backup operations.
//!
//! Backup, chunk-GC execute, restore execute and retention all
//! mutate (or read-while-others-mutate) one job's snapshot folder
//! and chunk store, so they serialize on one lock per job:
//! `<job-dir>/.job.lock`, created atomically with `create_new`
//! (`O_EXCL`). Whoever creates it owns the job until the guard is
//! dropped; everyone else gets [`BackupError::Locked`] naming the
//! owner recorded in the file (operation, pid, host, start time).
//! Read-only paths (GC/restore planning, verify, listing) do not
//! take the lock: planning is fail-closed on a `.partial-`
//! snapshot, and every execute path re-validates under the lock.
//!
//! Why this matters: without it, GC could delete a chunk a
//! same-job backup had just ingested (or was about to reuse)
//! before the new manifest landed, retention could remove a
//! snapshot mid-restore, and two backups could race snapshot ids
//! and the history log.
//!
//! Stale-lock policy (conservative, by design): a lock is **never
//! stolen automatically** — not by age, not by pid liveness, not
//! by host. Pid reuse, clock skew, a shared/network destination
//! written from another machine, and a backup that legitimately
//! runs for hours all make "looks stale" indistinguishable from
//! "live". The owner record is diagnostics for a human decision.
//! A crash therefore leaves the lock file behind and later
//! operations refuse with the owner named, until a human breaks
//! it explicitly through the plan/confirm flow:
//! [`plan_lock_break`] reports exactly what is there, and
//! [`execute_lock_break`] removes only files whose contents are
//! byte-identical to that plan (so a lock released and re-acquired
//! by a live run in the meantime is never the one deleted). The
//! CLI mirrors this as `--lock-break-plan <id>` then
//! `--lock-break-execute <id>:<confirmation-token>`.
//!
//! Transition compat: the daemon historically used
//! `<job-dir>/.daemon.lock` around its own runs only. Acquisition
//! now also creates that file (same owner record), so an older
//! binary's daemon tick and a newer binary's GC/backup still
//! exclude each other during an upgrade overlap, and a leftover
//! legacy lock blocks new operations instead of being ignored.
//! Both files are released on drop, each only if its contents are
//! still exactly this guard's record (a manually broken and
//! re-acquired lock is never deleted by the old owner's drop).
//!
//! Honest limit: exclusion relies on the filesystem honouring
//! atomic `create_new` (`O_EXCL`). Local filesystems do; some
//! network filesystems historically have not. A destination on
//! such a share shared between machines is best-effort, which is
//! one more reason stale locks are never auto-stolen.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{hex, invalid, BackupError, BackupJob, Result};

/// The per-job lock file, directly under the job directory.
pub const JOB_LOCK_NAME: &str = ".job.lock";
/// Pre-lock daemon-only lock file; still created/honoured for
/// mixed-version exclusion (see module docs).
pub const LEGACY_DAEMON_LOCK_NAME: &str = ".daemon.lock";

static TOKEN_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Who holds (or held) a job lock, as recorded in the lock file.
/// Diagnostics for a human stale-lock decision; never used to
/// decide stealing automatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockOwner {
    /// Operation that took the lock (`backup`, `gc-execute`,
    /// `restore`, `retention`, ...).
    pub operation: String,
    pub pid: u32,
    pub host: String,
    pub started_unix: u64,
    /// Unique per acquisition; distinguishes a re-acquired lock
    /// from the one a plan/drop refers to.
    pub token: String,
}

impl LockOwner {
    pub fn describe(&self) -> String {
        format!(
            "{} by pid {} on {} since {} (token {})",
            self.operation,
            self.pid,
            self.host,
            crate::format_unix(self.started_unix),
            self.token
        )
    }

    fn to_text(&self) -> String {
        format!(
            "crabby-backup job lock v1\noperation {}\npid {}\nhost {}\nstarted {}\ntoken {}\n",
            self.operation, self.pid, self.host, self.started_unix, self.token
        )
    }

    fn from_text(text: &str) -> Option<Self> {
        // Exact writer shape (proof79): header first, each key
        // once, no unknown keys, no padding, canonical numbers,
        // no format-spoofed identities. A spliced second record
        // must not overwrite the recorded owner.
        if !text.ends_with('\n') || text.contains('\r') {
            return None;
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup job lock v1") {
            return None;
        }
        let mut operation = None;
        let mut pid = None;
        let mut host = None;
        let mut started_unix = None;
        let mut token = None;
        for line in lines {
            let (key, value) = line.split_once(' ')?;
            if value.is_empty()
                || value.len() > 128
                || value.starts_with(' ')
                || value.ends_with(' ')
                || value.chars().any(|c| c.is_control() || c.is_whitespace())
                || crate::has_invisible_format(value)
            {
                return None;
            }
            match key {
                "operation" if operation.is_none() => operation = Some(value.to_string()),
                "pid" if pid.is_none() => {
                    pid = crate::parse_canonical_u64(value)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|v| *v > 0)
                }
                "host" if host.is_none() => host = Some(value.to_string()),
                "started" if started_unix.is_none() => {
                    started_unix = crate::parse_canonical_u64(value)
                }
                "token" if token.is_none() => token = Some(value.to_string()),
                _ => return None,
            }
        }
        Some(Self {
            operation: operation?,
            pid: pid?,
            host: host?,
            started_unix: started_unix?,
            token: token?,
        })
    }
}

fn sanitize_field(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || c.is_whitespace() || crate::is_invisible_format_char(c) {
                '-'
            } else {
                c
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".into()
    } else {
        cleaned
    }
}

fn host_name() -> String {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return sanitize_field(&v);
            }
        }
    }
    if let Ok(v) = fs::read_to_string("/etc/hostname") {
        if !v.trim().is_empty() {
            return sanitize_field(&v);
        }
    }
    "unknown-host".into()
}

fn new_owner(operation: &str) -> LockOwner {
    let seq = TOKEN_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    LockOwner {
        operation: sanitize_field(operation),
        pid: std::process::id(),
        host: host_name(),
        started_unix: crate::now_unix(),
        token: format!("{}-{nanos:x}-{seq}", std::process::id()),
    }
}

/// Read a lock file's raw contents (capped; a lock record is a
/// few short lines, anything huge is not ours to interpret).
fn read_lock_raw(path: &Path) -> std::io::Result<String> {
    let mut buf = Vec::new();
    crate::open_regular_no_follow(path)?
        .take(4096)
        .read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Owner record of an existing lock file, retrying briefly: a
/// holder creates the file atomically and writes the record
/// immediately after, so a contender can observe it empty for a
/// moment. Still unparseable after the retries means a crash
/// mid-write or a foreign file — reported as such, never stolen.
fn read_owner(path: &Path) -> Option<LockOwner> {
    for attempt in 0..20 {
        if let Ok(raw) = read_lock_raw(path) {
            if let Some(owner) = LockOwner::from_text(&raw) {
                return Some(owner);
            }
        }
        if attempt + 1 < 20 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    None
}

fn locked_error(operation: &str, path: &Path, legacy: bool) -> BackupError {
    let owner = match read_owner(path) {
        Some(owner) => owner.describe(),
        None => "owner record unreadable or incomplete (crashed mid-write, or not a Crabby lock)"
            .to_string(),
    };
    BackupError::Locked(format!(
        "{operation} refused: job lock {} is held ({owner}){}; \
         if that process is dead, break it explicitly with \
         --lock-break-plan/--lock-break-execute; locks are never stolen automatically",
        path.display(),
        if legacy { " [legacy daemon lock]" } else { "" }
    ))
}

/// RAII per-job lock guard. Dropping releases the lock (success,
/// error and panic paths alike); a process crash leaves the file
/// behind for the explicit break flow.
#[derive(Debug)]
pub struct JobLock {
    paths: Vec<PathBuf>,
    owner: LockOwner,
    raw: String,
}

impl JobLock {
    /// Acquire the lock for `job` for `operation`, or refuse with
    /// [`BackupError::Locked`] naming the current owner. Creates
    /// the job directory if needed (first backup). The job is
    /// validated first so a crafted job id cannot aim the lock
    /// (or the operation behind it) outside the destination.
    pub fn acquire_for_job(job: &BackupJob, operation: &str) -> Result<Self> {
        job.validate()?;
        Self::acquire(&job.job_dir(), operation)
    }

    /// Acquire the lock in an existing job directory (restore
    /// derives it from the snapshot layout). Creates the
    /// directory if missing.
    pub fn acquire(job_dir: &Path, operation: &str) -> Result<Self> {
        // Ancestors are the caller's chosen destination chain;
        // the job directory itself must be real, or a planted
        // symlink there redirects the lock and every write the
        // operation behind it makes.
        if let Some(parent) = job_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        crate::ensure_real_dir(job_dir)?;
        let owner = new_owner(operation);
        let raw = owner.to_text();
        let job_lock = job_dir.join(JOB_LOCK_NAME);
        let legacy_lock = job_dir.join(LEGACY_DAEMON_LOCK_NAME);
        // Bounded retries cover one race: the holder released
        // between our create_new failing and our owner read.
        for _ in 0..3 {
            match create_lock_file(&job_lock, &raw) {
                Ok(()) => match create_lock_file(&legacy_lock, &raw) {
                    Ok(()) => {
                        return Ok(Self {
                            paths: vec![job_lock, legacy_lock],
                            owner,
                            raw,
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        // Legacy holder (older daemon, or its
                        // crash leftover): release ours, refuse.
                        remove_if_ours(&job_lock, &raw);
                        if legacy_lock.exists() {
                            return Err(locked_error(operation, &legacy_lock, true));
                        }
                        continue;
                    }
                    Err(e) => {
                        remove_if_ours(&job_lock, &raw);
                        return Err(e.into());
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if job_lock.exists() {
                        return Err(locked_error(operation, &job_lock, false));
                    }
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(locked_error(operation, &job_lock, false))
    }

    pub fn owner(&self) -> &LockOwner {
        &self.owner
    }

    /// Primary lock file path (the legacy companion is beside it).
    pub fn path(&self) -> &Path {
        &self.paths[0]
    }
}

fn create_lock_file(path: &Path, raw: &str) -> std::io::Result<()> {
    // create_new is the atomic test-and-set; it also refuses to
    // follow a planted symlink at the lock path.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(e) = file
        .write_all(raw.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Remove a lock file only if it still holds exactly `raw` —
/// never delete a lock someone else re-acquired after ours was
/// broken manually.
fn remove_if_ours(path: &Path, raw: &str) {
    if read_lock_raw(path).map(|cur| cur == raw).unwrap_or(false) {
        let _ = fs::remove_file(path);
    }
}

impl Drop for JobLock {
    fn drop(&mut self) {
        for path in &self.paths {
            remove_if_ours(path, &self.raw);
        }
    }
}

// ------------------------------------------------------- stale break

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBreakEntry {
    pub path: PathBuf,
    /// Exact contents seen at plan time; execute compares.
    pub raw: String,
    /// Parsed owner, when the record is a Crabby lock record.
    pub owner: Option<LockOwner>,
}

/// A plan to break a job's leftover lock file(s). Deletes
/// nothing; [`execute_lock_break`] re-validates contents first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBreakPlan {
    pub job_dir: PathBuf,
    pub entries: Vec<LockBreakEntry>,
}

impl LockBreakPlan {
    /// Token a human confirms after seeing the plan (CLI:
    /// `--lock-break-execute <id>:<token>`). Bound to the exact
    /// lock contents planned, so confirming an old plan cannot
    /// break a different, newer lock.
    pub fn confirmation_token(&self) -> String {
        let mut material = String::new();
        for entry in &self.entries {
            material.push_str(&entry.path.display().to_string());
            material.push('\n');
            material.push_str(&entry.raw);
            material.push('\n');
        }
        hex(&foundation::crypto::sha256(material.as_bytes()))
    }

    pub fn summary(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            let owner = match &entry.owner {
                Some(owner) => owner.describe(),
                None => "owner record unreadable or incomplete".to_string(),
            };
            out.push_str(&format!("{}: {owner}\n", entry.path.display()));
        }
        out.push_str(&format!(
            "confirmation token: {}",
            self.confirmation_token()
        ));
        out
    }
}

/// Plan breaking whatever lock file(s) a job directory holds.
/// Refuses when there is no lock to break.
pub fn plan_lock_break(job_dir: &Path) -> Result<LockBreakPlan> {
    let mut entries = Vec::new();
    for name in [JOB_LOCK_NAME, LEGACY_DAEMON_LOCK_NAME] {
        let path = job_dir.join(name);
        match read_lock_raw(&path) {
            Ok(raw) => entries.push(LockBreakEntry {
                owner: LockOwner::from_text(&raw),
                path,
                raw,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if entries.is_empty() {
        return invalid(format!(
            "no job lock present in {}; nothing to break",
            job_dir.display()
        ));
    }
    Ok(LockBreakPlan {
        job_dir: job_dir.to_path_buf(),
        entries,
    })
}

/// Execute a lock-break plan: remove each planned lock file only
/// if its contents are still byte-identical to the plan. If any
/// changed (released and re-acquired by a live run, or edited),
/// refuse and remove nothing. The caller is asserting the owner
/// is dead; this function cannot know that, which is why it is
/// only reachable through the explicit plan/confirm flow.
pub fn execute_lock_break(plan: &LockBreakPlan) -> Result<usize> {
    for entry in &plan.entries {
        match read_lock_raw(&entry.path) {
            Ok(raw) if raw == entry.raw => {}
            Ok(_) => {
                return invalid(format!(
                    "lock break refused: {} changed since planning (a live run may hold it now); re-plan",
                    entry.path.display()
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return invalid(format!(
                    "lock break refused: {} vanished since planning; re-plan",
                    entry.path.display()
                ));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut removed = 0;
    for entry in &plan.entries {
        fs::remove_file(&entry.path)?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-lock-test-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn proof79_lock_record_strict_shape() {
        let good = "crabby-backup job lock v1\noperation backup\npid 42\nhost box\nstarted 10\ntoken abc-123\n";
        assert!(LockOwner::from_text(good).is_some());
        for bad in [
            good.replace("pid 42", "pid 042"),
            good.replace("pid 42", "pid +42"),
            good.replace("pid 42", "pid 0"),
            good.replace("started 10", "started 010"),
            format!("{good}pid 7\n"),
            format!("{good}future x\n"),
            good.replace("crabby-backup job lock v1\n", ""),
            good.replace("host box", "host  box"),
            good.replace("host box", "host box "),
            good.replace("operation backup", "operation back\u{061c}up"),
            good.replace("token abc-123", "token abc 123"),
        ] {
            assert!(LockOwner::from_text(&bad).is_none(), "{bad:?}");
        }
    }
    #[test]
    fn acquire_contention_and_release_on_drop() {
        let tmp = TempDir::new("contention");
        let job_dir = tmp.path().join("job");
        let first = JobLock::acquire(&job_dir, "backup").unwrap();
        assert!(job_dir.join(JOB_LOCK_NAME).exists());
        assert!(job_dir.join(LEGACY_DAEMON_LOCK_NAME).exists());
        let owner = read_owner(&job_dir.join(JOB_LOCK_NAME)).unwrap();
        assert_eq!(owner.operation, "backup");
        assert_eq!(owner.pid, std::process::id());
        assert!(!owner.host.is_empty());
        assert!(owner.started_unix > 0);
        assert_eq!(owner.token, first.owner().token);

        // A second holder (another process would see the same)
        // is refused with the owner named, and steals nothing.
        let err = JobLock::acquire(&job_dir, "gc-execute").unwrap_err();
        assert!(matches!(err, BackupError::Locked(_)), "{err}");
        let msg = err.to_string();
        assert!(msg.contains("gc-execute refused"), "{msg}");
        assert!(msg.contains("backup by pid"), "{msg}");
        assert!(msg.contains("never stolen"), "{msg}");
        assert_eq!(
            read_owner(&job_dir.join(JOB_LOCK_NAME)).unwrap().token,
            first.owner().token
        );

        // Release on drop: both files gone, re-acquire works.
        drop(first);
        assert!(!job_dir.join(JOB_LOCK_NAME).exists());
        assert!(!job_dir.join(LEGACY_DAEMON_LOCK_NAME).exists());
        let _second = JobLock::acquire(&job_dir, "retention").unwrap();
    }

    #[test]
    fn concurrent_threads_exactly_one_wins() {
        let tmp = TempDir::new("threads");
        let job_dir = tmp.path().join("job");
        fs::create_dir_all(&job_dir).unwrap();
        let wins = std::sync::Arc::new(AtomicUsize::new(0));
        let refused = std::sync::Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for i in 0..8 {
            let dir = job_dir.clone();
            let wins = wins.clone();
            let refused = refused.clone();
            handles.push(std::thread::spawn(move || {
                match JobLock::acquire(&dir, &format!("op-{i}")) {
                    Ok(lock) => {
                        wins.fetch_add(1, Ordering::SeqCst);
                        // Hold until every contender has been
                        // refused, so the count is deterministic.
                        for _ in 0..1000 {
                            if refused.load(Ordering::SeqCst) == 7 {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        drop(lock);
                    }
                    Err(BackupError::Locked(_)) => {
                        refused.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) => panic!("unexpected lock error: {e}"),
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(wins.load(Ordering::SeqCst), 1);
        assert_eq!(refused.load(Ordering::SeqCst), 7);
        assert!(!job_dir.join(JOB_LOCK_NAME).exists());
    }

    #[test]
    fn crash_leftover_blocks_until_explicit_break() {
        let tmp = TempDir::new("crash");
        let job_dir = tmp.path().join("job");
        // Simulate a crashed holder: lock files left behind with
        // an old start time. Age alone must never steal it.
        let stale = LockOwner {
            operation: "backup".into(),
            pid: 999_999,
            host: "old-host".into(),
            started_unix: 1_600_000_000,
            token: "dead-token".into(),
        };
        fs::create_dir_all(&job_dir).unwrap();
        fs::write(job_dir.join(JOB_LOCK_NAME), stale.to_text()).unwrap();
        fs::write(job_dir.join(LEGACY_DAEMON_LOCK_NAME), stale.to_text()).unwrap();
        let err = JobLock::acquire(&job_dir, "backup").unwrap_err();
        assert!(matches!(err, BackupError::Locked(_)), "{err}");
        assert!(err.to_string().contains("old-host"), "{err}");

        // Plan reports both files and deletes nothing.
        let plan = plan_lock_break(&job_dir).unwrap();
        assert_eq!(plan.entries.len(), 2);
        assert!(plan.summary().contains("dead-token"));
        assert!(job_dir.join(JOB_LOCK_NAME).exists());
        let token = plan.confirmation_token();
        assert_eq!(token.len(), 64);

        // Execute with the confirmed plan removes exactly those.
        assert_eq!(execute_lock_break(&plan).unwrap(), 2);
        assert!(!job_dir.join(JOB_LOCK_NAME).exists());
        let _lock = JobLock::acquire(&job_dir, "backup").unwrap();
    }

    #[test]
    fn break_refuses_when_lock_changed_since_plan() {
        let tmp = TempDir::new("break-changed");
        let job_dir = tmp.path().join("job");
        let held = JobLock::acquire(&job_dir, "backup").unwrap();
        let plan = plan_lock_break(&job_dir).unwrap();
        // Owner finished and a new live run took the lock: the
        // old plan must not delete the new owner's lock.
        drop(held);
        let live = JobLock::acquire(&job_dir, "gc-execute").unwrap();
        let err = execute_lock_break(&plan).unwrap_err();
        assert!(err.to_string().contains("changed since planning"), "{err}");
        assert!(job_dir.join(JOB_LOCK_NAME).exists());
        assert_eq!(
            read_owner(&job_dir.join(JOB_LOCK_NAME)).unwrap().token,
            live.owner().token
        );
        // And a plan against no lock at all refuses.
        drop(live);
        assert!(plan_lock_break(&job_dir).is_err());
    }

    #[test]
    fn legacy_daemon_lock_alone_blocks_and_breaks() {
        let tmp = TempDir::new("legacy");
        let job_dir = tmp.path().join("job");
        fs::create_dir_all(&job_dir).unwrap();
        // An older binary's daemon lock (free-form contents).
        fs::write(
            job_dir.join(LEGACY_DAEMON_LOCK_NAME),
            "pid 4242 started 1700000000\n",
        )
        .unwrap();
        let err = JobLock::acquire(&job_dir, "gc-execute").unwrap_err();
        assert!(matches!(err, BackupError::Locked(_)), "{err}");
        assert!(err.to_string().contains("legacy daemon lock"), "{err}");
        // Our half-acquired job lock was released on refusal.
        assert!(!job_dir.join(JOB_LOCK_NAME).exists());
        // Explicit break clears it, then acquisition works.
        let plan = plan_lock_break(&job_dir).unwrap();
        assert_eq!(plan.entries.len(), 1);
        assert!(plan.entries[0].owner.is_none());
        execute_lock_break(&plan).unwrap();
        let _lock = JobLock::acquire(&job_dir, "gc-execute").unwrap();
    }

    #[test]
    fn drop_never_deletes_a_reacquired_lock() {
        let tmp = TempDir::new("drop-reacquired");
        let job_dir = tmp.path().join("job");
        let first = JobLock::acquire(&job_dir, "backup").unwrap();
        // Human broke the lock mid-run and another run took it;
        // the first guard's drop must leave the new lock alone.
        execute_lock_break(&plan_lock_break(&job_dir).unwrap()).unwrap();
        let second = JobLock::acquire(&job_dir, "retention").unwrap();
        drop(first);
        assert!(job_dir.join(JOB_LOCK_NAME).exists());
        assert_eq!(
            read_owner(&job_dir.join(JOB_LOCK_NAME)).unwrap().token,
            second.owner().token
        );
    }

    #[test]
    fn unparseable_lock_is_never_stolen() {
        let tmp = TempDir::new("unparseable");
        let job_dir = tmp.path().join("job");
        fs::create_dir_all(&job_dir).unwrap();
        fs::write(job_dir.join(JOB_LOCK_NAME), "garbage\x07not a lock").unwrap();
        let err = JobLock::acquire(&job_dir, "backup").unwrap_err();
        assert!(matches!(err, BackupError::Locked(_)), "{err}");
        assert!(err.to_string().contains("unreadable"), "{err}");
        assert!(job_dir.join(JOB_LOCK_NAME).exists());
    }
}

#[cfg(test)]
mod proof100_tests {
    use super::*;

    #[test]
    fn proof100_lock_sanitize_field_strips_format() {
        // sanitize_field mapped only control/whitespace, so a
        // format-spoofed host/operation was written into a
        // lock file from_text then refused as unreadable.
        assert_eq!(sanitize_field("ho\u{202e}st\u{e0100}"), "ho-st-");
        assert_eq!(sanitize_field("plain-host"), "plain-host");
    }
}
