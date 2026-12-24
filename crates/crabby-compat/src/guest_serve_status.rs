//! Counts-only status seam for the host guest-agent serve loop.
//!
//! `guest-agent serve` / `vm guest serve` report their counters
//! only in the final stdout report, so a shell or UI consumer
//! cannot tell whether the host channel is listening, serving
//! a session, or finished while it runs. This module is that
//! seam: a strict, fixed-key-order text snapshot the serve
//! loop rewrites atomically (0600, symlinked target/parent
//! refused) on listen, on each session start/end, and at the
//! end of the run.
//!
//! The snapshot carries counts and state tokens only — never
//! window titles, file names, clipboard contents, socket
//! paths, or error strings (a failed session is a count, not
//! its reason; the reason stays on the serve process's
//! stderr). Parsing is strict: exact header, exact keys in
//! order, canonical decimal counts, known state/stopped
//! tokens, and cross-field consistency (clean + failed never
//! exceeds started; a terminal state must name how it
//! stopped, a live state must not). Anything else is corrupt
//! and refused whole, never read as zeros.
//!
//! Honest limits: the file is a snapshot, not a heartbeat.
//! Version 2 stamps each snapshot with the writer's pid,
//! the write time (unix epoch seconds), and — when the
//! socket is bound — the socket file's device/inode
//! identity, so a serve process killed mid-session is now
//! detectable after the fact: [`GuestServeStatus::freshness`]
//! reports `writer-gone` when the stamped pid no longer
//! exists and `socket-mismatch` when the socket path no
//! longer names the stamped file. That is detection, not
//! proof of life: a pid can be reused by an unrelated
//! process after the writer dies, the stamp is only as
//! fresh as the last rewrite, and the file is owner-only
//! (0600) but not tamper-proof against the owning account,
//! which could forge any stamp. Version 1 snapshots carry
//! no stamp, so their freshness is unknown (`legacy`):
//! accepting them is a migration window, not a permanent
//! promise — readers close it with the CLI's
//! `--require-stamp` sunset, after which an unstamped
//! snapshot is refused rather than judged. The stamp age
//! is advisory on its own; it only becomes a verdict
//! (`stale-age`) when a reader judges it against a
//! maximum age, and then only for a non-terminal run —
//! an ended run is supposed to be old. A stamp dated
//! further into the future than
//! [`FUTURE_STAMP_TOLERANCE_SECS`] is `clock-skew`, not
//! brand-new: writer and reader clocks disagree, so no
//! age computed from that stamp means anything. Pid
//! existence is probed with `kill(pid, 0)`, which does not cross
//! pid namespaces: a reader inside a container (or a
//! different namespace than the writer) can see a live
//! writer as gone, or an unrelated in-namespace process
//! as the writer, so `Live` is weaker still for
//! containerised readers. And when no socket identity is
//! bound (`socket-dev`/`socket-ino` zero), socket binding
//! was never verified at all — `Live` then says nothing
//! about whether the socket path still names the file
//! the writer bound. Consumers must still treat the
//! counters as last-reported state.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on a status snapshot. A valid one is a few
/// hundred bytes; anything larger is corrupt or hostile.
pub const MAX_SERVE_STATUS_BYTES: u64 = 4096;

/// How far a snapshot stamp may lie ahead of the reader's
/// clock before the verdict is `clock-skew` instead of
/// age 0. Covers ordinary clock jitter and small NTP
/// steps between writer and reader; beyond it the stamp
/// cannot be trusted to compute an age at all.
pub const FUTURE_STAMP_TOLERANCE_SECS: u64 = 120;

const HEADER: &str = "crabby-guest-serve-status 2";
const HEADER_V1: &str = "crabby-guest-serve-status 1";

/// Where the serve loop is in its lifecycle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServeState {
    /// Socket bound, waiting for a guest connection.
    #[default]
    Listening,
    /// A guest session is in progress.
    Serving,
    /// The run finished (see `stopped`).
    Ended,
    /// The run failed before/at accept (see `stopped`).
    Failed,
}

impl ServeState {
    pub fn token(self) -> &'static str {
        match self {
            ServeState::Listening => "listening",
            ServeState::Serving => "serving",
            ServeState::Ended => "ended",
            ServeState::Failed => "failed",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "listening" => Some(ServeState::Listening),
            "serving" => Some(ServeState::Serving),
            "ended" => Some(ServeState::Ended),
            "failed" => Some(ServeState::Failed),
            _ => None,
        }
    }

    fn is_terminal(self) -> bool {
        matches!(self, ServeState::Ended | ServeState::Failed)
    }
}

/// Why a serve run stopped accepting. `None` while live.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServeStopped {
    #[default]
    None,
    MaxSessions,
    AcceptTimeout,
    AcceptError,
    BindError,
    StatusError,
}

impl ServeStopped {
    pub fn token(self) -> &'static str {
        match self {
            ServeStopped::None => "none",
            ServeStopped::MaxSessions => "max-sessions",
            ServeStopped::AcceptTimeout => "accept-timeout",
            ServeStopped::AcceptError => "accept-error",
            ServeStopped::BindError => "bind-error",
            ServeStopped::StatusError => "status-error",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "none" => Some(ServeStopped::None),
            "max-sessions" => Some(ServeStopped::MaxSessions),
            "accept-timeout" => Some(ServeStopped::AcceptTimeout),
            "accept-error" => Some(ServeStopped::AcceptError),
            "bind-error" => Some(ServeStopped::BindError),
            "status-error" => Some(ServeStopped::StatusError),
            _ => None,
        }
    }
}

/// Whether a stamped snapshot's writer still appears to
/// be the live owner of its socket. See
/// [`GuestServeStatus::freshness`] for the exact rules and
/// the pid-reuse caveat: `Live` means "not proven gone",
/// never proof the writer is the same process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeFreshness {
    /// No writer stamp (a v1 snapshot, or an unstamped v2
    /// one): freshness is unknown.
    Legacy,
    /// Writer pid exists and, when bound and checked, the
    /// socket identity still matches.
    Live { age_secs: u64 },
    /// The stamped writer pid no longer exists; the
    /// snapshot is stale last-reported state.
    WriterGone { age_secs: u64 },
    /// A socket identity was stamped but the socket path
    /// is missing or names a different file now.
    SocketMismatch { age_secs: u64 },
    /// The stamp lies more than
    /// [`FUTURE_STAMP_TOLERANCE_SECS`] ahead of the
    /// reader's clock: writer and reader clocks disagree,
    /// so no age can be computed from this stamp.
    ClockSkew { ahead_secs: u64 },
    /// The writer appears live but a non-terminal run's
    /// snapshot is older than the maximum age the reader
    /// judged it against.
    StaleAge { age_secs: u64 },
}

impl ServeFreshness {
    pub fn token(&self) -> &'static str {
        match self {
            ServeFreshness::Legacy => "legacy",
            ServeFreshness::Live { .. } => "live",
            ServeFreshness::WriterGone { .. } => "writer-gone",
            ServeFreshness::SocketMismatch { .. } => "socket-mismatch",
            ServeFreshness::ClockSkew { .. } => "clock-skew",
            ServeFreshness::StaleAge { .. } => "stale-age",
        }
    }

    /// Seconds since the snapshot was stamped, when a
    /// stamp exists and an age can be computed from it;
    /// `None` for `Legacy` (no stamp) and `ClockSkew`
    /// (stamp ahead of the reader's clock).
    pub fn age_secs(&self) -> Option<u64> {
        match self {
            ServeFreshness::Legacy | ServeFreshness::ClockSkew { .. } => None,
            ServeFreshness::Live { age_secs }
            | ServeFreshness::WriterGone { age_secs }
            | ServeFreshness::SocketMismatch { age_secs }
            | ServeFreshness::StaleAge { age_secs } => Some(*age_secs),
        }
    }
}

/// One counts-only snapshot of a serve run. Cumulative over
/// every session the run has served so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestServeStatus {
    pub state: ServeState,
    pub stopped: ServeStopped,
    pub sessions_started: u64,
    pub sessions_clean: u64,
    pub sessions_failed: u64,
    pub messages: u64,
    pub peak_windows: u64,
    pub files_received: u64,
    pub files_sent: u64,
    pub files_aborted: u64,
    pub files_retained_for_resume: u64,
    pub window_control_sent: u64,
    pub window_control_unsent: u64,
    /// Pid of the process that stamped this snapshot;
    /// 0 = unknown/unbound (legacy or unstamped).
    pub writer_pid: u64,
    /// Unix epoch seconds when the snapshot was stamped;
    /// 0 = unknown/unbound. Paired with `writer_pid`: both
    /// zero or both nonzero.
    pub updated_epoch_secs: u64,
    /// Device of the bound socket file at stamp time;
    /// 0 = unknown/unbound.
    pub socket_dev: u64,
    /// Inode of the bound socket file at stamp time;
    /// 0 = unknown/unbound. Paired with `socket_dev`: both
    /// zero or both nonzero.
    pub socket_ino: u64,
}

impl GuestServeStatus {
    /// Fold one finished session's report counts in. A failed
    /// session contributes only its failure count: its partial
    /// counters are not in the error report, and inventing
    /// them would overstate what was proven.
    pub fn record_session(&mut self, report: &crate::guest_transport::TransportReport) {
        self.sessions_clean = self.sessions_clean.saturating_add(1);
        self.messages = self.messages.saturating_add(report.messages as u64);
        self.peak_windows = self.peak_windows.max(report.peak_windows as u64);
        self.files_received = self
            .files_received
            .saturating_add(report.files_received.len() as u64);
        self.files_sent = self
            .files_sent
            .saturating_add(report.files_sent.len() as u64);
        self.files_aborted = self
            .files_aborted
            .saturating_add(report.files_aborted as u64);
        self.files_retained_for_resume = self
            .files_retained_for_resume
            .saturating_add(report.files_retained_for_resume.len() as u64);
        self.window_control_sent = self
            .window_control_sent
            .saturating_add(report.window_control_sent as u64);
        // Unsent is a per-session remainder of the same queue
        // re-offered across sessions, so the latest session's
        // remainder replaces, never accumulates.
        self.window_control_unsent = report.window_control_unsent as u64;
    }

    pub fn record_failed_session(&mut self) {
        self.sessions_failed = self.sessions_failed.saturating_add(1);
    }

    fn validate(&self) -> Result<(), String> {
        if self
            .sessions_clean
            .checked_add(self.sessions_failed)
            .is_none_or(|done| done > self.sessions_started)
        {
            return Err("clean + failed sessions exceed started".into());
        }
        if self.state.is_terminal() && self.stopped == ServeStopped::None {
            return Err("terminal state without a stopped reason".into());
        }
        if !self.state.is_terminal() && self.stopped != ServeStopped::None {
            return Err("live state with a stopped reason".into());
        }
        // A session is in progress exactly while serving: the
        // loop publishes `listening` only before the first
        // session and after each session ends, and terminal
        // states only once every started session has finished.
        let in_progress = self.sessions_clean + self.sessions_failed < self.sessions_started;
        if self.state == ServeState::Serving && !in_progress {
            return Err("serving state without a session in progress".into());
        }
        if self.state != ServeState::Serving && in_progress {
            return Err("session in progress but state is not serving".into());
        }
        if (self.writer_pid == 0) != (self.updated_epoch_secs == 0) {
            return Err("writer pid and updated epoch must both be set or both be zero".into());
        }
        if (self.socket_dev == 0) != (self.socket_ino == 0) {
            return Err("socket device and inode must both be set or both be zero".into());
        }
        Ok(())
    }

    /// Stamp this snapshot with the current process as
    /// writer and the current time. When `socket` is given
    /// and can be stat'ed (without following symlinks), on
    /// unix its device/inode identity is recorded too;
    /// otherwise any previously recorded socket identity is
    /// left as-is. Never fails: a clock before the epoch
    /// stamps 1 rather than 0, so the pid/epoch pair stays
    /// valid.
    pub fn stamp(&mut self, socket: Option<&Path>) {
        self.writer_pid = std::process::id() as u64;
        self.updated_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .max(1);
        if let Some(socket) = socket {
            if let Ok(meta) = std::fs::symlink_metadata(socket) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    self.socket_dev = meta.dev();
                    self.socket_ino = meta.ino();
                }
                #[cfg(not(unix))]
                let _ = meta;
            }
        }
    }

    /// Whether this snapshot carries a writer stamp
    /// (`writer_pid != 0`; the epoch is paired with it).
    /// Every v1 snapshot is unstamped.
    pub fn is_stamped(&self) -> bool {
        self.writer_pid != 0
    }

    /// Whether a socket identity is bound in this snapshot
    /// (both device and inode recorded). When false,
    /// socket binding was never verified: freshness says
    /// nothing about the socket path.
    pub fn identity_bound(&self) -> bool {
        self.socket_dev != 0 && self.socket_ino != 0
    }

    /// Judge whether this snapshot's writer still appears
    /// live at `now_epoch_secs`, with no maximum-age
    /// judgement: the stamp age is reported but advisory.
    /// See [`GuestServeStatus::freshness_at`] for the
    /// exact rules.
    pub fn freshness(&self, now_epoch_secs: u64, socket: Option<&Path>) -> ServeFreshness {
        self.freshness_at(now_epoch_secs, socket, None)
    }

    /// Judge whether this snapshot's writer still appears
    /// live at `now_epoch_secs`. An unstamped snapshot
    /// (`writer_pid == 0`, including every v1 snapshot) is
    /// `Legacy`. Otherwise, when a socket identity is bound
    /// and `socket` is given, a missing socket path or one
    /// naming a different file is `SocketMismatch` (checked
    /// first: a replaced socket is stale even if some
    /// process holds the pid); failing that, a writer pid
    /// that no longer exists is `WriterGone`; failing that,
    /// a stamp more than [`FUTURE_STAMP_TOLERANCE_SECS`]
    /// ahead of `now_epoch_secs` is `ClockSkew` (a stamp
    /// within tolerance reads as age 0); failing that, when
    /// `max_age_secs` is given and the run is non-terminal
    /// (`Listening`/`Serving`) and older than it, the
    /// verdict is `StaleAge` — a terminal run is supposed
    /// to be old and is never `StaleAge`. Anything else is
    /// `Live`. Writer liveness on unix is `kill(pid, 0)`
    /// — a reused pid therefore reads as `Live`, and the
    /// probe does not cross pid namespaces, so a
    /// containerised reader may judge a live writer gone
    /// (or an unrelated in-namespace process live): `Live`
    /// is "not proven gone", not proof of identity. On
    /// non-unix the writer is treated as alive.
    pub fn freshness_at(
        &self,
        now_epoch_secs: u64,
        socket: Option<&Path>,
        max_age_secs: Option<u64>,
    ) -> ServeFreshness {
        let socket_matches = if self.identity_bound() {
            socket.map(|path| self.socket_identity_matches(path))
        } else {
            None
        };
        self.freshness_with(
            now_epoch_secs,
            socket_matches,
            writer_alive(self.writer_pid),
            max_age_secs,
        )
    }

    fn socket_identity_matches(&self, socket: &Path) -> bool {
        match std::fs::symlink_metadata(socket) {
            Ok(meta) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    meta.dev() == self.socket_dev && meta.ino() == self.socket_ino
                }
                #[cfg(not(unix))]
                {
                    let _ = meta;
                    true
                }
            }
            Err(_) => false,
        }
    }

    /// `freshness` with the environment checks factored
    /// out: `socket_matches` is `None` when no identity
    /// check applies, else whether the socket path still
    /// names the stamped file; `writer_alive` is the pid
    /// liveness result.
    fn freshness_with(
        &self,
        now_epoch_secs: u64,
        socket_matches: Option<bool>,
        writer_alive: bool,
        max_age_secs: Option<u64>,
    ) -> ServeFreshness {
        if !self.is_stamped() {
            return ServeFreshness::Legacy;
        }
        let age_secs = now_epoch_secs.saturating_sub(self.updated_epoch_secs);
        if socket_matches == Some(false) {
            ServeFreshness::SocketMismatch { age_secs }
        } else if !writer_alive {
            ServeFreshness::WriterGone { age_secs }
        } else if self.updated_epoch_secs.saturating_sub(now_epoch_secs)
            > FUTURE_STAMP_TOLERANCE_SECS
        {
            ServeFreshness::ClockSkew {
                ahead_secs: self.updated_epoch_secs - now_epoch_secs,
            }
        } else if !self.state.is_terminal() && max_age_secs.is_some_and(|max| age_secs > max) {
            ServeFreshness::StaleAge { age_secs }
        } else {
            ServeFreshness::Live { age_secs }
        }
    }

    /// Render the strict snapshot text (fixed key order,
    /// trailing newline).
    pub fn render(&self) -> String {
        format!(
            "{HEADER}\n\
             state={}\n\
             stopped={}\n\
             sessions-started={}\n\
             sessions-clean={}\n\
             sessions-failed={}\n\
             messages={}\n\
             peak-windows={}\n\
             files-received={}\n\
             files-sent={}\n\
             files-aborted={}\n\
             files-retained-for-resume={}\n\
             window-control-sent={}\n\
             window-control-unsent={}\n\
             writer-pid={}\n\
             updated-epoch-secs={}\n\
             socket-dev={}\n\
             socket-ino={}\n",
            self.state.token(),
            self.stopped.token(),
            self.sessions_started,
            self.sessions_clean,
            self.sessions_failed,
            self.messages,
            self.peak_windows,
            self.files_received,
            self.files_sent,
            self.files_aborted,
            self.files_retained_for_resume,
            self.window_control_sent,
            self.window_control_unsent,
            self.writer_pid,
            self.updated_epoch_secs,
            self.socket_dev,
            self.socket_ino,
        )
    }

    /// Parse a snapshot strictly. Any deviation — header,
    /// key set/order, non-canonical count, unknown token,
    /// inconsistent fields, trailing junk — is an error.
    /// The v1 header is accepted as legacy (stamp fields
    /// read as 0, no extra keys allowed); the v2 header
    /// requires the four stamp keys. Any other version is
    /// refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() as u64 > MAX_SERVE_STATUS_BYTES {
            return Err("status snapshot over the size cap".into());
        }
        let mut lines = text.lines();
        let version = match lines.next() {
            Some(HEADER) => 2,
            Some(HEADER_V1) => 1,
            _ => return Err("status snapshot header missing or unknown".into()),
        };
        // Exactly one trailing newline, no blank lines.
        if !text.ends_with('\n') || text.ends_with("\n\n") || text.contains('\r') {
            return Err("status snapshot line endings are not canonical".into());
        }
        fn field<'a>(lines: &mut std::str::Lines<'a>, key: &str) -> Result<&'a str, String> {
            let line = lines
                .next()
                .ok_or_else(|| format!("status snapshot missing {key}"))?;
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .ok_or_else(|| format!("status snapshot expected {key}=, got {line:?}"))
        }
        fn count(lines: &mut std::str::Lines<'_>, key: &str) -> Result<u64, String> {
            let raw = field(lines, key)?;
            // Canonical decimal: digits only, no sign, no
            // leading zero unless the value is exactly zero.
            if raw.is_empty()
                || !raw.bytes().all(|b| b.is_ascii_digit())
                || (raw.len() > 1 && raw.starts_with('0'))
            {
                return Err(format!("status snapshot {key} is not a canonical count"));
            }
            raw.parse::<u64>()
                .map_err(|_| format!("status snapshot {key} overflows"))
        }
        let state_raw = field(&mut lines, "state")?;
        let state = ServeState::from_token(state_raw)
            .ok_or_else(|| format!("status snapshot unknown state {state_raw:?}"))?;
        let stopped_raw = field(&mut lines, "stopped")?;
        let stopped = ServeStopped::from_token(stopped_raw)
            .ok_or_else(|| format!("status snapshot unknown stopped {stopped_raw:?}"))?;
        let status = GuestServeStatus {
            state,
            stopped,
            sessions_started: count(&mut lines, "sessions-started")?,
            sessions_clean: count(&mut lines, "sessions-clean")?,
            sessions_failed: count(&mut lines, "sessions-failed")?,
            messages: count(&mut lines, "messages")?,
            peak_windows: count(&mut lines, "peak-windows")?,
            files_received: count(&mut lines, "files-received")?,
            files_sent: count(&mut lines, "files-sent")?,
            files_aborted: count(&mut lines, "files-aborted")?,
            files_retained_for_resume: count(&mut lines, "files-retained-for-resume")?,
            window_control_sent: count(&mut lines, "window-control-sent")?,
            window_control_unsent: count(&mut lines, "window-control-unsent")?,
            writer_pid: if version == 2 {
                count(&mut lines, "writer-pid")?
            } else {
                0
            },
            updated_epoch_secs: if version == 2 {
                count(&mut lines, "updated-epoch-secs")?
            } else {
                0
            },
            socket_dev: if version == 2 {
                count(&mut lines, "socket-dev")?
            } else {
                0
            },
            socket_ino: if version == 2 {
                count(&mut lines, "socket-ino")?
            } else {
                0
            },
        };
        if lines.next().is_some() {
            return Err("status snapshot has trailing lines".into());
        }
        status.validate()?;
        Ok(status)
    }
}

/// Whether `pid` currently exists. On unix this is
/// `kill(pid, 0)`: success or `EPERM` (exists, owned by
/// someone else) is alive, `ESRCH` is gone. That works on
/// macOS too, which has no `/proc` — the old `/proc/<pid>`
/// check read every macOS writer as gone. A pid outside
/// the `pid_t` range cannot exist, so it is gone rather
/// than wrapped into a process-group signal. The
/// pid-reuse caveat is noted on
/// [`GuestServeStatus::freshness`]; on non-unix there is
/// no portable check here, so the writer is treated as
/// alive.
fn writer_alive(pid: u64) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u64 {
            return false;
        }
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // SAFETY: signal 0 sends nothing; it only probes
        // existence/permission for the named pid.
        if unsafe { kill(pid as i32, 0) } == 0 {
            return true;
        }
        // EPERM (1 on Linux and macOS): exists but not ours
        // to signal. Anything else (ESRCH) is gone.
        std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Write `status` to `path` atomically at 0600, refusing a
/// symlinked target or parent components and a non-file
/// target (victim intact in every refusal). The parent must
/// already exist; nothing is created but the temp file,
/// which is renamed over the target.
pub fn write_serve_status(path: &Path, status: &GuestServeStatus) -> Result<(), String> {
    status.validate()?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write serve status through symlink {}",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("{} exists and is not a file", path.display()));
        }
    }
    let parent: PathBuf = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    crate::detection::refuse_symlinked_dir_components(&parent, "serve status parent directory")?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    let data = status.render();
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_collision = String::new();
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.crabby-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = format!("cannot create {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        use std::io::Write;
        let written = file
            .write_all(data.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()));
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot replace {}: {e}", path.display())
        });
    }
    Err(format!(
        "cannot create a unique serve-status temp file next to {}: {last_collision}",
        path.display()
    ))
}

/// Read and strictly parse the snapshot at `path`, refusing
/// symlinks, non-regular files, and oversize content
/// without following or blocking on a planted fifo.
pub fn read_serve_status(path: &Path) -> Result<GuestServeStatus, String> {
    use std::io::Read;
    let file = crate::textfmt::open_store_file(path, "serve status")
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_SERVE_STATUS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_SERVE_STATUS_BYTES {
        return Err(format!("{} is over the status size cap", path.display()));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    GuestServeStatus::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> GuestServeStatus {
        GuestServeStatus {
            state: ServeState::Ended,
            stopped: ServeStopped::MaxSessions,
            sessions_started: 2,
            sessions_clean: 1,
            sessions_failed: 1,
            messages: 42,
            peak_windows: 3,
            files_received: 1,
            files_sent: 2,
            files_aborted: 1,
            files_retained_for_resume: 1,
            window_control_sent: 1,
            window_control_unsent: 1,
            ..GuestServeStatus::default()
        }
    }

    fn stamped() -> GuestServeStatus {
        GuestServeStatus {
            writer_pid: 4242,
            updated_epoch_secs: 1_700_000_000,
            socket_dev: 10,
            socket_ino: 20,
            ..sample()
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-serve-status-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn render_parse_round_trips_and_is_counts_only() {
        let status = sample();
        let text = status.render();
        assert_eq!(GuestServeStatus::parse(&text).unwrap(), status);
        // No paths, names, or free text can appear: every
        // line is header or key=token/count.
        for line in text.lines().skip(1) {
            let (key, value) = line.split_once('=').unwrap();
            assert!(key.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
            assert!(value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        }
        let live = GuestServeStatus::default();
        assert_eq!(GuestServeStatus::parse(&live.render()).unwrap(), live);
    }

    #[test]
    fn parse_refuses_every_deviation() {
        let text = sample().render();
        for bad in [
            text.replace(HEADER, "crabby-guest-serve-status 3"),
            text.replace("state=ended", "state=done"),
            text.replace("stopped=max-sessions", "stopped=none"),
            text.replace("sessions-clean=1", "sessions-clean=01"),
            text.replace("sessions-clean=1", "sessions-clean=-1"),
            text.replace("sessions-clean=1", "sessions-clean=2"),
            text.replace("messages=42", "messages=99999999999999999999999"),
            text.replace("peak-windows=3\n", ""),
            format!("{text}extra=1\n"),
            text.trim_end().to_string(),
            format!("{text}\n"),
            text.replace("state=ended", "state=serving"),
            text.replace("stopped=max-sessions", "stopped=whenever"),
            String::new(),
        ] {
            assert!(GuestServeStatus::parse(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn proof20_state_counter_contradictions_refused() {
        // started=2, clean=1, failed=0 leaves a session in
        // progress: only `serving` may claim that, and no
        // terminal state may end with one unfinished.
        let text = sample().render();
        for bad in [
            text.replace("state=ended", "state=listening")
                .replace("stopped=max-sessions", "stopped=none")
                .replace("sessions-failed=1", "sessions-failed=0"),
            text.replace("sessions-failed=1", "sessions-failed=0"),
            text.replace("state=ended", "state=failed")
                .replace("sessions-failed=1", "sessions-failed=0"),
        ] {
            assert!(GuestServeStatus::parse(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn render_parse_round_trips_v2_stamps_in_key_order() {
        let status = stamped();
        let text = status.render();
        assert!(text.starts_with("crabby-guest-serve-status 2\n"));
        let tail: Vec<&str> = text.lines().rev().take(4).collect();
        assert_eq!(
            tail,
            [
                "socket-ino=20",
                "socket-dev=10",
                "updated-epoch-secs=1700000000",
                "writer-pid=4242",
            ]
        );
        assert_eq!(GuestServeStatus::parse(&text).unwrap(), status);
        // Unstamped still renders v2 with zero stamp keys.
        let live = GuestServeStatus::default();
        assert!(live.render().contains("writer-pid=0\n"));
        assert_eq!(GuestServeStatus::parse(&live.render()).unwrap(), live);
    }

    #[test]
    fn parse_accepts_v1_legacy_and_refuses_v1_extra_keys() {
        // A v1 snapshot is the v2 body minus the stamp keys.
        let v2 = sample().render();
        let body: Vec<&str> = v2.lines().collect();
        let v1 = format!("{HEADER_V1}\n{}\n", body[1..body.len() - 4].join("\n"));
        let parsed = GuestServeStatus::parse(&v1).unwrap();
        assert_eq!(parsed, sample());
        assert_eq!(parsed.writer_pid, 0);
        assert_eq!(parsed.updated_epoch_secs, 0);
        assert_eq!(parsed.socket_dev, 0);
        assert_eq!(parsed.socket_ino, 0);
        // v1 header over a v2 body: extra keys refused.
        let extra = v2.replacen(HEADER, HEADER_V1, 1);
        assert!(GuestServeStatus::parse(&extra).is_err());
    }

    #[test]
    fn parse_refuses_v2_missing_or_extra_stamp_keys() {
        let text = stamped().render();
        for bad in [
            text.replace("writer-pid=4242\n", ""),
            text.replace("updated-epoch-secs=1700000000\n", ""),
            text.replace("socket-dev=10\n", ""),
            text.replace("socket-ino=20\n", ""),
            format!("{text}extra=1\n"),
            text.replace("writer-pid=4242", "writer-pid=04242"),
            text.replace("socket-ino=20", "socket-ino=-20"),
        ] {
            assert!(GuestServeStatus::parse(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn validate_requires_stamp_pairs() {
        assert!(sample().validate().is_ok());
        assert!(stamped().validate().is_ok());
        for bad in [
            GuestServeStatus {
                writer_pid: 1,
                ..sample()
            },
            GuestServeStatus {
                updated_epoch_secs: 1,
                ..sample()
            },
            GuestServeStatus {
                socket_dev: 1,
                ..sample()
            },
            GuestServeStatus {
                socket_ino: 1,
                ..sample()
            },
        ] {
            assert!(bad.validate().is_err(), "accepted {bad:?}");
            assert!(GuestServeStatus::parse(&bad.render()).is_err());
        }
        // One pair set, the other zero, is fine either way.
        assert!(GuestServeStatus {
            writer_pid: 1,
            updated_epoch_secs: 1,
            ..sample()
        }
        .validate()
        .is_ok());
        assert!(GuestServeStatus {
            socket_dev: 1,
            socket_ino: 1,
            ..sample()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn stamp_fills_pid_epoch_and_socket_identity() {
        let dir = temp_dir("stamp");
        let socket = dir.join("guest.sock");
        std::fs::write(&socket, b"").unwrap();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut status = sample();
        status.stamp(Some(&socket));
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(status.writer_pid, std::process::id() as u64);
        assert!((before..=after).contains(&status.updated_epoch_secs));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&socket).unwrap();
            assert_eq!(status.socket_dev, meta.dev());
            assert_eq!(status.socket_ino, meta.ino());
            assert_ne!(status.socket_ino, 0);
        }
        assert!(status.validate().is_ok());
        assert_eq!(GuestServeStatus::parse(&status.render()).unwrap(), status);
        // No socket / missing socket leaves identity as-is,
        // still refreshes pid and epoch, never fails.
        let identity = (status.socket_dev, status.socket_ino);
        status.stamp(None);
        assert_eq!((status.socket_dev, status.socket_ino), identity);
        status.stamp(Some(&dir.join("missing.sock")));
        assert_eq!((status.socket_dev, status.socket_ino), identity);
        assert_eq!(status.writer_pid, std::process::id() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn freshness_legacy_live_writer_gone_socket_mismatch() {
        let now = 1_700_000_100;
        // Legacy: no stamp, whatever the clock/socket say.
        let legacy = sample().freshness(now, None);
        assert_eq!(legacy, ServeFreshness::Legacy);
        assert_eq!(legacy.token(), "legacy");
        assert_eq!(legacy.age_secs(), None);

        // Live: this process as writer, no socket check.
        let mut live_status = stamped();
        live_status.writer_pid = std::process::id() as u64;
        live_status.socket_dev = 0;
        live_status.socket_ino = 0;
        let live = live_status.freshness(now, None);
        assert_eq!(live, ServeFreshness::Live { age_secs: 100 });
        assert_eq!(live.token(), "live");
        assert_eq!(live.age_secs(), Some(100));
        // A reader clock far behind the stamp is
        // clock-skew, not brand-new; within tolerance it
        // still reads as age 0.
        assert_eq!(
            live_status.freshness(1, None),
            ServeFreshness::ClockSkew {
                ahead_secs: 1_700_000_000 - 1
            }
        );
        assert_eq!(
            live_status.freshness(1_700_000_000 - 60, None),
            ServeFreshness::Live { age_secs: 0 }
        );

        // Writer gone, deterministically via the factored
        // check, and on unix via an impossible pid.
        let gone = stamped().freshness_with(now, None, false, None);
        assert_eq!(gone, ServeFreshness::WriterGone { age_secs: 100 });
        assert_eq!(gone.token(), "writer-gone");
        assert_eq!(gone.age_secs(), Some(100));
        #[cfg(unix)]
        {
            let mut dead = stamped();
            dead.writer_pid = 4_000_000_000;
            dead.socket_dev = 0;
            dead.socket_ino = 0;
            assert_eq!(
                dead.freshness(now, None),
                ServeFreshness::WriterGone { age_secs: 100 }
            );
        }

        // Socket mismatch beats writer-gone, and a matching
        // socket with a dead writer is still writer-gone.
        let mismatch = stamped().freshness_with(now, Some(false), false, None);
        assert_eq!(mismatch, ServeFreshness::SocketMismatch { age_secs: 100 });
        assert_eq!(mismatch.token(), "socket-mismatch");
        assert_eq!(mismatch.age_secs(), Some(100));
        assert_eq!(
            stamped().freshness_with(now, Some(true), false, None),
            ServeFreshness::WriterGone { age_secs: 100 }
        );
        assert_eq!(
            stamped().freshness_with(now, Some(true), true, None),
            ServeFreshness::Live { age_secs: 100 }
        );

        // End to end against real files: stamped identity
        // matches its own socket (live), a different file
        // and a missing path are mismatches.
        let dir = temp_dir("freshness");
        let socket = dir.join("guest.sock");
        let other = dir.join("other.sock");
        std::fs::write(&socket, b"").unwrap();
        std::fs::write(&other, b"").unwrap();
        let mut status = sample();
        status.stamp(Some(&socket));
        let stamped_at = status.updated_epoch_secs;
        #[cfg(unix)]
        {
            assert_eq!(
                status.freshness(stamped_at + 5, Some(&socket)),
                ServeFreshness::Live { age_secs: 5 }
            );
            assert_eq!(
                status.freshness(stamped_at + 5, Some(&other)),
                ServeFreshness::SocketMismatch { age_secs: 5 }
            );
        }
        // On non-unix stamp records no identity; bind one
        // by hand so the missing-path check still applies.
        if status.socket_dev == 0 {
            status.socket_dev = 1;
            status.socket_ino = 1;
        }
        assert_eq!(
            status.freshness(stamped_at + 5, Some(&dir.join("gone.sock"))),
            ServeFreshness::SocketMismatch { age_secs: 5 }
        );
        // No socket path given: identity not checked.
        assert_eq!(
            status.freshness(stamped_at + 5, None),
            ServeFreshness::Live { age_secs: 5 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn freshness_clock_skew_beyond_tolerance_only() {
        let stamp = 1_700_000_000;
        let status = stamped();
        assert_eq!(FUTURE_STAMP_TOLERANCE_SECS, 120);
        // Beyond tolerance: clock-skew, no age to report.
        let skew = status.freshness_with(stamp - FUTURE_STAMP_TOLERANCE_SECS - 1, None, true, None);
        assert_eq!(
            skew,
            ServeFreshness::ClockSkew {
                ahead_secs: FUTURE_STAMP_TOLERANCE_SECS + 1
            }
        );
        assert_eq!(skew.token(), "clock-skew");
        assert_eq!(skew.age_secs(), None);
        // At the tolerance boundary and inside it, a future
        // stamp still reads Live at age 0.
        for ahead in [FUTURE_STAMP_TOLERANCE_SECS, 60, 1] {
            assert_eq!(
                status.freshness_with(stamp - ahead, None, true, None),
                ServeFreshness::Live { age_secs: 0 },
                "ahead {ahead}"
            );
        }
        // Skew loses to the harder verdicts: a replaced
        // socket and a dead writer are proven stale
        // whatever the clocks say.
        let skewed_now = stamp - 10_000;
        assert_eq!(
            status.freshness_with(skewed_now, Some(false), true, None),
            ServeFreshness::SocketMismatch { age_secs: 0 }
        );
        assert_eq!(
            status.freshness_with(skewed_now, None, false, None),
            ServeFreshness::WriterGone { age_secs: 0 }
        );
        // A max-age judgement does not turn skew into
        // stale-age either.
        assert_eq!(
            status.freshness_with(skewed_now, None, true, Some(0)),
            ServeFreshness::ClockSkew { ahead_secs: 10_000 }
        );
    }

    #[test]
    fn freshness_stale_age_needs_max_age_and_non_terminal() {
        let stamp = 1_700_000_000;
        let now = stamp + 100;
        // Listening and Serving are judged; age == max is
        // still Live, only age > max is stale.
        for state in [ServeState::Listening, ServeState::Serving] {
            let status = GuestServeStatus {
                state,
                stopped: ServeStopped::None,
                sessions_started: 1,
                ..stamped()
            };
            let stale = status.freshness_with(now, None, true, Some(60));
            assert_eq!(stale, ServeFreshness::StaleAge { age_secs: 100 });
            assert_eq!(stale.token(), "stale-age");
            assert_eq!(stale.age_secs(), Some(100));
            assert_eq!(
                status.freshness_with(now, None, true, Some(99)),
                ServeFreshness::StaleAge { age_secs: 100 }
            );
            assert_eq!(
                status.freshness_with(now, None, true, Some(100)),
                ServeFreshness::Live { age_secs: 100 }
            );
            // No max given: age is advisory only.
            assert_eq!(
                status.freshness_with(now, None, true, None),
                ServeFreshness::Live { age_secs: 100 }
            );
            // Harder verdicts still win over stale-age.
            assert_eq!(
                status.freshness_with(now, Some(false), true, Some(60)),
                ServeFreshness::SocketMismatch { age_secs: 100 }
            );
            assert_eq!(
                status.freshness_with(now, None, false, Some(60)),
                ServeFreshness::WriterGone { age_secs: 100 }
            );
        }
        // Terminal runs are supposed to be old: never
        // stale-age, however tight the max.
        for state in [ServeState::Ended, ServeState::Failed] {
            let status = GuestServeStatus { state, ..stamped() };
            assert_eq!(
                status.freshness_with(now, None, true, Some(0)),
                ServeFreshness::Live { age_secs: 100 }
            );
        }
        // Legacy stays legacy under a max-age judgement.
        assert_eq!(
            sample().freshness_at(now, None, Some(0)),
            ServeFreshness::Legacy
        );
        // Public API end to end: this process as writer,
        // freshness() delegates with no max-age judgement.
        let live_status = GuestServeStatus {
            state: ServeState::Listening,
            stopped: ServeStopped::None,
            writer_pid: std::process::id() as u64,
            updated_epoch_secs: stamp,
            socket_dev: 0,
            socket_ino: 0,
            ..GuestServeStatus::default()
        };
        assert_eq!(
            live_status.freshness_at(now, None, Some(60)),
            ServeFreshness::StaleAge { age_secs: 100 }
        );
        assert_eq!(
            live_status.freshness(now, None),
            ServeFreshness::Live { age_secs: 100 }
        );
    }

    #[test]
    fn is_stamped_and_identity_bound() {
        let unstamped = GuestServeStatus::default();
        assert!(!unstamped.is_stamped());
        assert!(!unstamped.identity_bound());
        assert!(!sample().is_stamped());
        assert!(!sample().identity_bound());
        assert!(stamped().is_stamped());
        assert!(stamped().identity_bound());
        // Each pair is judged on its own fields.
        let pid_only = GuestServeStatus {
            writer_pid: 1,
            updated_epoch_secs: 1,
            ..sample()
        };
        assert!(pid_only.is_stamped());
        assert!(!pid_only.identity_bound());
        let socket_only = GuestServeStatus {
            socket_dev: 1,
            socket_ino: 1,
            ..sample()
        };
        assert!(!socket_only.is_stamped());
        assert!(socket_only.identity_bound());
        // Half a pair is not bound/stamped.
        assert!(!GuestServeStatus {
            socket_dev: 1,
            ..sample()
        }
        .identity_bound());
        assert!(!GuestServeStatus {
            socket_ino: 1,
            ..sample()
        }
        .identity_bound());
    }

    #[test]
    fn write_read_guarded_atomic_0600() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-serve-status-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("status.txt");
        write_serve_status(&path, &GuestServeStatus::default()).unwrap();
        assert_eq!(
            read_serve_status(&path).unwrap(),
            GuestServeStatus::default()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Rewrite replaces in place.
        write_serve_status(&path, &sample()).unwrap();
        assert_eq!(read_serve_status(&path).unwrap(), sample());
        // Symlink target refused, victim intact; reader too.
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep me").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_serve_status(&link, &sample()).is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
            assert!(read_serve_status(&link).is_err());
            // Directory target refused.
            assert!(write_serve_status(&dir, &sample()).is_err());
        }
        // Missing parent creates nothing.
        let orphan = dir.join("nope").join("status.txt");
        assert!(write_serve_status(&orphan, &sample()).is_err());
        assert!(!dir.join("nope").exists());
        // Corrupt content refused whole, not read as zeros.
        std::fs::write(&path, "state=ended\n").unwrap();
        assert!(read_serve_status(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
