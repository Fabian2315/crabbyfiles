//! Idle actuators: turn the idle watcher's `IdleAction`
//! requests into concrete argv plans, and run those plans
//! through a small executor seam.
//!
//! `idle_watcher` only *requests* actions; this module is the
//! layer that would carry them out: `xset dpms force off` for
//! X11 display blanking, `loginctl lock-session` for locking,
//! and `systemctl suspend` / `systemctl hibernate` for sleep
//! states. Planning is pure (argv vectors only, never shell
//! strings) so the shell loop can inspect, log, or refuse a
//! plan before anything runs; execution goes through
//! [`ActuatorExecutor`] so tests substitute a fake and never
//! touch a real session.
//!
//! Batch rules ([`plan_batch`]): duplicates are dropped,
//! plans come out in `IdleAction` declaration order (display,
//! lock, sleep, hibernate — so locking always precedes a
//! suspend), display-off is coalesced away when a suspend is
//! in the same batch, and hibernate supersedes sleep.
//! Coalescing only drops an action in favour of a plan that
//! actually succeeded: if hibernate is refused (unavailable),
//! a sleep request in the same batch is kept as the fallback.
//! Fail-closed locking: if locking was requested but could not
//! be planned, sleep/hibernate plans are refused rather than
//! suspending an unlocked session, and [`execute_batch`]
//! likewise never attempts a suspend after a lock failure.
//! A display-off failure, by contrast, does not block locking.
//!
//! Honest limits: this module is not wired into the shell
//! session loop yet, and there is no live-session proof that
//! any of these commands blanks, locks, or suspends a running
//! Crabby session — the tests exercise planning, coalescing,
//! ordering, and the executor against harmless binaries
//! (`/bin/true`, `/bin/false`, …) only, never real
//! `systemctl`/`loginctl`/`xset` runs. Wayland display-off is
//! refused outright: there is no universal CLI for it, and
//! inventing one (e.g. pretending `wlr-randr` works on every
//! compositor) would be a false claim; compositor-protocol
//! blanking (output-power management) is still owed.
//! `loginctl lock-session` only asks logind to signal the
//! session's lock handler — if nothing is listening, it can
//! exit 0 without anything visibly locking. Hibernate
//! availability is the caller's probe to make
//! ([`ActuatorOptions::hibernate_available`] defaults to
//! `false`); this module does not read `/sys/power/state`.
//! Tool presence (`xset`, `loginctl`, `systemctl`) and polkit
//! authorisation are not probed at plan time either: a missing
//! binary or a denied authorisation surfaces as an executor
//! error. The executor timeout kills the client process only;
//! logind may still act on a request it already received.

use crate::idle_watcher::IdleAction;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Longest accepted logind session id, in bytes.
const MAX_SESSION_ID_LEN: usize = 64;
/// Longest accepted X11 display name, in bytes.
const MAX_DISPLAY_LEN: usize = 128;
/// Bytes of child stderr kept for an error message; the rest
/// is drained and discarded so a chatty child cannot block on
/// a full pipe or flood the log.
const MAX_STDERR_BYTES: usize = 512;
/// Largest executor timeout accepted, in seconds. Actuator
/// clients are expected to return promptly (a suspend client
/// blocks across the suspend itself, but the monotonic clock
/// pauses with the machine); an unbounded wait is refused
/// rather than honoured.
const MAX_TIMEOUT_SECS: u64 = 3600;

/// What kind of session the actuators would run against.
///
/// This only decides which plans are honest to offer:
/// display-off needs a real X11 display, locking needs a
/// logind session, and sleep/hibernate are system actions
/// that do not depend on the session type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// X11 session: `xset` can blank the display.
    X11,
    /// Wayland session: no universal display-off CLI exists.
    Wayland,
    /// A logind session with no graphical display (tty /
    /// console): locking and suspend are meaningful,
    /// display-off is not.
    LogindOnly,
    /// Nothing established a session type. Locking and
    /// display-off are refused; system sleep/hibernate plans
    /// are still offered.
    Unknown,
}

/// Detect the session kind from environment values, purely:
/// the caller passes `XDG_SESSION_TYPE`, `WAYLAND_DISPLAY`,
/// and `DISPLAY` (or test fixtures) and this never reads the
/// process environment itself.
///
/// Precedence, most concrete first: a recognised graphical
/// `XDG_SESSION_TYPE` (`x11` / `wayland`, case-insensitive)
/// wins; then a non-empty `WAYLAND_DISPLAY` (checked before
/// `DISPLAY` because XWayland sets both); then a non-empty
/// `DISPLAY`; then `tty` / `console` session types, which are
/// logind sessions without a display. Empty or whitespace-only
/// values count as absent, and anything else — including
/// logind's own `unspecified` — is [`SessionKind::Unknown`]
/// rather than a guess.
pub fn detect_session_kind(
    xdg_session_type: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
) -> SessionKind {
    let session_type = xdg_session_type
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(kind) = session_type.and_then(|value| {
        if value.eq_ignore_ascii_case("wayland") {
            Some(SessionKind::Wayland)
        } else if value.eq_ignore_ascii_case("x11") {
            Some(SessionKind::X11)
        } else {
            None
        }
    }) {
        return kind;
    }
    if wayland_display.is_some_and(|value| !value.trim().is_empty()) {
        return SessionKind::Wayland;
    }
    if display.is_some_and(|value| !value.trim().is_empty()) {
        return SessionKind::X11;
    }
    match session_type {
        Some(value)
            if value.eq_ignore_ascii_case("tty") || value.eq_ignore_ascii_case("console") =>
        {
            SessionKind::LogindOnly
        }
        _ => SessionKind::Unknown,
    }
}

/// [`detect_session_kind`] over the process environment.
/// This is the only function here that reads `std::env`.
pub fn detect_session_kind_from_env() -> SessionKind {
    detect_session_kind(
        std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("DISPLAY").ok().as_deref(),
    )
}

/// Caller-supplied facts the planner cannot establish itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActuatorOptions {
    /// Whether hibernation is available on this machine, as
    /// probed by the caller (swap, `/sys/power/state`, …).
    /// Defaults to `false`: hibernate plans are refused until
    /// a caller affirmatively establishes availability.
    pub hibernate_available: bool,
    /// Explicit logind session id to lock. `None` locks the
    /// caller's own session (`loginctl lock-session` with no
    /// argument). An explicit id also establishes a lock
    /// target for an otherwise [`SessionKind::Unknown`]
    /// session. Validated only when planning a lock.
    pub session_id: Option<String>,
    /// Explicit X11 display name for `xset -display`.
    /// `None` lets `xset` use its own `DISPLAY` handling.
    /// Validated only when planning display-off.
    pub display: Option<String>,
}

/// One planned actuator invocation: an argv vector (never a
/// shell string) plus a human-readable description for logs
/// and confirmation surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActuatorPlan {
    pub action: IdleAction,
    pub argv: Vec<String>,
    pub description: String,
}

impl ActuatorPlan {
    fn new(action: IdleAction, argv: &[&str], description: &str) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: argv.iter().map(|arg| (*arg).to_string()).collect(),
            description: description.to_string(),
        }
    }
}

/// Validate a caller-supplied logind session id. Session ids
/// are short tokens (`3`, `c1`); anything that could be read
/// as a flag, a path, or shell syntax is refused even though
/// argv execution would not interpret it — a value that looks
/// like an option is a caller bug worth surfacing, not
/// passing through.
fn validate_session_id(session_id: &str) -> Result<(), String> {
    if session_id.is_empty() {
        return Err("session id is empty".to_string());
    }
    if session_id.len() > MAX_SESSION_ID_LEN {
        return Err(format!(
            "session id is longer than {MAX_SESSION_ID_LEN} bytes"
        ));
    }
    if session_id.starts_with('-') {
        return Err(format!(
            "session id {session_id:?} starts with '-', refusing to pass it as an argument"
        ));
    }
    if !session_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "session id {session_id:?} contains characters outside [A-Za-z0-9_-]"
        ));
    }
    Ok(())
}

/// Validate a caller-supplied X11 display name (`:0`,
/// `:10.0`, `host.example:0`, `unix/:0`). The part after the
/// last `:` must be a display number with an optional screen
/// number; flag-like or shell-like values are refused for the
/// same reason as in [`validate_session_id`].
fn validate_display(display: &str) -> Result<(), String> {
    if display.is_empty() {
        return Err("display name is empty".to_string());
    }
    if display.len() > MAX_DISPLAY_LEN {
        return Err(format!(
            "display name is longer than {MAX_DISPLAY_LEN} bytes"
        ));
    }
    if display.starts_with('-') {
        return Err(format!(
            "display name {display:?} starts with '-', refusing to pass it as an argument"
        ));
    }
    if !display
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':'))
    {
        return Err(format!(
            "display name {display:?} contains characters outside [A-Za-z0-9._/:-]"
        ));
    }
    let Some((_, number)) = display.rsplit_once(':') else {
        return Err(format!(
            "display name {display:?} has no ':' display number"
        ));
    };
    let (display_number, screen_number) = match number.split_once('.') {
        Some((display_number, screen_number)) => (display_number, Some(screen_number)),
        None => (number, None),
    };
    let digits = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    if !digits(display_number) || screen_number.is_some_and(|screen| !digits(screen)) {
        return Err(format!(
            "display name {display:?} does not end in a numeric display[.screen] number"
        ));
    }
    Ok(())
}

/// Plan one idle action for a session kind.
///
/// Refusals are honest, not fallback guesses: Wayland,
/// logind-only, and unknown sessions get no display-off plan
/// (see the module docs), an unknown session with no explicit
/// session id gets no lock plan, and hibernate is refused
/// while [`ActuatorOptions::hibernate_available`] is `false`.
/// Sleep and hibernate are system actions, so they are
/// planned for every session kind, including `Unknown`.
pub fn plan(
    action: IdleAction,
    session: SessionKind,
    opts: &ActuatorOptions,
) -> Result<ActuatorPlan, String> {
    match action {
        IdleAction::DisplayOff => plan_display_off(session, opts),
        IdleAction::Lock => plan_lock(session, opts),
        IdleAction::SleepRequest => Ok(ActuatorPlan::new(
            action,
            &["systemctl", "suspend"],
            "Suspend the system via systemctl",
        )),
        IdleAction::HibernateRequest => {
            if !opts.hibernate_available {
                return Err("hibernate is not established as available on this machine \
                     (caller probe owed); refusing to plan systemctl hibernate"
                    .to_string());
            }
            Ok(ActuatorPlan::new(
                action,
                &["systemctl", "hibernate"],
                "Hibernate the system via systemctl",
            ))
        }
    }
}

fn plan_display_off(session: SessionKind, opts: &ActuatorOptions) -> Result<ActuatorPlan, String> {
    match session {
        SessionKind::X11 => {
            let mut argv = vec!["xset".to_string()];
            if let Some(display) = &opts.display {
                validate_display(display)?;
                argv.push("-display".to_string());
                argv.push(display.clone());
            }
            argv.extend(
                ["dpms", "force", "off"]
                    .iter()
                    .map(|arg| (*arg).to_string()),
            );
            Ok(ActuatorPlan {
                action: IdleAction::DisplayOff,
                argv,
                description: "Blank the X11 display via xset DPMS".to_string(),
            })
        }
        SessionKind::Wayland => Err(
            "Wayland display-off has no universal CLI; compositor-protocol \
             blanking is owed, refusing to invent a command"
                .to_string(),
        ),
        SessionKind::LogindOnly => {
            Err("logind-only session has no graphical display to blank".to_string())
        }
        SessionKind::Unknown => {
            Err("session kind is unknown; refusing to guess a display-off command".to_string())
        }
    }
}

fn plan_lock(session: SessionKind, opts: &ActuatorOptions) -> Result<ActuatorPlan, String> {
    if session == SessionKind::Unknown && opts.session_id.is_none() {
        return Err(
            "session kind is unknown and no explicit session id was given; \
             refusing to guess which session to lock"
                .to_string(),
        );
    }
    let mut argv = vec!["loginctl".to_string(), "lock-session".to_string()];
    if let Some(session_id) = &opts.session_id {
        validate_session_id(session_id)?;
        argv.push(session_id.clone());
    }
    Ok(ActuatorPlan {
        action: IdleAction::Lock,
        argv,
        description: "Lock the session via loginctl".to_string(),
    })
}

/// The outcome of planning a batch: executable plans in
/// `IdleAction` declaration order, per-action refusals, and
/// actions dropped by coalescing with the reason each was
/// dropped. Refusals and coalescing notes are also in
/// declaration order, so a batch outcome is deterministic
/// regardless of input order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchPlan {
    pub plans: Vec<ActuatorPlan>,
    pub refusals: Vec<(IdleAction, String)>,
    pub coalesced: Vec<(IdleAction, String)>,
}

/// Plan a batch of idle actions under the coalescing rules
/// in the module docs: dedupe, lock before suspend,
/// display-off dropped when a suspend is planned, hibernate
/// superseding sleep, and no suspend plan at all when a
/// requested lock could not be planned.
pub fn plan_batch(
    actions: &[IdleAction],
    session: SessionKind,
    opts: &ActuatorOptions,
) -> BatchPlan {
    let mut batch = BatchPlan::default();

    // Dedupe first; every extra occurrence is noted.
    let mut unique: Vec<IdleAction> = Vec::new();
    for action in actions {
        if unique.contains(action) {
            batch.coalesced.push((
                *action,
                "duplicate request in the same batch, dropped".to_string(),
            ));
        } else {
            unique.push(*action);
        }
    }
    let requested = |action: IdleAction| unique.contains(&action);

    // Plan the suspend pair first: whether a suspend plan
    // exists decides display-off coalescing, and hibernate
    // only supersedes sleep when hibernate itself planned.
    let mut sleep_plan: Option<ActuatorPlan> = None;
    let mut hibernate_plan: Option<ActuatorPlan> = None;
    if requested(IdleAction::HibernateRequest) {
        match plan(IdleAction::HibernateRequest, session, opts) {
            Ok(planned) => hibernate_plan = Some(planned),
            Err(reason) => batch.refusals.push((IdleAction::HibernateRequest, reason)),
        }
    }
    if requested(IdleAction::SleepRequest) {
        if hibernate_plan.is_some() {
            batch.coalesced.push((
                IdleAction::SleepRequest,
                "hibernate in the same batch supersedes sleep, dropped".to_string(),
            ));
        } else {
            match plan(IdleAction::SleepRequest, session, opts) {
                Ok(planned) => sleep_plan = Some(planned),
                Err(reason) => batch.refusals.push((IdleAction::SleepRequest, reason)),
            }
        }
    }
    let suspend_planned = sleep_plan.is_some() || hibernate_plan.is_some();

    // Lock next: its outcome gates the suspend plans.
    let mut lock_plan: Option<ActuatorPlan> = None;
    let mut lock_refused = false;
    if requested(IdleAction::Lock) {
        match plan(IdleAction::Lock, session, opts) {
            Ok(planned) => lock_plan = Some(planned),
            Err(reason) => {
                lock_refused = true;
                batch.refusals.push((IdleAction::Lock, reason));
            }
        }
    }
    if lock_refused && suspend_planned {
        // Fail closed: never suspend a session we were asked
        // to lock but could not plan a lock for.
        for (action, planned) in [
            (IdleAction::SleepRequest, sleep_plan.take()),
            (IdleAction::HibernateRequest, hibernate_plan.take()),
        ] {
            if planned.is_some() {
                batch.refusals.push((
                    action,
                    "lock was requested but could not be planned; \
                     refusing to suspend an unlocked session"
                        .to_string(),
                ));
            }
        }
    }
    let suspend_planned = sleep_plan.is_some() || hibernate_plan.is_some();

    // Display-off last: dropped (not refused, even on
    // Wayland) when a suspend in this batch makes blanking
    // moot.
    let mut display_plan: Option<ActuatorPlan> = None;
    if requested(IdleAction::DisplayOff) {
        if suspend_planned {
            batch.coalesced.push((
                IdleAction::DisplayOff,
                "suspend in the same batch makes display-off moot, dropped".to_string(),
            ));
        } else {
            match plan(IdleAction::DisplayOff, session, opts) {
                Ok(planned) => display_plan = Some(planned),
                Err(reason) => batch.refusals.push((IdleAction::DisplayOff, reason)),
            }
        }
    }

    // Assemble in declaration order: display, lock, sleep,
    // hibernate. At most one of sleep/hibernate survives.
    batch.plans = [display_plan, lock_plan, sleep_plan, hibernate_plan]
        .into_iter()
        .flatten()
        .collect();
    batch.refusals.sort_by_key(|(action, _)| *action);
    batch.coalesced.sort_by_key(|(action, _)| *action);
    batch
}

/// The executor seam: run one planned argv, or explain why
/// not. Implementations must not reinterpret the argv through
/// a shell.
pub trait ActuatorExecutor {
    fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String>;
}

/// Real executor: spawns `argv[0]` with `argv[1..]` directly
/// (no shell), waits up to `timeout_secs`, kills the child on
/// timeout, and reports a bounded, sanitised slice of stderr
/// on failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandExecutor {
    pub timeout_secs: u64,
}

impl CommandExecutor {
    pub fn new(timeout_secs: u64) -> CommandExecutor {
        CommandExecutor { timeout_secs }
    }
}

impl Default for CommandExecutor {
    /// 15 seconds: generous for `xset`/`loginctl`, and a
    /// suspend client's wait across the suspend itself does
    /// not consume monotonic time while the machine sleeps.
    fn default() -> CommandExecutor {
        CommandExecutor::new(15)
    }
}

/// Drain a child's stderr on a side thread, keeping only the
/// first [`MAX_STDERR_BYTES`] bytes in shared state. Draining
/// continues past the cap so the child never blocks on a full
/// pipe. The shared state (not a join) is how the executor
/// collects: a grandchild inheriting stderr keeps the pipe
/// open after the child exits, and joining would hang the
/// executor past its timeout.
type StderrState = std::sync::Arc<std::sync::Mutex<(String, bool)>>;
fn drain_stderr(
    mut stderr: std::process::ChildStderr,
) -> std::io::Result<(StderrState, std::sync::mpsc::Receiver<()>)> {
    let state: StderrState = std::sync::Arc::new(std::sync::Mutex::new((String::new(), false)));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let thread_state = std::sync::Arc::clone(&state);
    std::thread::Builder::new()
        .name("idle-actuator-stderr".to_string())
        .spawn(move || {
            let mut kept: Vec<u8> = Vec::new();
            let mut truncated = false;
            let mut buffer = [0u8; 1024];
            loop {
                match stderr.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
                        if read > room {
                            truncated = true;
                        }
                        kept.extend_from_slice(&buffer[..read.min(room)]);
                        if let Ok(mut slot) = thread_state.lock() {
                            *slot = (sanitise_stderr(&String::from_utf8_lossy(&kept)), truncated);
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = done_tx.send(());
        })?;
    Ok((state, done_rx))
}

/// Collect drained stderr, waiting only a short grace for EOF:
/// the child has already exited/been killed, so anything
/// still holding the pipe is a grandchild the executor must
/// not hang on. The drainer thread is detached in that case.
fn collect_stderr(handle: Option<(StderrState, std::sync::mpsc::Receiver<()>)>) -> (String, bool) {
    let Some((state, done)) = handle else {
        return (String::new(), false);
    };
    let _ = done.recv_timeout(Duration::from_millis(300));
    state.lock().map(|slot| slot.clone()).unwrap_or_default()
}

/// Resolve a planned bare program name in trusted system
/// directories only. Inherited PATH is session-environment
/// controlled: a fake `systemctl` earlier in PATH exiting 0
/// would report a suspend/lock that never happened.
fn resolve_trusted_program(program: &str) -> Option<std::path::PathBuf> {
    if program.contains('/') {
        return None;
    }
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| std::path::Path::new(dir).join(program))
        .find(|candidate| candidate.is_file())
}

/// Make captured stderr safe for a one-line log/error string:
/// control characters (including newlines and escape codes)
/// become spaces, and surrounding whitespace is trimmed.
fn sanitise_stderr(stderr: &str) -> String {
    stderr
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

impl CommandExecutor {
    /// Spawn an already-resolved program path with the
    /// timeout/stderr discipline. Callers outside tests go
    /// through `run`, which validates the plan and resolves
    /// the program in trusted directories.
    fn run_resolved(
        &mut self,
        program_path: &std::path::Path,
        args: &[String],
    ) -> Result<(), String> {
        let program = program_path.display().to_string();
        let program = &program;
        if self.timeout_secs == 0 {
            return Err("executor timeout is 0 seconds; refusing to run".to_string());
        }
        if self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(format!(
                "executor timeout {}s exceeds the {MAX_TIMEOUT_SECS}s cap; refusing to run",
                self.timeout_secs
            ));
        }
        if args.iter().any(|arg| arg.contains('\0')) {
            return Err(format!(
                "plan for {program:?} contains a NUL byte in argv; refusing to run"
            ));
        }

        let mut child: Child = Command::new(program_path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("failed to spawn {program:?}: {error}"))?;

        let stderr_handle = match child.stderr.take() {
            Some(stderr) => match drain_stderr(stderr) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    // Without a drainer the child could block
                    // on a full stderr pipe; do not leave it
                    // running unattended.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "failed to start stderr drainer for {program:?}: {error}"
                    ));
                }
            },
            None => None,
        };

        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let (stderr, truncated) = collect_stderr(stderr_handle);
                    if status.success() {
                        return Ok(());
                    }
                    let mut message = format!("{program:?} exited with {status}");
                    if !stderr.is_empty() {
                        message.push_str(": ");
                        message.push_str(&stderr);
                    }
                    if truncated {
                        message.push_str(" [stderr truncated]");
                    }
                    return Err(message);
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = collect_stderr(stderr_handle);
                        return Err(format!(
                            "{program:?} timed out after {}s and was killed \
                             (the request may still have reached logind)",
                            self.timeout_secs
                        ));
                    }
                    std::thread::sleep(
                        deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(10)),
                    );
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = collect_stderr(stderr_handle);
                    return Err(format!("failed to wait on {program:?}: {error}"));
                }
            }
        }
    }
}

impl ActuatorExecutor for CommandExecutor {
    fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
        // Validate here too, not only in execute_batch: a
        // direct caller must not run a forged plan (Lock
        // labelled `/bin/true` exits 0 without locking).
        if !argv_matches_action(plan) {
            return Err(format!(
                "argv {:?} is not the planned command for {:?}; refusing a forged plan",
                plan.argv, plan.action
            ));
        }
        let Some((program, args)) = plan.argv.split_first() else {
            return Err(format!(
                "plan for {:?} has an empty argv; refusing to run",
                plan.action
            ));
        };
        let Some(path) = resolve_trusted_program(program) else {
            return Err(format!(
                "failed to spawn {program:?}: not found in trusted system directories"
            ));
        };
        self.run_resolved(&path, args)
    }
}

/// Whether a plan's argv is exactly the command the planner
/// would emit for its action. `ActuatorPlan` fields are pub,
/// so a hand-built batch can label any argv `Lock` (e.g.
/// `/bin/true`, which exits 0 without locking anything);
/// `execute_batch` must not treat the label as proof.
fn argv_matches_action(plan: &ActuatorPlan) -> bool {
    let argv: Vec<&str> = plan.argv.iter().map(String::as_str).collect();
    match plan.action {
        IdleAction::DisplayOff => match argv.as_slice() {
            ["xset", "dpms", "force", "off"] => true,
            ["xset", "-display", display, "dpms", "force", "off"] => {
                validate_display(display).is_ok()
            }
            _ => false,
        },
        IdleAction::Lock => match argv.as_slice() {
            ["loginctl", "lock-session"] => true,
            ["loginctl", "lock-session", session_id] => validate_session_id(session_id).is_ok(),
            _ => false,
        },
        IdleAction::SleepRequest => argv == ["systemctl", "suspend"],
        IdleAction::HibernateRequest => argv == ["systemctl", "hibernate"],
    }
}

/// Execute a batch's plans, returning one result per plan in
/// execution order. Refusals and coalescing notes are not
/// re-reported; they are already in the [`BatchPlan`].
///
/// Fail-closed locking, enforced again here so even a
/// hand-built batch cannot suspend unlocked:
/// - plans run in `IdleAction` declaration order (display,
///   lock, sleep, hibernate) regardless of the order a
///   hand-built batch lists them in, so a suspend listed
///   before the lock still waits for the lock's outcome;
/// - a plan whose argv is not the planner's command for its
///   action (see [`argv_matches_action`]) is refused without
///   running, and a refused/forged lock blocks suspends;
/// - if a lock plan fails, or the batch records a lock
///   refusal, sleep and hibernate plans are reported as not
///   attempted and the executor is never called for them.
/// Other failures (a display-off error, a failed suspend) do
/// not stop the remaining plans; each result stands on its
/// own.
pub fn execute_batch<E: ActuatorExecutor + ?Sized>(
    executor: &mut E,
    batch: &BatchPlan,
) -> Vec<(IdleAction, Result<(), String>)> {
    let mut lock_blocked = batch
        .refusals
        .iter()
        .any(|(action, _)| *action == IdleAction::Lock);
    // Stable sort: declaration order, input order within an
    // action. `plan_batch` already emits this order, so its
    // batches are unaffected.
    let mut plans: Vec<&ActuatorPlan> = batch.plans.iter().collect();
    plans.sort_by_key(|plan| plan.action);
    let mut results = Vec::with_capacity(plans.len());
    for plan in plans {
        let suspend = matches!(
            plan.action,
            IdleAction::SleepRequest | IdleAction::HibernateRequest
        );
        if suspend && lock_blocked {
            results.push((
                plan.action,
                Err("not attempted: locking was requested but did not succeed; \
                     refusing to suspend an unlocked session"
                    .to_string()),
            ));
            continue;
        }
        if !argv_matches_action(plan) {
            if plan.action == IdleAction::Lock {
                lock_blocked = true;
            }
            results.push((
                plan.action,
                Err(format!(
                    "not attempted: argv {:?} is not the planned command for {:?}; \
                     refusing a forged plan",
                    plan.argv, plan.action
                )),
            ));
            continue;
        }
        let result = executor.run(plan);
        if plan.action == IdleAction::Lock && result.is_err() {
            lock_blocked = true;
        }
        results.push((plan.action, result));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> ActuatorOptions {
        ActuatorOptions {
            hibernate_available: true,
            session_id: None,
            display: None,
        }
    }

    fn argv(plan: &ActuatorPlan) -> Vec<&str> {
        plan.argv.iter().map(String::as_str).collect()
    }

    fn actions(plans: &[ActuatorPlan]) -> Vec<IdleAction> {
        plans.iter().map(|plan| plan.action).collect()
    }

    // --- session detection ---------------------------------

    #[test]
    fn detection_matrix() {
        use SessionKind::*;
        let cases: &[(Option<&str>, Option<&str>, Option<&str>, SessionKind)] = &[
            // Explicit graphical session type wins.
            (Some("x11"), None, None, X11),
            (Some("wayland"), None, None, Wayland),
            (Some("X11"), Some("wayland-1"), Some(":0"), X11),
            (Some("Wayland"), None, Some(":0"), Wayland),
            (Some(" x11 "), None, None, X11),
            // Display variables: Wayland before DISPLAY, so an
            // XWayland session (both set) reads as Wayland.
            (None, Some("wayland-1"), Some(":0"), Wayland),
            (None, Some("wayland-1"), None, Wayland),
            (None, None, Some(":0"), X11),
            (Some("tty"), None, Some(":0"), X11),
            (Some("tty"), Some("wayland-1"), None, Wayland),
            // Logind sessions without a display.
            (Some("tty"), None, None, LogindOnly),
            (Some("console"), None, None, LogindOnly),
            (Some("TTY"), None, None, LogindOnly),
            // Nothing established: unknown, never a guess.
            (None, None, None, Unknown),
            (Some(""), Some(""), Some(""), Unknown),
            (Some("  "), Some(" "), None, Unknown),
            (Some("unspecified"), None, None, Unknown),
            (Some("mir"), None, None, Unknown),
            // An unrecognised type does not mask a concrete
            // display variable.
            (Some("mir"), None, Some(":0"), X11),
        ];
        for (session_type, wayland_display, display, expected) in cases {
            assert_eq!(
                detect_session_kind(*session_type, *wayland_display, *display),
                *expected,
                "detect({session_type:?}, {wayland_display:?}, {display:?})"
            );
        }
    }

    // --- single-action planning ----------------------------

    #[test]
    fn display_off_x11_argv_exact() {
        let planned = plan(IdleAction::DisplayOff, SessionKind::X11, &opts()).unwrap();
        assert_eq!(planned.action, IdleAction::DisplayOff);
        assert_eq!(argv(&planned), ["xset", "dpms", "force", "off"]);
        assert!(!planned.description.is_empty());

        let mut with_display = opts();
        with_display.display = Some(":10.0".to_string());
        let planned = plan(IdleAction::DisplayOff, SessionKind::X11, &with_display).unwrap();
        assert_eq!(
            argv(&planned),
            ["xset", "-display", ":10.0", "dpms", "force", "off"]
        );
    }

    #[test]
    fn display_off_refused_without_x11() {
        for session in [
            SessionKind::Wayland,
            SessionKind::LogindOnly,
            SessionKind::Unknown,
        ] {
            let refusal = plan(IdleAction::DisplayOff, session, &opts()).unwrap_err();
            assert!(!refusal.is_empty(), "{session:?}");
        }
        // The Wayland refusal names the owed work instead of
        // inventing a command.
        let refusal = plan(IdleAction::DisplayOff, SessionKind::Wayland, &opts()).unwrap_err();
        assert!(refusal.contains("compositor"), "{refusal}");
    }

    #[test]
    fn lock_argv_exact_and_session_kinds() {
        for session in [
            SessionKind::X11,
            SessionKind::Wayland,
            SessionKind::LogindOnly,
        ] {
            let planned = plan(IdleAction::Lock, session, &opts()).unwrap();
            assert_eq!(argv(&planned), ["loginctl", "lock-session"], "{session:?}");
        }
        // Unknown with no target is refused; an explicit
        // session id establishes the target.
        assert!(plan(IdleAction::Lock, SessionKind::Unknown, &opts()).is_err());
        let mut targeted = opts();
        targeted.session_id = Some("c1".to_string());
        let planned = plan(IdleAction::Lock, SessionKind::Unknown, &targeted).unwrap();
        assert_eq!(argv(&planned), ["loginctl", "lock-session", "c1"]);
        let planned = plan(IdleAction::Lock, SessionKind::X11, &targeted).unwrap();
        assert_eq!(argv(&planned), ["loginctl", "lock-session", "c1"]);
    }

    #[test]
    fn sleep_and_hibernate_argv_and_availability_gate() {
        for session in [
            SessionKind::X11,
            SessionKind::Wayland,
            SessionKind::LogindOnly,
            SessionKind::Unknown,
        ] {
            let planned = plan(IdleAction::SleepRequest, session, &opts()).unwrap();
            assert_eq!(argv(&planned), ["systemctl", "suspend"], "{session:?}");
            let planned = plan(IdleAction::HibernateRequest, session, &opts()).unwrap();
            assert_eq!(argv(&planned), ["systemctl", "hibernate"], "{session:?}");
        }
        // Hibernate defaults to unavailable and is refused
        // until the caller establishes otherwise; sleep is
        // not gated by that flag.
        let default_opts = ActuatorOptions::default();
        assert!(!default_opts.hibernate_available);
        let refusal = plan(
            IdleAction::HibernateRequest,
            SessionKind::X11,
            &default_opts,
        )
        .unwrap_err();
        assert!(refusal.contains("hibernate"), "{refusal}");
        assert!(plan(IdleAction::SleepRequest, SessionKind::X11, &default_opts).is_ok());
    }

    #[test]
    fn session_id_validation() {
        for good in ["3", "c1", "seat0", "user-1000", "a_b"] {
            let mut options = opts();
            options.session_id = Some(good.to_string());
            assert!(
                plan(IdleAction::Lock, SessionKind::X11, &options).is_ok(),
                "{good:?} should be accepted"
            );
        }
        let too_long = "a".repeat(MAX_SESSION_ID_LEN + 1);
        for bad in [
            "",
            "-1",
            "--help",
            "a b",
            "a/b",
            "a;b",
            "a\tb",
            "a\0b",
            too_long.as_str(),
        ] {
            let mut options = opts();
            options.session_id = Some(bad.to_string());
            assert!(
                plan(IdleAction::Lock, SessionKind::X11, &options).is_err(),
                "{bad:?} should be refused"
            );
        }
        // A bad session id does not block actions that do not
        // use it.
        let mut options = opts();
        options.session_id = Some("--help".to_string());
        assert!(plan(IdleAction::SleepRequest, SessionKind::X11, &options).is_ok());
    }

    #[test]
    fn display_name_validation() {
        for good in [":0", ":10.0", "host.example:0", "my-host:1", "unix/:0"] {
            let mut options = opts();
            options.display = Some(good.to_string());
            assert!(
                plan(IdleAction::DisplayOff, SessionKind::X11, &options).is_ok(),
                "{good:?} should be accepted"
            );
        }
        let too_long = format!("{}:0", "a".repeat(MAX_DISPLAY_LEN));
        for bad in [
            "",
            "-display",
            "localhost",
            ":abc",
            ":0;rm",
            " :0",
            ":0 ",
            ":",
            ":0.",
            ":.0",
            ":0.0.0",
            "ho st:0",
            too_long.as_str(),
        ] {
            let mut options = opts();
            options.display = Some(bad.to_string());
            assert!(
                plan(IdleAction::DisplayOff, SessionKind::X11, &options).is_err(),
                "{bad:?} should be refused"
            );
        }
        // A bad display name does not block locking.
        let mut options = opts();
        options.display = Some(":0;rm".to_string());
        assert!(plan(IdleAction::Lock, SessionKind::X11, &options).is_ok());
    }

    // --- batch planning ------------------------------------

    #[test]
    fn batch_empty_and_single() {
        let batch = plan_batch(&[], SessionKind::X11, &opts());
        assert_eq!(batch, BatchPlan::default());
        let batch = plan_batch(&[IdleAction::Lock], SessionKind::Wayland, &opts());
        assert_eq!(actions(&batch.plans), [IdleAction::Lock]);
        assert!(batch.refusals.is_empty() && batch.coalesced.is_empty());
    }

    #[test]
    fn batch_orders_lock_before_suspend_regardless_of_input() {
        let batch = plan_batch(
            &[
                IdleAction::SleepRequest,
                IdleAction::Lock,
                IdleAction::DisplayOff,
            ],
            SessionKind::X11,
            &opts(),
        );
        // Display-off coalesced into the suspend; lock first.
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::SleepRequest]
        );
        assert_eq!(batch.coalesced.len(), 1);
        assert_eq!(batch.coalesced[0].0, IdleAction::DisplayOff);
        assert!(batch.refusals.is_empty());
    }

    #[test]
    fn batch_display_and_lock_without_suspend() {
        let batch = plan_batch(
            &[IdleAction::Lock, IdleAction::DisplayOff],
            SessionKind::X11,
            &opts(),
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::DisplayOff, IdleAction::Lock]
        );
        assert!(batch.refusals.is_empty() && batch.coalesced.is_empty());
    }

    #[test]
    fn batch_dedupes_with_notes() {
        let batch = plan_batch(
            &[
                IdleAction::Lock,
                IdleAction::Lock,
                IdleAction::SleepRequest,
                IdleAction::Lock,
            ],
            SessionKind::X11,
            &opts(),
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::SleepRequest]
        );
        assert_eq!(batch.coalesced.len(), 2);
        assert!(batch
            .coalesced
            .iter()
            .all(|(action, note)| *action == IdleAction::Lock && note.contains("duplicate")));
    }

    #[test]
    fn batch_hibernate_supersedes_sleep_and_display() {
        let batch = plan_batch(
            &[
                IdleAction::DisplayOff,
                IdleAction::SleepRequest,
                IdleAction::HibernateRequest,
                IdleAction::Lock,
            ],
            SessionKind::X11,
            &opts(),
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::HibernateRequest]
        );
        let coalesced: Vec<IdleAction> = batch.coalesced.iter().map(|(a, _)| *a).collect();
        assert_eq!(
            coalesced,
            [IdleAction::DisplayOff, IdleAction::SleepRequest]
        );
        assert!(batch.refusals.is_empty());
    }

    #[test]
    fn batch_hibernate_refusal_keeps_sleep_fallback() {
        let mut options = opts();
        options.hibernate_available = false;
        let batch = plan_batch(
            &[
                IdleAction::SleepRequest,
                IdleAction::HibernateRequest,
                IdleAction::Lock,
            ],
            SessionKind::X11,
            &options,
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::SleepRequest]
        );
        assert_eq!(batch.refusals.len(), 1);
        assert_eq!(batch.refusals[0].0, IdleAction::HibernateRequest);
        assert!(batch.coalesced.is_empty());
    }

    #[test]
    fn batch_hibernate_refusal_keeps_display_off() {
        // No suspend plan survives, so display-off is planned
        // on its own merits instead of coalesced away.
        let mut options = opts();
        options.hibernate_available = false;
        let batch = plan_batch(
            &[IdleAction::DisplayOff, IdleAction::HibernateRequest],
            SessionKind::X11,
            &options,
        );
        assert_eq!(actions(&batch.plans), [IdleAction::DisplayOff]);
        assert_eq!(batch.refusals.len(), 1);
        assert_eq!(batch.refusals[0].0, IdleAction::HibernateRequest);
    }

    #[test]
    fn batch_wayland_display_coalesced_not_refused_with_suspend() {
        let batch = plan_batch(
            &[IdleAction::DisplayOff, IdleAction::SleepRequest],
            SessionKind::Wayland,
            &opts(),
        );
        assert_eq!(actions(&batch.plans), [IdleAction::SleepRequest]);
        assert!(batch.refusals.is_empty());
        assert_eq!(batch.coalesced.len(), 1);
        assert_eq!(batch.coalesced[0].0, IdleAction::DisplayOff);

        // Without a suspend, the Wayland refusal surfaces.
        let batch = plan_batch(&[IdleAction::DisplayOff], SessionKind::Wayland, &opts());
        assert!(batch.plans.is_empty());
        assert_eq!(batch.refusals.len(), 1);
        assert_eq!(batch.refusals[0].0, IdleAction::DisplayOff);
    }

    #[test]
    fn batch_lock_refusal_blocks_suspend_plans() {
        // Unknown session, no session id: lock cannot be
        // planned, so the suspend is refused too rather than
        // leaving the session unlocked. Display-off (also
        // refused here) is reported on its own.
        let batch = plan_batch(
            &[
                IdleAction::Lock,
                IdleAction::SleepRequest,
                IdleAction::HibernateRequest,
            ],
            SessionKind::Unknown,
            &opts(),
        );
        assert!(batch.plans.is_empty());
        let refused: Vec<IdleAction> = batch.refusals.iter().map(|(a, _)| *a).collect();
        assert_eq!(refused, [IdleAction::Lock, IdleAction::HibernateRequest]);
        // Sleep was superseded by the (then dropped) hibernate
        // plan, so it is a coalescing note, not a refusal.
        assert_eq!(batch.coalesced.len(), 1);
        assert_eq!(batch.coalesced[0].0, IdleAction::SleepRequest);
        assert!(batch.refusals[1].1.contains("unlocked"));

        // Same gate via a bad session id on a known session,
        // with display-off still planned.
        let mut options = opts();
        options.session_id = Some("--help".to_string());
        let batch = plan_batch(
            &[
                IdleAction::DisplayOff,
                IdleAction::Lock,
                IdleAction::SleepRequest,
            ],
            SessionKind::X11,
            &options,
        );
        assert_eq!(actions(&batch.plans), [IdleAction::DisplayOff]);
        let refused: Vec<IdleAction> = batch.refusals.iter().map(|(a, _)| *a).collect();
        assert_eq!(refused, [IdleAction::Lock, IdleAction::SleepRequest]);
    }

    #[test]
    fn batch_refusals_and_coalesced_are_deterministic() {
        let mut options = opts();
        options.hibernate_available = false;
        let forward = plan_batch(
            &[
                IdleAction::DisplayOff,
                IdleAction::Lock,
                IdleAction::HibernateRequest,
            ],
            SessionKind::Wayland,
            &options,
        );
        let reversed = plan_batch(
            &[
                IdleAction::HibernateRequest,
                IdleAction::Lock,
                IdleAction::DisplayOff,
            ],
            SessionKind::Wayland,
            &options,
        );
        assert_eq!(forward, reversed);
        assert_eq!(actions(&forward.plans), [IdleAction::Lock]);
        let refused: Vec<IdleAction> = forward.refusals.iter().map(|(a, _)| *a).collect();
        assert_eq!(
            refused,
            [IdleAction::DisplayOff, IdleAction::HibernateRequest]
        );
    }

    // --- execution -----------------------------------------

    /// Fake executor: records every action it was asked to
    /// run and fails the configured ones. Never spawns.
    struct FakeExecutor {
        fail: Vec<IdleAction>,
        ran: Vec<IdleAction>,
    }

    impl FakeExecutor {
        fn new(fail: &[IdleAction]) -> FakeExecutor {
            FakeExecutor {
                fail: fail.to_vec(),
                ran: Vec::new(),
            }
        }
    }

    impl ActuatorExecutor for FakeExecutor {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.action);
            if self.fail.contains(&plan.action) {
                Err(format!("fake failure for {:?}", plan.action))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn execute_batch_runs_in_plan_order() {
        let batch = plan_batch(
            &[IdleAction::SleepRequest, IdleAction::Lock],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[]);
        let results = execute_batch(&mut executor, &batch);
        assert_eq!(executor.ran, [IdleAction::Lock, IdleAction::SleepRequest]);
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|(_, result)| result.is_ok()));
    }

    #[test]
    fn execute_batch_lock_failure_blocks_suspend() {
        let batch = plan_batch(
            &[IdleAction::Lock, IdleAction::HibernateRequest],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[IdleAction::Lock]);
        let results = execute_batch(&mut executor, &batch);
        // The suspend was never even attempted.
        assert_eq!(executor.ran, [IdleAction::Lock]);
        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_err());
        assert_eq!(results[1].0, IdleAction::HibernateRequest);
        let error = results[1].1.as_ref().unwrap_err();
        assert!(error.contains("not attempted"), "{error}");
    }

    #[test]
    fn execute_batch_display_failure_does_not_block_lock() {
        let batch = plan_batch(
            &[IdleAction::DisplayOff, IdleAction::Lock],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[IdleAction::DisplayOff]);
        let results = execute_batch(&mut executor, &batch);
        assert_eq!(executor.ran, [IdleAction::DisplayOff, IdleAction::Lock]);
        assert!(results[0].1.is_err());
        assert!(results[1].1.is_ok());
    }

    #[test]
    fn execute_batch_lock_refusal_blocks_hand_built_suspend() {
        // Defense in depth: even a batch plan_batch would not
        // produce (lock refused, suspend planned) must not
        // suspend unlocked.
        let batch = BatchPlan {
            plans: vec![plan(IdleAction::SleepRequest, SessionKind::X11, &opts()).unwrap()],
            refusals: vec![(IdleAction::Lock, "no session".to_string())],
            coalesced: Vec::new(),
        };
        let mut executor = FakeExecutor::new(&[]);
        let results = execute_batch(&mut executor, &batch);
        assert!(executor.ran.is_empty());
        assert_eq!(results.len(), 1);
        assert!(results[0].1.is_err());
    }

    #[test]
    fn execute_batch_suspend_failure_reported_not_hidden() {
        let batch = plan_batch(
            &[IdleAction::Lock, IdleAction::SleepRequest],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[IdleAction::SleepRequest]);
        let results = execute_batch(&mut executor, &batch);
        assert_eq!(executor.ran, [IdleAction::Lock, IdleAction::SleepRequest]);
        assert!(results[0].1.is_ok());
        assert!(results[1].1.is_err());
    }

    #[test]
    fn execute_batch_empty_batch_runs_nothing() {
        let mut executor = FakeExecutor::new(&[]);
        let results = execute_batch(&mut executor, &BatchPlan::default());
        assert!(results.is_empty());
        assert!(executor.ran.is_empty());
    }

    // --- CommandExecutor against harmless binaries only ----

    fn harmless_plan(argv: &[&str]) -> ActuatorPlan {
        ActuatorPlan::new(IdleAction::Lock, argv, "test plan")
    }

    #[test]
    fn command_executor_true_false_and_missing() {
        if std::path::Path::new("/bin/true").exists() {
            let mut executor = CommandExecutor::new(5);
            assert!(executor
                .run_resolved(std::path::Path::new("/bin/true"), &[])
                .is_ok());
        }
        if std::path::Path::new("/bin/false").exists() {
            let mut executor = CommandExecutor::new(5);
            let error = executor
                .run_resolved(std::path::Path::new("/bin/false"), &[])
                .unwrap_err();
            assert!(error.contains("exited with"), "{error}");
        }
        let mut executor = CommandExecutor::new(5);
        let error = executor
            .run_resolved(
                std::path::Path::new("/nonexistent/crabby-actuator-test"),
                &[],
            )
            .unwrap_err();
        assert!(error.contains("failed to spawn"), "{error}");
    }

    #[test]
    fn command_executor_refuses_empty_argv_and_bad_timeouts() {
        let mut executor = CommandExecutor::new(5);
        let empty = ActuatorPlan {
            action: IdleAction::Lock,
            argv: Vec::new(),
            description: "empty".to_string(),
        };
        assert!(executor.run(&empty).is_err());
        assert!(executor.run(&harmless_plan(&[""])).is_err());
        assert!(executor
            .run_resolved(std::path::Path::new("/bin/true"), &["a\0b".to_string()])
            .is_err());

        let mut zero = CommandExecutor::new(0);
        assert!(zero
            .run_resolved(std::path::Path::new("/bin/true"), &[])
            .is_err());
        let mut huge = CommandExecutor::new(MAX_TIMEOUT_SECS + 1);
        assert!(huge
            .run_resolved(std::path::Path::new("/bin/true"), &[])
            .is_err());
        assert_eq!(CommandExecutor::default().timeout_secs, 15);
    }

    #[test]
    fn command_executor_timeout_kills_child() {
        if !std::path::Path::new("/bin/sleep").exists() {
            return;
        }
        let mut executor = CommandExecutor::new(1);
        let started = Instant::now();
        let error = executor
            .run_resolved(std::path::Path::new("/bin/sleep"), &["30".to_string()])
            .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        // Killed at the timeout, not after the full sleep.
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn command_executor_stderr_is_bounded_and_sanitised() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        // ~2000 bytes of stderr plus a control character,
        // then a non-zero exit.
        let mut executor = CommandExecutor::new(5);
        let error = executor
            .run_resolved(
                std::path::Path::new("/bin/sh"),
                &[
                    "-c".to_string(),
                    "printf 'boom\\033[31m%2000s' x >&2; exit 3".to_string(),
                ],
            )
            .unwrap_err();
        assert!(error.contains("boom"), "{error}");
        assert!(error.contains("[stderr truncated]"), "{error}");
        assert!(!error.contains('\u{1b}'), "escape byte leaked: {error:?}");
        assert!(
            error.len() < MAX_STDERR_BYTES + 200,
            "error not bounded: {} bytes",
            error.len()
        );
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    struct Fake {
        fail: Vec<IdleAction>,
        ran: Vec<IdleAction>,
    }
    impl ActuatorExecutor for Fake {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.action);
            if self.fail.contains(&plan.action) {
                Err("fake failure".into())
            } else {
                Ok(())
            }
        }
    }
    fn plan(action: IdleAction, argv: &[&str]) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: argv.iter().map(|a| a.to_string()).collect(),
            description: String::new(),
        }
    }
    #[test]
    fn proof5_hand_built_batch_cannot_suspend_before_lock() {
        // Sleep listed before a failing lock: sleep must not run.
        let batch = BatchPlan {
            plans: vec![
                plan(IdleAction::SleepRequest, &["systemctl", "suspend"]),
                plan(IdleAction::Lock, &["loginctl", "lock-session"]),
            ],
            refusals: Vec::new(),
            coalesced: Vec::new(),
        };
        let mut fake = Fake {
            fail: vec![IdleAction::Lock],
            ran: Vec::new(),
        };
        let results = execute_batch(&mut fake, &batch);
        assert!(
            !fake.ran.contains(&IdleAction::SleepRequest),
            "suspend ran before lock outcome known: {:?}",
            fake.ran
        );
        assert!(results.iter().all(|(_, r)| r.is_err()));
        // A forged lock plan (/bin/true) is not a lock.
        let batch = BatchPlan {
            plans: vec![
                plan(IdleAction::Lock, &["/bin/true"]),
                plan(IdleAction::SleepRequest, &["systemctl", "suspend"]),
            ],
            refusals: Vec::new(),
            coalesced: Vec::new(),
        };
        let mut fake = Fake {
            fail: Vec::new(),
            ran: Vec::new(),
        };
        let results = execute_batch(&mut fake, &batch);
        assert!(
            !fake.ran.contains(&IdleAction::SleepRequest),
            "forged lock argv let suspend run: {:?}",
            fake.ran
        );
        assert!(results.iter().all(|(_, r)| r.is_err()), "{results:?}");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_direct_executor_refuses_forged_plan() {
        let mut executor = CommandExecutor::new(5);
        let forged = ActuatorPlan::new(IdleAction::Lock, &["/bin/true"], "forged");
        assert!(executor.run(&forged).is_err(), "forged lock plan ran");
    }
    #[test]
    fn proof7_stderr_grandchild_does_not_hang_executor() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let mut executor = CommandExecutor::new(2);
        let started = Instant::now();
        // Child exits at once; grandchild holds stderr open.
        let result = executor.run_resolved(
            std::path::Path::new("/bin/sh"),
            &["-c".to_string(), "sleep 30 >&2 & exit 0".to_string()],
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "hung on grandchild stderr"
        );
    }
}
