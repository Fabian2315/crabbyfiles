//! Live greeter integration: greetd conversation driving,
//! Desktop Entry `Exec` argv parsing, logind power actions,
//! accessibility tool launching and keyboard-layout application.
//!
//! Boundaries:
//! - greetd mode is explicit (`--greetd`, requires `GREETD_SOCK`);
//!   PAM inside greetd verifies, this code only relays prompts
//!   and answers from the secure entry buffer.
//! - Session `Exec` is parsed to an argv array with Desktop
//!   Entry field-code handling; it is never run through a shell.
//! - Power actions go to logind only in greetd mode, after the
//!   existing confirmation, with `interactive=false`; refusals
//!   are reported, never hidden.
//! - Accessibility toggles launch only an allowlist of fixed
//!   argv commands; keyboard changes apply via `setxkbmap` and
//!   are read back. Demo mode stays model-only (the binary
//!   enforces that; nothing here is called from demo).
//! - greetd, logind/D-Bus, the accessibility launchers and
//!   `setxkbmap` are Unix-only. On non-Unix targets the pure
//!   parsers/models still compile, but the live entry points
//!   (`GreetdSession::connect_env`, `logind_power`,
//!   `A11yLauncher::set`, `apply_keyboard`) return an honest
//!   unavailable error and never fake success.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Child;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::Duration;

use crabby_auth::greetd::{
    AuthAnswer, AuthMessageKind, ConversationEvent, ConversationState, GreetdClient, SecretAnswer,
};
#[cfg(unix)]
use platform::dbus::Value;
#[cfg(unix)]
use platform::dbus_client::{parse_bus_addresses, Connection};

use crate::model::{PowerAction, SecureEntry, SessionKind, LOCALES};
use crate::shell::sanitize_display_text;

#[cfg(unix)]
const DBUS_TIMEOUT: Duration = Duration::from_millis(5000);

fn clean_error(e: &dyn std::fmt::Display) -> String {
    sanitize_display_text(&e.to_string(), 200)
}

/// Run a fixed-argv helper with a deadline and capped stdout
/// (proof18): `.output()` collected unbounded output with no
/// timeout on the greeter's main thread, so a hung or
/// flooding `setxkbmap`/`gsettings` froze password entry.
/// Returns (success, stdout-capped-at-16KiB).
#[cfg(unix)]
fn run_bounded(program: &str, args: &[&str]) -> Result<(bool, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not run {program}: {}", clean_error(&e)))?;
    let mut stdout = child.stdout.take();
    // Chunked reader over a channel (proof20): joining a
    // read_to_end thread blocks past the deadline when a
    // grandchild inherits stdout and holds the pipe open
    // after the child exits. The drain below is bounded and
    // keeps whatever chunks already arrived.
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        if let Some(out) = stdout.as_mut() {
            let mut limited = out.take(16_384);
            loop {
                let mut chunk = [0u8; 4096];
                match limited.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(chunk[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} timed out"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("could not wait for {program}: {e}"));
            }
        }
    };
    let mut buf = Vec::new();
    let drain_deadline = std::time::Instant::now() + Duration::from_millis(500);
    loop {
        let Some(wait) = drain_deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        match rx.recv_timeout(wait) {
            Ok(chunk) => buf.extend_from_slice(&chunk),
            Err(_) => break,
        }
    }
    buf.truncate(16_384);
    Ok((status.success(), String::from_utf8_lossy(&buf).into_owned()))
}

// ---------- Desktop Entry Exec -> argv ----------

/// Programs that are never a session (or login shell)
/// themselves but run another binary under attacker-chosen
/// options/environment/privileges: `env`, the dynamic loader
/// (`ld-linux*.so*`, `ld.so*`, `ld-*.so*`), and privilege /
/// namespace wrappers (proof13). Naming one as the session
/// program is injection around greetd's validation.
pub(crate) fn is_wrapper_program(program: &str) -> bool {
    let base = program.rsplit('/').next().unwrap_or(program);
    // Suffixed builds are the same wrapper (proof23).
    let base = base.strip_suffix(".static").unwrap_or(base);
    matches!(
        base,
        "env"
            | "sudo"
            | "sudoedit"
            | "doas"
            | "pkexec"
            | "su"
            | "runuser"
            | "systemd-run"
            | "nsenter"
            | "unshare"
            | "chroot"
            | "capsh"
            | "bwrap"
            // Multicall / exec wrappers (proof22): they run
            // another program under caller-chosen options,
            // exactly like env.
            | "busybox"
            | "toybox"
            | "timeout"
            | "setsid"
            | "nice"
            | "ionice"
            | "stdbuf"
            | "flock"
            | "xargs"
            | "find"
            | "nohup"
            | "taskset"
            | "chrt"
            // Exec/debug/sandbox wrappers (proof23): they run
            // another program under caller-chosen options.
            | "script"
            | "watch"
            | "strace"
            | "ltrace"
            | "gdb"
            | "valgrind"
            | "fakeroot"
            | "proot"
            | "flatpak"
            | "firejail"
            | "systemd-nspawn"
            | "ld.so"
    ) || base.starts_with("ld-linux")
        || base.starts_with("ld.so.")
        || (base.starts_with("ld-") && base.contains(".so"))
}

/// Parse a Desktop Entry `Exec` value into argv.
///
/// Tokenising follows the Desktop Entry spec: whitespace splits,
/// double quotes group, backslash escapes the next character
/// (inside quotes only `"`, `` ` ``, `$`, `\` are escapable; other
/// backslashes stay literal). Field codes `%f %F %u %U %i %c %k`
/// are stripped (unknown codes refused) — Crabby has no file/URL/
/// icon to substitute, and inventing one would be worse; `%%`
/// becomes a literal `%`. An argument that becomes empty after
/// stripping is dropped, unless it was explicitly quoted
/// (`""` is a real empty argv entry, preserved in place); a
/// quoted field code (`"%f"`) is refused instead of being
/// repaired into that empty entry (proof17).
/// Stripping must not manufacture an option-like argument
/// (`%f--force`, `--%f`): that is refused, not repaired.
///
/// Refused (fail closed): empty result, control characters,
/// unterminated quote, trailing backslash, more than 64 args,
/// an overlong arg, or a program name that is not a plain
/// program/path (leading `-`, `=` assignment, `.`/`..`
/// components). The result is argv for greetd `start_session`;
/// no shell is ever involved, so metacharacters in arguments
/// are inert data.
pub fn parse_exec_argv(exec: &str) -> Result<Vec<String>, String> {
    if exec.len() > 4096
        || exec
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
    {
        return Err("session Exec is empty, oversize or contains controls".into());
    }
    // (token, was_quoted): a quoted empty token is a real
    // argv entry and must not be silently dropped below.
    let mut args: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let mut cur_quoted = false;
    let mut in_quotes = false;
    let mut has_cur = false;
    let mut chars = exec.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has_cur = true;
                cur_quoted = true;
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    return Err("session Exec ends with a dangling escape".into());
                };
                if in_quotes && !matches!(next, '"' | '`' | '$' | '\\') {
                    cur.push('\\');
                }
                cur.push(next);
                has_cur = true;
            }
            // ASCII space only (proof14): NBSP/other Unicode
            // whitespace is not a Desktop Entry separator.
            ' ' if !in_quotes => {
                if has_cur {
                    args.push((std::mem::take(&mut cur), cur_quoted));
                    has_cur = false;
                    cur_quoted = false;
                }
            }
            c => {
                cur.push(c);
                has_cur = true;
            }
        }
        if cur.len() > 1024 {
            return Err("session Exec argument too long".into());
        }
    }
    if in_quotes {
        return Err("session Exec has an unterminated quote".into());
    }
    if has_cur {
        args.push((cur, cur_quoted));
    }
    // Field-code stripping. The program slot is positional:
    // if the first argument strips to empty (a bare field code
    // or quoted ""), the next argument must not be promoted
    // into the program slot -- that runs a binary the session
    // file never named as its program.
    let mut out: Vec<String> = Vec::new();
    for (index, (arg, quoted)) in args.into_iter().enumerate() {
        let mut cleaned = String::with_capacity(arg.len());
        let mut stripped_code = false;
        let mut stripped_in_option_name = false;
        let mut chars = arg.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' {
                match chars.next() {
                    Some('%') => cleaned.push('%'),
                    Some(code) if matches!(code, 'f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k') => {
                        // Known field codes are stripped, never
                        // substituted with a guess — but inside
                        // the program token a code would mint a
                        // different program name, so refuse
                        // (proof14).
                        if index == 0 {
                            return Err("session Exec program contains a % field code".into());
                        }
                        stripped_code = true;
                        // A code stripped from the option-name
                        // portion (before any `=`) manufactures
                        // an option name the file never wrote:
                        // `--%fforce` -> `--force` (proof20).
                        // `--flag=%f` strips after `=` and stays.
                        if cleaned.starts_with('-') && !cleaned.contains('=') {
                            stripped_in_option_name = true;
                        }
                    }
                    // Unknown codes (%x, %1) are not silently
                    // stripped into a different argv.
                    _ => return Err("session Exec has a malformed % field code".into()),
                }
            } else {
                cleaned.push(c);
            }
        }
        if stripped_in_option_name {
            return Err("session Exec field code manufactures an option-like argument".into());
        }
        if stripped_code && cleaned.starts_with('-') {
            // Stripping must not manufacture an option the
            // file never wrote as one (proof15): refuse when
            // removal changes the leading-dash count
            // (`%f--force` -> `--force`, `-%f-force` ->
            // `--force`) or leaves bare dashes (`--%f` ->
            // `--`, the option terminator). An option that
            // was already written as one (`--flag=%f`) keeps
            // its dash count and is allowed.
            let leading_dashes = |v: &str| v.chars().take_while(|c| *c == '-').count();
            if leading_dashes(&cleaned) != leading_dashes(&arg) || cleaned.chars().all(|c| c == '-')
            {
                return Err("session Exec field code manufactures an option-like argument".into());
            }
        }
        if cleaned.is_empty() && !quoted {
            // An empty/field-code first token must not promote
            // the next argument into the program position. An
            // explicitly quoted "" is a real empty argument and
            // is preserved below, not dropped (proof15).
            if index == 0 {
                return Err("session Exec program is empty after field-code stripping".into());
            }
            // Unquoted empty handled above; quoted empty
            // falls through to the checks below.
        } else if cleaned.is_empty() && quoted && stripped_code {
            // `"%f"` is not `""`: stripping must not
            // manufacture an empty argv entry the
            // session file never wrote (proof17).
            return Err(
                "session Exec quoted field code would manufacture an empty argument".into(),
            );
        } else if index == 0 && cleaned.is_empty() {
            return Err("session Exec program is empty after field-code stripping".into());
        } else {
            out.push(cleaned);
        }
    }
    if out.is_empty() {
        return Err("session Exec is empty after field-code stripping".into());
    }
    if out.len() > 64 {
        return Err("session Exec has too many arguments".into());
    }
    let program = &out[0];
    let program_ok = program
        .rsplit('/')
        .next()
        .map(|base| {
            base.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
                && base
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
        })
        .unwrap_or(false)
        && !program.starts_with('-')
        && program.rsplit('/').next() != Some("env")
        && !is_wrapper_program(program)
        && !program.contains('=')
        && program.split('/').enumerate().all(|(i, part)| {
            // Leading empty component = absolute path.
            (i == 0 && part.is_empty()) || (!part.is_empty() && part != "." && part != "..")
        })
        && program
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'));
    if !program_ok {
        return Err(format!(
            "session Exec program is not a plain program/path: {}",
            sanitize_display_text(program, 80)
        ));
    }
    Ok(out)
}

/// Resolve a relative session program to an absolute path in the
/// standard system bin directories. greetd requires an absolute
/// command; searching only fixed system dirs (never `$PATH` from
/// the greeter environment, never the cwd) keeps a planted
/// same-named binary out of the session start.
pub fn resolve_program(argv: &[String]) -> Result<Vec<String>, String> {
    resolve_program_in(
        argv,
        &[
            Path::new("/usr/local/bin"),
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ],
    )
}

pub fn resolve_program_in(argv: &[String], dirs: &[&Path]) -> Result<Vec<String>, String> {
    let Some(program) = argv.first() else {
        return Err("session command is empty".into());
    };
    if argv.len() > 64
        || argv.iter().any(|a| {
            a.len() > 4096
                || a.chars()
                    .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        })
    {
        return Err("session command argument is not clean".into());
    }
    // Same plain-program shape parse_exec_argv enforces, for
    // hand-built argv too: `env` would inject variables around
    // greetd's env validation, `-evil`/`a=b` are not programs.
    let base = program.rsplit('/').next().unwrap_or("");
    let shape_ok = base != "env"
        && !program.contains('=')
        && base
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && base
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && program
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'));
    if !shape_ok || is_wrapper_program(program) || program.starts_with('-') {
        return Err("session program is not a plain program/path".into());
    }
    if program.starts_with('/') {
        // Absolute is not ready: it must be a clean path to a
        // real, non-writable executable, not /etc/passwd or a
        // `..` detour. (`env` is refused in parse_exec_argv:
        // it would inject loader/identity variables around
        // greetd's env validation.)
        if program
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
            || !is_executable_file(Path::new(program))
        {
            return Err("session program is not an executable file".into());
        }
        return Ok(argv.to_vec());
    }
    if program.contains('/') {
        return Err(format!(
            "session program {program} is a relative path; refusing to resolve it"
        ));
    }
    for dir in dirs {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            let mut out = argv.to_vec();
            out[0] = candidate.to_string_lossy().into_owned();
            return Ok(out);
        }
    }
    Err(format!(
        "session program {program} not found in /usr/local/bin, /usr/bin or /bin"
    ))
}

/// Trust check for a session program: executable and never
/// world-writable; in system dirs also root-owned and not
/// group-writable (someone else must not be able to replace
/// the session command). Outside system dirs, own-group
/// writable (umask 002) is ordinary.
fn program_trusted(path: &Path, mode: u32, uid: u32) -> bool {
    // Setuid/setgid is a privilege wrapper whatever its name
    // (proof24): greetd would run it as the user, so a
    // setuid-root session program elevates.
    if mode & 0o111 == 0 || mode & 0o002 != 0 || mode & 0o6000 != 0 {
        return false;
    }
    if path.starts_with("/usr") || path.starts_with("/bin") || path.starts_with("/etc") {
        return uid == 0 && mode & 0o020 == 0;
    }
    true
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        // A symlink named `session` pointing at `env`/the
        // loader is still env/loader injection: judge the
        // canonical target's name and trust, and the named
        // path's scope, both.
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        if canonical
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_wrapper_program)
        {
            return false;
        }
        std::fs::metadata(&canonical)
            .map(|m| {
                m.is_file()
                    && program_trusted(path, m.permissions().mode(), m.uid())
                    && program_trusted(&canonical, m.permissions().mode(), m.uid())
            })
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Environment handed to greetd `start_session`: the selected
/// locale as `LANG` and the session type. Nothing is inherited
/// wholesale from the greeter environment.
pub fn build_session_env(locale_code: &str, kind: SessionKind) -> Vec<String> {
    let mut env = Vec::new();
    // Only a known picker locale becomes LANG (proof19),
    // and it must also match main's canonical locale shape.
    if LOCALES.iter().any(|l| l.code == locale_code)
        && (!locale_code.is_empty()
            && locale_code.len() <= 64
            && locale_code
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && locale_code
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && !locale_code.contains("..")
            && locale_code.matches('@').count() <= 1
            && locale_code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')))
    {
        env.push(format!("LANG={locale_code}"));
    }
    match kind {
        SessionKind::Wayland => env.push("XDG_SESSION_TYPE=wayland".into()),
        SessionKind::X11 => env.push("XDG_SESSION_TYPE=x11".into()),
        SessionKind::Sample => {}
    }
    env
}

// ---------- greetd conversation driver ----------

/// What the greeter UI should do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GreetdStep {
    /// Show the PAM prompt/message and collect an answer
    /// (info/error prompts are acknowledged with no answer).
    Prompt {
        kind: AuthMessageKind,
        message: String,
    },
    /// PAM succeeded; start the selected session.
    Authenticated,
    /// Session started; the greeter should exit.
    Started,
    /// PAM rejected the attempt; the user may retry.
    AuthFailed {
        description: String,
    },
    /// General/protocol failure; fail closed, reconnect to retry.
    Failed {
        description: String,
    },
    Cancelled,
}

fn step_from(event: ConversationEvent) -> GreetdStep {
    match event {
        ConversationEvent::Prompt { kind, message } => GreetdStep::Prompt {
            kind,
            message: sanitize_display_text(&message, 240),
        },
        ConversationEvent::Authenticated => GreetdStep::Authenticated,
        ConversationEvent::Started => GreetdStep::Started,
        ConversationEvent::AuthFailed { description } => GreetdStep::AuthFailed {
            description: sanitize_display_text(&description, 240),
        },
        ConversationEvent::Failed { description } => GreetdStep::Failed {
            description: sanitize_display_text(&description, 240),
        },
        ConversationEvent::Cancelled => GreetdStep::Cancelled,
    }
}

/// Stream a live greetd conversation runs over: a Unix socket
/// on Unix. On non-Unix there is no greetd socket, so this is
/// a stub stream whose I/O always errors; `connect_env`
/// refuses before one is ever handed out, and no conversation
/// over it can fake success.
#[cfg(unix)]
pub type GreetdStream = std::os::unix::net::UnixStream;

#[cfg(not(unix))]
#[derive(Debug)]
pub struct UnavailableGreetdStream;

#[cfg(not(unix))]
impl Read for UnavailableGreetdStream {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "greetd is unavailable on this platform (Unix only)",
        ))
    }
}

#[cfg(not(unix))]
impl Write for UnavailableGreetdStream {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "greetd is unavailable on this platform (Unix only)",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "greetd is unavailable on this platform (Unix only)",
        ))
    }
}

#[cfg(not(unix))]
pub type GreetdStream = UnavailableGreetdStream;

/// One greetd conversation. Generic over the stream so tests can
/// drive it against a fixture greetd over a socketpair.
pub struct GreetdSession<S: Read + Write> {
    client: GreetdClient<S>,
}

impl<S: Read + Write> GreetdSession<S> {
    pub fn new(stream: S) -> Self {
        Self {
            client: GreetdClient::new(stream),
        }
    }
    pub fn state(&self) -> ConversationState {
        self.client.state()
    }
    pub fn is_active(&self) -> bool {
        matches!(
            self.client.state(),
            ConversationState::Authenticating { .. } | ConversationState::Authenticated
        )
    }
    pub fn begin(&mut self, username: &str) -> Result<GreetdStep, String> {
        self.client
            .create_session(username)
            .map(step_from)
            .map_err(|e| clean_error(&e))
    }
    /// Answer a secret prompt from the secure buffer. The buffer
    /// is wiped whether or not the post succeeds.
    pub fn answer_secret(&mut self, entry: &mut SecureEntry) -> Result<GreetdStep, String> {
        let mut secret = SecretAnswer::new();
        for c in entry.as_str().chars() {
            if !secret.push(c) {
                entry.clear();
                return Err("answer exceeds the greetd secret cap".into());
            }
        }
        entry.clear();
        self.client
            .post_answer(AuthAnswer::Secret(secret))
            .map(step_from)
            .map_err(|e| clean_error(&e))
    }
    /// Answer a visible prompt from the secure buffer (wiped).
    pub fn answer_visible(&mut self, entry: &mut SecureEntry) -> Result<GreetdStep, String> {
        let answer = entry.take_string();
        self.client
            .post_answer(AuthAnswer::Visible(answer))
            .map(step_from)
            .map_err(|e| clean_error(&e))
    }
    /// Acknowledge an info/error prompt.
    pub fn answer_none(&mut self) -> Result<GreetdStep, String> {
        self.client
            .post_answer(AuthAnswer::None)
            .map(step_from)
            .map_err(|e| clean_error(&e))
    }
    pub fn start(&mut self, cmd: &[String], env: &[String]) -> Result<GreetdStep, String> {
        self.client
            .start_session(cmd, env)
            .map(step_from)
            .map_err(|e| clean_error(&e))
    }
    pub fn cancel(&mut self) -> Result<GreetdStep, String> {
        self.client
            .cancel_session()
            .map(step_from)
            .map_err(|e| clean_error(&e))
    }
}

impl GreetdSession<GreetdStream> {
    /// Connect to `$GREETD_SOCK` (validated by the transport:
    /// absolute path, real non-world-writable socket, sane owner).
    /// On non-Unix there is no greetd socket: always an honest
    /// unavailable error, never a fake session.
    #[cfg(unix)]
    pub fn connect_env() -> Result<Self, String> {
        GreetdClient::connect_env()
            .map(|client| Self { client })
            .map_err(|e| clean_error(&e))
    }

    #[cfg(not(unix))]
    pub fn connect_env() -> Result<Self, String> {
        Err("greetd is unavailable on this platform (Unix only); no session was started".into())
    }
}

// ---------- logind power (greetd mode only) ----------

/// System-bus connection for logind. Unix-only: the D-Bus
/// client transport is a Unix socket, so there is no
/// non-Unix counterpart type to return.
#[cfg(unix)]
pub fn system_bus() -> Result<Connection, String> {
    // Fixed address: honoring DBUS_SYSTEM_BUS_ADDRESS would let
    // the greeter environment point logind power calls at a
    // fake bus.
    let address = "unix:path=/run/dbus/system_bus_socket".to_string();
    let addresses = parse_bus_addresses(&address).map_err(|e| clean_error(&e))?;
    Connection::connect_any(&addresses).map_err(|e| clean_error(&e))
}

/// Ask logind to power off / reboot / suspend with
/// `interactive=false` (no polkit prompt from the greeter; a
/// refusal is reported honestly). On non-Unix there is no
/// logind: always an unavailable error, nothing executed.
#[cfg(not(unix))]
pub fn logind_power(action: PowerAction) -> Result<String, String> {
    Err(format!(
        "logind {} is unavailable on this platform (Unix only); nothing was executed",
        action.label().to_lowercase()
    ))
}

#[cfg(unix)]
pub fn logind_power(action: PowerAction) -> Result<String, String> {
    let mut conn = system_bus()?;
    conn.call_timeout(
        Some("org.freedesktop.login1"),
        "/org/freedesktop/login1",
        Some("org.freedesktop.login1.Manager"),
        action.logind_method(),
        &[Value::Bool(false)],
        DBUS_TIMEOUT,
    )
    .map_err(|e| {
        format!(
            "logind refused {}: {}",
            action.label().to_lowercase(),
            clean_error(&e)
        )
    })?;
    Ok(format!(
        "logind accepted {} ({}).",
        action.label().to_lowercase(),
        action.logind_method()
    ))
}

// ---------- accessibility tool launching (allowlist) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A11yTool {
    ScreenReader,
    OnScreenKeyboard,
    Magnifier,
}

/// The fixed argv for a tool toggle. This allowlist is the whole
/// launch surface: no user input reaches a command line.
pub fn a11y_command(tool: A11yTool, on: bool) -> (&'static str, &'static [&'static str]) {
    match (tool, on) {
        (A11yTool::ScreenReader, _) => ("/usr/bin/orca", &["--replace"]),
        (A11yTool::OnScreenKeyboard, _) => ("/usr/bin/onboard", &[]),
        (A11yTool::Magnifier, true) => (
            "/usr/bin/gsettings",
            &[
                "set",
                "org.gnome.desktop.a11y.applications",
                "screen-magnifier-enabled",
                "true",
            ],
        ),
        (A11yTool::Magnifier, false) => (
            "/usr/bin/gsettings",
            &[
                "set",
                "org.gnome.desktop.a11y.applications",
                "screen-magnifier-enabled",
                "false",
            ],
        ),
    }
}

/// Tracks accessibility children we launched so toggling off
/// stops exactly those, never a process we did not start.
#[derive(Default)]
pub struct A11yLauncher {
    reader: Option<Child>,
    osk: Option<Child>,
}

impl A11yLauncher {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(unix)]
    fn spawn_checked(program: &str, args: &[&str]) -> Result<Child, String> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not launch {program}: {}", clean_error(&e)))?;
        // Give it a moment to fail (missing display, already
        // running singleton) so the status can be honest.
        std::thread::sleep(Duration::from_millis(80));
        match child.try_wait() {
            // Exit 0 this fast is a singleton hand-off or a
            // no-op wrapper, not a tool running under Crabby
            // (proof18): tracking the dead child claimed
            // "launched" and toggling off stopped nothing.
            Ok(Some(status)) => Err(format!(
                "{program} exited immediately ({status}); not running under Crabby"
            )),
            Ok(None) => Ok(child),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(format!("could not confirm {program} launched: {e}"))
            }
        }
    }

    /// Whether the tracked child is still running. A child
    /// that already exited is reaped and the slot cleared,
    /// so a later on can spawn afresh; an unqueryable child
    /// stays tracked (never orphaned by a second spawn).
    #[cfg(unix)]
    fn already_running(slot: &mut Option<Child>) -> bool {
        match slot {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) => {
                    *slot = None;
                    false
                }
                Err(_) => true,
            },
            None => false,
        }
    }

    #[cfg(unix)]
    fn stop(slot: &mut Option<Child>, label: &str) -> String {
        match slot.take() {
            Some(mut child) => {
                // Already exited on its own: claiming
                // "stopped" is false-ready (proof18).
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return format!("{label} was not running under Crabby; nothing stopped.");
                }
                let killed = child.kill();
                let waited = child.wait();
                match (killed, waited) {
                    (Ok(()), Ok(_)) => format!("{label} stopped."),
                    (Err(e), _) | (_, Err(e)) => {
                        // May still be alive: keep tracking it
                        // rather than orphaning a running tool.
                        *slot = Some(child);
                        format!("{label} could not be stopped: {e}")
                    }
                }
            }
            None => format!("{label} was not running under Crabby; nothing stopped."),
        }
    }

    /// Apply one toggle. Returns an honest status line. The
    /// allowlisted tools are Unix programs, so on non-Unix
    /// this always returns an unavailable error and launches
    /// or stops nothing.
    #[cfg(not(unix))]
    pub fn set(&mut self, _tool: A11yTool, on: bool) -> Result<String, String> {
        Err(format!(
            "accessibility tools are unavailable on this platform (Unix only); nothing was {}",
            if on { "launched" } else { "stopped" }
        ))
    }

    #[cfg(unix)]
    pub fn set(&mut self, tool: A11yTool, on: bool) -> Result<String, String> {
        match tool {
            A11yTool::ScreenReader => {
                if on {
                    // Double-on is an idempotent no-op
                    // (proof15): a second spawn would orphan
                    // the tracked child, which off could then
                    // never stop.
                    if Self::already_running(&mut self.reader) {
                        return Ok("Screen reader already running (orca).".into());
                    }
                    let (program, args) = a11y_command(tool, true);
                    self.reader = Some(Self::spawn_checked(program, args)?);
                    Ok("Screen reader launched (orca).".into())
                } else {
                    Ok(Self::stop(&mut self.reader, "Screen reader (orca)"))
                }
            }
            A11yTool::OnScreenKeyboard => {
                if on {
                    if Self::already_running(&mut self.osk) {
                        return Ok("On-screen keyboard already running.".into());
                    }
                    // onboard first, squeekboard fallback: both
                    // fixed argv from the allowlist.
                    match Self::spawn_checked("/usr/bin/onboard", &[]) {
                        Ok(child) => {
                            self.osk = Some(child);
                            Ok("On-screen keyboard launched (onboard).".into())
                        }
                        Err(onboard_err) => match Self::spawn_checked("/usr/bin/squeekboard", &[]) {
                            Ok(child) => {
                                self.osk = Some(child);
                                Ok("On-screen keyboard launched (squeekboard).".into())
                            }
                            Err(_) => Err(format!(
                                "No on-screen keyboard launched: {onboard_err}; squeekboard also unavailable."
                            )),
                        },
                    }
                } else {
                    Ok(Self::stop(&mut self.osk, "On-screen keyboard"))
                }
            }
            A11yTool::Magnifier => {
                let (program, args) = a11y_command(tool, on);
                let (success, _out) = run_bounded(program, args)?;
                if success {
                    Ok(format!(
                        "Magnifier {} via gsettings (org.gnome.desktop.a11y.applications).",
                        if on { "enabled" } else { "disabled" }
                    ))
                } else {
                    Err("gsettings refused the magnifier change".into())
                }
            }
        }
    }
}

impl Drop for A11yLauncher {
    fn drop(&mut self) {
        for slot in [&mut self.reader, &mut self.osk] {
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

// ---------- keyboard layout via setxkbmap ----------

/// `setxkbmap` argv for a picker keyboard code.
pub fn xkb_args(code: &str) -> Option<Vec<String>> {
    let args: &[&str] = match code {
        "us" => &["-layout", "us"],
        "us-intl" => &["-layout", "us", "-variant", "intl"],
        "gb" => &["-layout", "gb"],
        "de" => &["-layout", "de"],
        "fr" => &["-layout", "fr"],
        "es" => &["-layout", "es"],
        _ => return None,
    };
    Some(args.iter().map(|s| s.to_string()).collect())
}

/// One canonical `setxkbmap -query` line: `layout:`/`variant:`
/// at column 0, spaces, one token value, nothing else. Padded
/// keys, comma lists, trailing junk and CRLF are not query
/// output and mint no readback proof.
fn xkb_field<'a>(output: &'a str, key: &str) -> Option<Option<&'a str>> {
    // Outer None: malformed/duplicate. Inner None: absent.
    // Checked on the whole output: lines() strips a trailing
    // CR, which would launder CRLF into query shape.
    if output.len() > 16_384 || output.contains('\r') {
        return None;
    }
    let mut found: Option<&str> = None;
    let mut seen = false;
    for line in output.lines() {
        if line.contains('\r') {
            return None;
        }
        let Some(rest) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) else {
            continue;
        };
        if seen {
            return None;
        }
        seen = true;
        let value = rest.strip_prefix(' ').map(|r| r.trim_start_matches(' '));
        match value {
            Some(v)
                if !v.is_empty()
                    && v.len() <= 32
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) =>
            {
                found = Some(v);
            }
            _ => return None,
        }
    }
    Some(found)
}

/// Layout from `setxkbmap -query` output (`layout:     us`).
/// Exactly one canonical layout line: duplicates/conflicts
/// are ambiguous evidence, not first-wins proof.
pub fn parse_xkb_query(output: &str) -> Option<String> {
    xkb_field(output, "layout")?.map(str::to_string)
}

/// Verify `setxkbmap -query` output actually shows the
/// requested layout (and variant): any parseable layout is
/// not proof the requested one applied.
pub fn verify_xkb_readback(code: &str, output: &str) -> Result<String, String> {
    let (want_layout, want_variant) = match code {
        "us" => ("us", None),
        "us-intl" => ("us", Some("intl")),
        "gb" => ("gb", None),
        "de" => ("de", None),
        "fr" => ("fr", None),
        "es" => ("es", None),
        _ => return Err(format!("no setxkbmap mapping for keyboard {code}")),
    };
    let layout = parse_xkb_query(output)
        .ok_or_else(|| "setxkbmap -query output had no single canonical layout".to_string())?;
    // Variant judged whole too: duplicate, empty or comma-list
    // variant lines are not proof the requested variant applied.
    let variant = xkb_field(output, "variant")
        .ok_or_else(|| "setxkbmap -query output had a malformed variant".to_string())?
        .map(str::to_string);
    if layout != want_layout || variant.as_deref() != want_variant {
        // Cap the echoed values: they are command output, not
        // trusted short identifiers.
        let shown_layout: String = layout.chars().take(64).collect();
        let shown_variant: String = variant
            .as_deref()
            .unwrap_or("(none)")
            .chars()
            .take(64)
            .collect();
        return Err(format!(
            "setxkbmap read back layout {shown_layout} variant {shown_variant}, not requested {code}"
        ));
    }
    Ok(layout)
}

/// Apply a keyboard layout now (explicit user change, live mode
/// only) and read it back. Honest failure when `setxkbmap` is
/// missing or refuses (e.g. a pure Wayland session). On
/// non-Unix there is no `setxkbmap`: unavailable error, and
/// the layout is not applied.
#[cfg(not(unix))]
pub fn apply_keyboard(code: &str) -> Result<String, String> {
    let _args =
        xkb_args(code).ok_or_else(|| format!("no setxkbmap mapping for keyboard {code}"))?;
    Err(format!(
        "keyboard layout via setxkbmap is unavailable on this platform (Unix only); layout {code} was not applied"
    ))
}

#[cfg(unix)]
pub fn apply_keyboard(code: &str) -> Result<String, String> {
    let args = xkb_args(code).ok_or_else(|| format!("no setxkbmap mapping for keyboard {code}"))?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (success, _out) = run_bounded("/usr/bin/setxkbmap", &arg_refs)?;
    if !success {
        return Err(format!("setxkbmap refused layout {code}"));
    }
    let (query_success, stdout) = run_bounded("/usr/bin/setxkbmap", &["-query"])
        .map_err(|e| format!("setxkbmap applied but read-back failed: {e}"))?;
    // A failed query whose stdout happens to contain the
    // layout is not proof it applied (proof18).
    if !query_success {
        return Err("setxkbmap read-back query failed".into());
    }
    match verify_xkb_readback(code, &stdout) {
        Ok(layout) => Ok(format!(
            "Keyboard layout applied via setxkbmap; read back layout: {layout}."
        )),
        Err(e) => Err(format!("setxkbmap ran but {e}")),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_resolve_program_refuses_env() {
        let dir = std::env::temp_dir().join(format!("crabby-login-env8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = dir.join("env");
        std::fs::write(&env, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let argv = vec![
            "env".to_string(),
            "LD_PRELOAD=/tmp/x.so".to_string(),
            "prog".to_string(),
        ];
        assert!(resolve_program_in(&argv, &[&dir]).is_err());
        let argv = vec![
            env.to_string_lossy().into_owned(),
            "LD_PRELOAD=/tmp/x.so".to_string(),
            "prog".to_string(),
        ];
        assert!(resolve_program_in(&argv, &[&dir]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    use super::*;
    #[cfg(unix)]
    use crate::model::CredentialKind;

    #[test]
    fn exec_argv_quotes_and_field_codes() {
        assert_eq!(parse_exec_argv("gnome-session").unwrap(), ["gnome-session"]);
        assert_eq!(
            parse_exec_argv("/usr/bin/startplasma-wayland --flag=value %f").unwrap(),
            ["/usr/bin/startplasma-wayland", "--flag=value"]
        );
        assert_eq!(
            parse_exec_argv("crabby-shell --name \"My Session\" %i %c %k %%").unwrap(),
            ["crabby-shell", "--name", "My Session", "%"]
        );
        assert_eq!(
            parse_exec_argv("app --file=%u --opt=\"a b\"").unwrap(),
            ["app", "--file=", "--opt=a b"]
        );
        assert_eq!(
            parse_exec_argv("app \"quote \\\" inside\"").unwrap(),
            ["app", "quote \" inside"]
        );
        for bad in [
            "",
            "   ",
            "%f",
            "\"unterminated",
            "app \\",
            "-evil",
            "FOO=bar app",
            "../evil",
            "app %",
            "app\u{7}bell",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resolve_program_uses_fixed_system_dirs() {
        let dir = std::env::temp_dir().join(format!("crabby-login-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("crabby-shell");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let argv = vec!["crabby-shell".to_string(), "--flag".to_string()];
        let resolved = resolve_program_in(&argv, &[&dir]).unwrap();
        assert_eq!(resolved[0], prog.to_string_lossy());
        assert_eq!(resolved[1], "--flag");
        // Absolute stays; relative paths and missing programs refuse.
        #[cfg(unix)]
        assert!(resolve_program_in(&["/bin/true".into()], &[&dir]).is_ok());
        assert!(resolve_program_in(&["bin/true".into()], &[&dir]).is_err());
        assert!(resolve_program_in(&["no-such-prog-xyz".into()], &[&dir]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_env_is_minimal_and_validated() {
        assert_eq!(
            build_session_env("de_DE.UTF-8", SessionKind::Wayland),
            ["LANG=de_DE.UTF-8", "XDG_SESSION_TYPE=wayland"]
        );
        assert_eq!(
            build_session_env("bad;rm -rf", SessionKind::X11),
            ["XDG_SESSION_TYPE=x11"]
        );
        assert!(build_session_env("", SessionKind::Sample).is_empty());
    }

    #[test]
    fn a11y_allowlist_and_xkb_mapping() {
        assert_eq!(
            a11y_command(A11yTool::ScreenReader, true).0,
            "/usr/bin/orca"
        );
        assert_eq!(
            a11y_command(A11yTool::OnScreenKeyboard, true).0,
            "/usr/bin/onboard"
        );
        let (program, args) = a11y_command(A11yTool::Magnifier, true);
        assert_eq!(program, "/usr/bin/gsettings");
        assert!(args.contains(&"org.gnome.desktop.a11y.applications"));
        assert_eq!(
            xkb_args("us-intl").unwrap(),
            ["-layout", "us", "-variant", "intl"]
        );
        assert!(xkb_args("xx;evil").is_none());
        assert_eq!(
            parse_xkb_query("rules: evdev\nlayout:     de\nvariant: nodeadkeys\n").as_deref(),
            Some("de")
        );
        assert_eq!(parse_xkb_query("nothing here"), None);
    }

    /// Fixture greetd: reads request frames, replies from a
    /// script, records request bodies for assertions.
    #[cfg(unix)]
    fn fixture_greetd(
        mut stream: std::os::unix::net::UnixStream,
        replies: Vec<&'static str>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let mut prefix = [0u8; 4];
                if stream.read_exact(&mut prefix).is_err() {
                    break;
                }
                let len = u32::from_ne_bytes(prefix) as usize;
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).is_err() {
                    break;
                }
                requests.push(String::from_utf8_lossy(&payload).into_owned());
                let frame = reply.as_bytes();
                let _ = stream.write_all(&(frame.len() as u32).to_ne_bytes());
                let _ = stream.write_all(frame);
                let _ = stream.flush();
            }
            requests
        })
    }

    #[cfg(unix)]
    #[test]
    fn greetd_conversation_secret_then_start() {
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = fixture_greetd(
            server,
            vec![
                r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
                r#"{"type":"success"}"#,
                r#"{"type":"success"}"#,
            ],
        );
        let mut session = GreetdSession::new(client);
        let step = session.begin("roshan").unwrap();
        assert_eq!(
            step,
            GreetdStep::Prompt {
                kind: AuthMessageKind::Secret,
                message: "Password:".into(),
            }
        );
        let mut entry = SecureEntry::new();
        for c in "hunter2".chars() {
            assert!(entry.push(CredentialKind::Password, c));
        }
        assert_eq!(
            session.answer_secret(&mut entry).unwrap(),
            GreetdStep::Authenticated
        );
        assert!(entry.is_empty(), "secure buffer wiped on answer");
        let cmd = parse_exec_argv("/usr/bin/crabby-shell %f").unwrap();
        assert_eq!(
            session.start(&cmd, &["LANG=en_US.UTF-8".into()]).unwrap(),
            GreetdStep::Started
        );
        let requests = handle.join().unwrap();
        assert!(requests[0].contains("create_session"), "{requests:?}");
        assert!(requests[0].contains("roshan"));
        assert!(requests[1].contains("post_auth_message_response"));
        assert!(requests[2].contains("start_session"));
        assert!(requests[2].contains("crabby-shell"));
        assert!(
            !requests[2].contains("%f"),
            "field code stripped: {requests:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn greetd_auth_failure_info_prompt_and_cancel() {
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = fixture_greetd(
            server,
            vec![
                r#"{"type":"auth_message","auth_message_type":"info","auth_message":"Welcome"}"#,
                r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Username: "}"#,
                r#"{"type":"error","error_type":"auth_error","description":"Authentication failure"}"#,
                // Second attempt, then cancel.
                r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
                r#"{"type":"success"}"#,
            ],
        );
        let mut session = GreetdSession::new(client);
        assert_eq!(
            session.begin("roshan").unwrap(),
            GreetdStep::Prompt {
                kind: AuthMessageKind::Info,
                message: "Welcome".into(),
            }
        );
        assert_eq!(
            session.answer_none().unwrap(),
            GreetdStep::Prompt {
                kind: AuthMessageKind::Visible,
                message: "Username:".into(),
            }
        );
        let mut entry = SecureEntry::new();
        for c in "roshan".chars() {
            entry.push(CredentialKind::Password, c);
        }
        assert!(matches!(
            session.answer_visible(&mut entry).unwrap(),
            GreetdStep::AuthFailed { .. }
        ));
        assert!(entry.is_empty());
        // Retry is allowed after auth failure; cancel mid-prompt.
        assert!(matches!(
            session.begin("roshan").unwrap(),
            GreetdStep::Prompt {
                kind: AuthMessageKind::Secret,
                ..
            }
        ));
        assert_eq!(session.cancel().unwrap(), GreetdStep::Cancelled);
        assert!(!session.is_active());
        let requests = handle.join().unwrap();
        assert!(requests.last().unwrap().contains("cancel_session"));
    }

    #[test]
    fn proof5_resolve_and_exec_refuse_false_ready_programs() {
        // Absolute but nonexistent / not executable: not startable.
        assert!(resolve_program(&["/definitely/not/here-crabby".into()]).is_err());
        assert!(resolve_program(&["/etc/passwd".into()]).is_err());
        assert!(resolve_program(&["/usr/bin/../bin/sh".into()]).is_err());
        // env wrapper would smuggle loader vars past greetd env checks.
        assert!(parse_exec_argv("env LD_PRELOAD=/tmp/evil.so /bin/sh").is_err());
        assert!(parse_exec_argv("/usr/bin/env FOO=bar crabby-shell").is_err());
        assert!(parse_exec_argv("crabby-shell --name \u{202e}evil").is_err());
        assert!(parse_exec_argv("crabby-shell").is_ok());
    }

    /// Non-Unix live entry points refuse honestly instead of
    /// faking a greetd session, a logind action, a launched
    /// accessibility tool or an applied keyboard layout.
    #[cfg(not(unix))]
    #[test]
    fn non_unix_live_stubs_refuse() {
        assert!(GreetdSession::connect_env().is_err());
        assert!(logind_power(PowerAction::ShutDown).is_err());
        assert!(apply_keyboard("us").is_err());
        assert!(A11yLauncher::new()
            .set(A11yTool::ScreenReader, true)
            .is_err());
        assert!(A11yLauncher::new().set(A11yTool::Magnifier, false).is_err());
    }

    #[test]
    fn proof5_a11y_commands_are_absolute_not_path_searched() {
        for tool in [
            A11yTool::ScreenReader,
            A11yTool::OnScreenKeyboard,
            A11yTool::Magnifier,
        ] {
            let (program, _) = a11y_command(tool, true);
            assert!(
                program.starts_with('/'),
                "{program} must not be PATH-searched"
            );
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    #[cfg(unix)]
    fn program_trust_scopes_group_writable_and_owner() {
        assert!(program_trusted(Path::new("/usr/bin/session"), 0o755, 0));
        assert!(!program_trusted(Path::new("/usr/bin/session"), 0o775, 0));
        assert!(!program_trusted(Path::new("/usr/bin/session"), 0o755, 1000));
        assert!(program_trusted(Path::new("/home/u/session"), 0o775, 1000));
        assert!(!program_trusted(Path::new("/home/u/session"), 0o777, 1000));
        assert!(!program_trusted(Path::new("/usr/bin/session"), 0o644, 0));
    }
    #[test]
    #[cfg(unix)]
    fn world_writable_program_is_not_startable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-login-live-p3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("session-bin");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(resolve_program(&[prog.to_string_lossy().into_owned()]).is_err());
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(resolve_program(&[prog.to_string_lossy().into_owned()]).is_ok());
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn xkb_readback_must_match_requested_layout_and_variant() {
        assert!(verify_xkb_readback("de", "layout:     us\n").is_err());
        assert!(verify_xkb_readback("de", "layout:     de\n").is_ok());
        assert!(verify_xkb_readback("us-intl", "layout:     us\n").is_err());
        assert!(verify_xkb_readback("us-intl", "layout:     us\nvariant:    intl\n").is_ok());
        assert!(verify_xkb_readback("us", "layout:     us\nvariant:    intl\n").is_err());
        assert!(verify_xkb_readback("de", "no layout here\n").is_err());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_xkb_readback_rejects_ambiguous_output() {
        // Multi-layout: requested is not the sole active layout.
        assert!(verify_xkb_readback("us", "layout:     us,de\n").is_err());
        // Duplicate layout/variant lines: last-wins is not proof.
        assert!(verify_xkb_readback("us", "layout:     de\nlayout:     us\n").is_err());
        assert!(verify_xkb_readback(
            "us-intl",
            "layout:     us\nvariant:    nodeadkeys\nvariant:    intl\n"
        )
        .is_err());
        assert!(verify_xkb_readback("us", "layout:     us\nvariant:    intl,variant2\n").is_err());
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_exec_field_code_cannot_shift_program() {
        // %f strips to empty; dropping it must not promote the
        // next argument into the program slot.
        assert!(parse_exec_argv("%f evil-binary").is_err());
        assert!(parse_exec_argv("\"\" evil-binary").is_err());
        assert!(parse_exec_argv("%i --flag").is_err());
        // A real program with a field-code argument is fine.
        assert_eq!(
            parse_exec_argv("gnome-session %f").unwrap(),
            vec!["gnome-session".to_string()]
        );
    }
    #[test]
    fn proof9_exec_loader_program_refused() {
        // The dynamic loader as program is env-style injection:
        // it runs an arbitrary binary with loader options.
        assert!(parse_exec_argv("/lib64/ld-linux-x86-64.so.2 /tmp/evil").is_err());
        assert!(parse_exec_argv("ld-linux-x86-64.so.2 /tmp/evil").is_err());
        assert!(parse_exec_argv("/usr/bin/env FOO=bar evil").is_err());
    }
    #[test]
    fn proof9_resolve_program_refuses_loader() {
        assert!(
            resolve_program(&["/lib64/ld-linux-x86-64.so.2".into(), "/tmp/evil".into()]).is_err()
        );
        assert!(resolve_program(&["ld.so".into()]).is_err());
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_xkb_query_unambiguous() {
        assert_eq!(parse_xkb_query("layout:     de\n").as_deref(), Some("de"));
        // Duplicate layout lines: first-wins is a guess.
        assert_eq!(parse_xkb_query("layout: us\nlayout: de\n"), None);
        // Multi-layout list is not a single active layout.
        assert_eq!(parse_xkb_query("layout: us,de\n"), None);
        // Trailing junk after the value.
        assert_eq!(parse_xkb_query("layout: us extra\n"), None);
        // Junk prefix must not crowd out the layout line.
        let mut text = "junk\n".repeat(500);
        text.push_str("layout: fr\n");
        assert_eq!(parse_xkb_query(&text).as_deref(), Some("fr"));
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn proof12_session_program_symlink_to_env_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-proof12-login-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let env = dir.join("real-env");
        std::fs::write(&env, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Symlink named like a session, pointing at a file named env in a subdir.
        let sub = dir.join("bin");
        std::fs::create_dir_all(&sub).unwrap();
        let target = sub.join("env");
        std::fs::copy(&env, &target).unwrap();
        let link = dir.join("session");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let argv = vec![
            link.to_string_lossy().into_owned(),
            "LD_PRELOAD=/tmp/evil.so".into(),
            "/usr/bin/crabby-shell".into(),
        ];
        assert!(
            resolve_program_in(&argv, &[]).is_err(),
            "symlink to env trusted as session"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_exec_privilege_and_namespace_wrappers_refused() {
        // Like env/loader: wrappers that re-exec another program
        // with elevated or reconfigured privileges/environment.
        let mut accepted = Vec::new();
        for exec in [
            "sudo -n /usr/bin/crabby-shell",
            "/usr/bin/doas crabby-shell",
            "pkexec crabby-shell",
            "systemd-run --user -p Environment=LD_PRELOAD=/tmp/x.so crabby-shell",
            "nsenter -t 1 -m crabby-shell",
            "unshare -rm crabby-shell",
            "chroot /tmp/root crabby-shell",
        ] {
            if parse_exec_argv(exec).is_ok() {
                accepted.push(exec);
            }
        }
        assert!(accepted.is_empty(), "accepted wrappers: {accepted:?}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_exec_field_code_in_program_and_unicode_space_refused() {
        for exec in [
            "%i/usr/bin/gnome-session",
            "gnome%f-session",
            "gnome-session\u{a0}--evil",
        ] {
            assert!(
                parse_exec_argv(exec).is_err(),
                "{exec:?} repaired: {:?}",
                parse_exec_argv(exec)
            );
        }
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_exec_program_cannot_be_promoted() {
        // Empty/field-code first token must not promote the next arg to program.
        for bad in [
            "\"\" evil",
            "%f evil",
            "%u /bin/sh",
            "x\u{a0}--flag",
            "+ --flag",
            "... --flag",
            "a. --flag",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?} must refuse");
        }
        assert_eq!(
            parse_exec_argv("crabby-shell --flag").unwrap(),
            ["crabby-shell", "--flag"]
        );
        // Locale must be locale-shaped, not punctuation soup.
        assert!(build_session_env("..", SessionKind::Wayland)
            .iter()
            .all(|e| !e.starts_with("LANG=")));
        assert!(build_session_env("-", SessionKind::Wayland)
            .iter()
            .all(|e| !e.starts_with("LANG=")));
        assert!(build_session_env("en_US.UTF-8", SessionKind::Wayland)
            .contains(&"LANG=en_US.UTF-8".to_string()));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_exec_field_code_manufactured_option_and_quoted_empty_arg() {
        // Stripping a field code must not manufacture an
        // option-like argument the session file never wrote
        // as one (cf. proof14 program-slot refusal).
        for exec in ["prog %f--force", "prog --%f"] {
            assert!(
                parse_exec_argv(exec).is_err(),
                "{exec:?} repaired: {:?}",
                parse_exec_argv(exec)
            );
        }
        // A quoted empty argument is a real argv entry:
        // preserve it or refuse, never silently drop it and
        // shift the remaining arguments.
        match parse_exec_argv("prog \"\" x") {
            Ok(argv) => assert_eq!(
                argv,
                vec!["prog".to_string(), String::new(), "x".to_string()],
                "quoted empty arg silently dropped"
            ),
            Err(_) => {}
        }
    }
    // `set` hardcodes /usr/bin/orca|onboard with no
    // injectable program, so double-on is driven with a
    // fake tracked child prefilled into the slot: turning
    // an already-on tool on again must be an idempotent
    // no-op (not a second spawn that orphans the first
    // child, nor an error), and off then stops it.
    #[cfg(target_os = "linux")]
    #[test]
    fn proof15_a11y_double_on_keeps_tracked_child_and_off_stops_it() {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn fake a11y child");
        let pid = child.id();
        let mut launcher = A11yLauncher::new();
        launcher.reader = Some(child);
        let second_on = launcher.set(A11yTool::ScreenReader, true);
        let tracked_after = launcher.reader.as_ref().map(|c| c.id());
        let _ = launcher.set(A11yTool::ScreenReader, false);
        let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
        if alive {
            let _ = std::process::Command::new("/bin/kill")
                .arg(pid.to_string())
                .status();
        }
        assert!(
            second_on.is_ok() && tracked_after == Some(pid) && !alive,
            "double-on not idempotent: result {second_on:?}, tracked {tracked_after:?} (was {pid}), alive after off: {alive}"
        );
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_resolve_refuses_env_and_shape() {
        let dir =
            std::env::temp_dir().join(format!("crabby-login-resolve70-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["env", "-evil", "a=b", "crabby-shell"] {
            let prog = dir.join(name);
            std::fs::write(&prog, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            assert!(
                resolve_program_in(&[name.to_string()], &[&dir]).is_err() || name == "crabby-shell",
                "{name}"
            );
            assert!(
                resolve_program_in(&[prog.to_string_lossy().into_owned()], &[&dir]).is_err()
                    || name == "crabby-shell",
                "abs {name}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof134_tests {
    use super::*;

    #[test]
    fn proof134_xkb_readback_judged_whole() {
        // Pins.
        assert!(verify_xkb_readback("de", "layout:     de\n").is_ok());
        assert!(verify_xkb_readback("us-intl", "layout:     us\nvariant:    intl\n").is_ok());
        // Duplicate/conflicting layout or variant lines: the
        // first must not mint proof the requested layout applied.
        for out in [
            "layout:     de\nlayout:     us\n",
            "layout:     us\nlayout:     de\n",
            "layout:     de\nlayout:     de\n",
        ] {
            assert!(verify_xkb_readback("de", out).is_err(), "{out:?}");
            assert_eq!(parse_xkb_query(out), None, "{out:?}");
        }
        for out in [
            "layout:     us\nvariant:    intl\nvariant:    nodeadkeys\n",
            "layout:     us\nvariant:    nodeadkeys\nvariant:    intl\n",
            "layout:     us\nvariant:\nvariant:    intl\n",
        ] {
            assert!(verify_xkb_readback("us-intl", out).is_err(), "{out:?}");
        }
        // Multi-layout/variant comma lists are not the single
        // requested layout/variant.
        assert!(verify_xkb_readback("de", "layout:     de,us\n").is_err());
        assert!(verify_xkb_readback("de", "layout:     de, us\n").is_err());
        assert!(
            verify_xkb_readback("us-intl", "layout:     us\nvariant:    intl,nodeadkeys\n")
                .is_err()
        );
        // Padded keys / CRLF / junk-suffixed values are not
        // setxkbmap -query shape.
        for out in [
            " layout:     de\n",
            "layout:de\n",
            "layout:     de \n",
            "layout:     de\r\n",
            "layout:     de junk\n",
        ] {
            assert!(verify_xkb_readback("de", out).is_err(), "{out:?}");
        }
    }

    #[test]
    fn proof134_exec_argv_canonical_tokens() {
        // Pins.
        assert_eq!(
            parse_exec_argv("crabby-shell --flag=value %f").unwrap(),
            ["crabby-shell", "--flag=value"]
        );
        assert_eq!(
            parse_exec_argv("crabby-shell \"a b\" %%").unwrap(),
            ["crabby-shell", "a b", "%"]
        );
        // Unicode whitespace is not an Exec separator: it must
        // not split a token into a different argv.
        for bad in [
            "crabby-shell\u{a0}--evil",
            "crabby-shell\u{2003}--evil",
            "crabby\u{a0}shell",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?}");
        }
        // A field code inside the program token must not mint a
        // different program name; unknown codes are not silently
        // stripped either.
        for bad in [
            "gnome%f-session",
            "gnome%x-session",
            "crabby-shell --opt=%x",
            "crabby-shell %x",
            "crabby-shell %1",
        ] {
            assert!(parse_exec_argv(bad).is_err(), "{bad:?}");
        }
        // An explicitly quoted empty argument is an argument,
        // not dropped into a different argv.
        assert_eq!(
            parse_exec_argv("crabby-shell \"\" --flag").unwrap(),
            ["crabby-shell", "", "--flag"]
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_resolve_program_refuses_assignment_shaped_name() {
        // parse_exec_argv refuses `=` in the program slot
        // (assignment-shaped, env-style); resolving directly
        // must not resurrect such a name just because an
        // executable file with that name exists.
        let dir =
            std::env::temp_dir().join(format!("crabby-login-proof17-eq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("foo=bar");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let relative = resolve_program_in(&["foo=bar".to_string()], &[&dir]);
        let absolute = resolve_program_in(&[prog.to_string_lossy().into_owned()], &[&dir]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            relative.is_err() && absolute.is_err(),
            "assignment-shaped program resolved: relative={relative:?} absolute={absolute:?}"
        );
    }

    #[test]
    fn proof17_parse_exec_refuses_quoted_field_code() {
        // Positive control: an explicitly quoted empty
        // argument is a real argv entry, preserved in place.
        assert_eq!(
            parse_exec_argv("prog \"\" x").unwrap(),
            vec!["prog".to_string(), String::new(), "x".to_string()],
            "quoted empty arg not preserved"
        );
        // A quoted field code is not a quoted empty arg:
        // stripping it must not manufacture an empty argv
        // entry the session file never wrote.
        assert!(
            parse_exec_argv("prog \"%f\" x").is_err(),
            "quoted field code repaired into empty arg: {:?}",
            parse_exec_argv("prog \"%f\" x")
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn proof18_a11y_tool_exiting_zero_immediately_is_not_launched() {
        // Singleton hand-off / no-op wrapper: exit 0 within the
        // check window is not a running tool under Crabby.
        let result = A11yLauncher::spawn_checked("/bin/true", &[]);
        assert!(result.is_err(), "dead child reported launched");
    }

    #[cfg(unix)]
    #[test]
    fn proof18_stop_of_already_exited_tool_is_honest() {
        let mut child = Command::new("/bin/true").spawn().unwrap();
        child.wait().unwrap();
        let mut slot = Some(child);
        let msg = A11yLauncher::stop(&mut slot, "Screen reader (orca)");
        assert!(
            msg.contains("nothing stopped"),
            "already-exited tool claimed stopped: {msg}"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_session_env_bogus_locale_is_not_lang() {
        // Character-class validation let "..." / "@" / "-x"
        // through as a LANG value for the started session.
        for bogus in ["...", "@", "-x", "a@b@c", "de_DE.UTF-8@euro@x"] {
            let env = build_session_env(bogus, SessionKind::Wayland);
            assert!(
                !env.iter().any(|e| e.starts_with("LANG=")),
                "bogus locale {bogus:?} became LANG: {env:?}"
            );
        }
        let env = build_session_env("de_DE.UTF-8", SessionKind::Wayland);
        assert!(env.iter().any(|e| e == "LANG=de_DE.UTF-8"), "{env:?}");
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_exec_field_code_inside_option_name_refused() {
        assert!(parse_exec_argv("prog --%fforce").is_err());
        assert!(parse_exec_argv("prog --fo%frce").is_err());
        assert!(parse_exec_argv("prog --flag=%f").is_ok());
    }
    #[cfg(unix)]
    #[test]
    fn proof20_run_bounded_grandchild_stdout_does_not_hang() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(run_bounded("/bin/sh", &["-c", "sleep 30 & exit 0"]));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(8));
        assert!(
            matches!(got, Ok(Ok((true, _)))),
            "run_bounded hung: {got:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_multicall_and_exec_wrappers_refused() {
        for exec in [
            "busybox env crabby-shell",
            "/bin/toybox sh",
            "timeout 5 crabby-shell",
            "setsid crabby-shell",
            "nice crabby-shell",
            "stdbuf -oL crabby-shell",
            "flock /tmp/x crabby-shell",
            "xargs crabby-shell",
        ] {
            assert!(parse_exec_argv(exec).is_err(), "wrapper accepted: {exec}");
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_exec_and_debug_wrappers_refused() {
        for exec in [
            "script -c crabby-shell /dev/null",
            "watch crabby-shell",
            "strace crabby-shell",
            "gdb --args crabby-shell",
            "fakeroot crabby-shell",
            "proot crabby-shell",
            "flatpak run org.example.App",
            "busybox.static sh",
        ] {
            assert!(parse_exec_argv(exec).is_err(), "wrapper accepted: {exec}");
        }
        assert!(is_wrapper_program("/usr/bin/script"));
        assert!(is_wrapper_program("/bin/busybox.static"));
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_setuid_setgid_session_program_not_trusted() {
        assert!(
            !program_trusted(Path::new("/usr/bin/session"), 0o4755, 0),
            "setuid trusted"
        );
        assert!(
            !program_trusted(Path::new("/usr/bin/session"), 0o2755, 0),
            "setgid trusted"
        );
        assert!(!program_trusted(Path::new("/home/u/session"), 0o4755, 1000));
        assert!(program_trusted(Path::new("/usr/bin/session"), 0o0755, 0));
    }
}
