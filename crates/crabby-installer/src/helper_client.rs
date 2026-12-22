//! GUI-side privileged-helper invocation (gate 1 client).
//!
//! The helper (`helper.rs` + `crabby-installer-helper`) trusts
//! nothing from the GUI; this module is the GUI's half of that
//! contract. It preflights the sealed manifest locally
//! (strict parse, envelope binding, secret-presence rules) so
//! a plan that cannot pass never triggers a polkit prompt,
//! then launches the helper — under `pkexec` by default, so
//! polkit action `org.crabbyfiles.installer.execute`
//! (`auth_admin`) authorises it and the helper learns the
//! authorised uid from `PKEXEC_UID` — with a one-shot Unix
//! socket inside a private 0700 directory. The request
//! envelope travels over that socket; the two secrets travel
//! only on inherited pipe fds — user password always at
//! execute (`--user-password-fd 3`), LUKS passphrase iff the
//! plan encrypts (`--luks-passphrase-fd 4`) — never in argv,
//! the request, events, or logs. Validation carries neither. The helper's structured event stream is parsed
//! strictly and bounded; the verdict and refusal codes are
//! the outcome the GUI renders. The GUI cannot steer the
//! helper beyond the one sealed request.
//!
//! Hardening (security review): pkexec and the helper are
//! pinned to absolute paths, the helper file is verified
//! root-owned and not group/world-writable before a pkexec
//! launch, the socket peer's kernel credentials must match
//! the expected uid (root under pkexec, our euid otherwise)
//! before any request byte is sent, the verdict is bound to
//! the mode, the approved digest and the typed device, one
//! total deadline covers connect/write/read/reap, and every
//! post-spawn error path kills and reaps the child so no
//! orphan or zombie helper is left behind.
//!
//! Honest limit: `--execute` still ends in the helper's gate
//! refusals (gates 3/5 unmet, prototype build); this client
//! changes nothing about that. It exists so the invocation
//! surface is real and tested before the execution backend
//! is allowed to write a disk.

use crate::helper::{
    parse_manifest, render_request, secret_presence_refusals, validate_binding, HelperRequest,
    InstallSecrets, ParsedManifest, Secret, SecretPresence,
};
use crate::manifest::Refusal;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Absolute pkexec path: `PATH` must never choose the
/// privileged launcher.
pub const PKEXEC_PATH: &str = "/usr/bin/pkexec";

/// Helper path pinned by the polkit policy
/// (`org.freedesktop.policykit.exec.path` in
/// `packaging/distro/live-build/.../org.crabbyfiles.installer.policy`)
/// and staged there by `packaging/distro/stage-suite.sh`
/// (`$INC/usr/local/bin/crabby-installer-helper`). The client
/// fallback must name the same file the policy authorises.
pub const POLICY_HELPER_PATH: &str = "/usr/local/bin/crabby-installer-helper";

/// Which helper mode to invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperMode {
    Validate,
    Execute,
}

impl HelperMode {
    pub fn flag(self) -> &'static str {
        match self {
            HelperMode::Validate => "--validate",
            HelperMode::Execute => "--execute",
        }
    }

    /// Verdicts that mean success in this mode. `refused` is
    /// always a possible (non-success) verdict. Note the
    /// current helper binary would report `validated` for a
    /// hypothetical gate-passing `--execute`; that is
    /// unreachable while the execution gates refuse, and this
    /// allowlist deliberately rejects it so the helper must
    /// say `executed` before the GUI renders an install.
    fn success_verdicts(self) -> &'static [&'static str] {
        match self {
            HelperMode::Validate => &["validated"],
            HelperMode::Execute => &["executed", "sandbox-executed"],
        }
    }
}

/// One helper invocation. Both secrets are consumed by the
/// call and dropped (overwritten) afterwards. `secret` is
/// the LUKS passphrase (legacy field name); `user_password`
/// is required for every execute dispatch and forbidden for
/// validation, exactly as the helper enforces.
pub struct HelperInvocation {
    pub mode: HelperMode,
    /// Absolute path to `crabby-installer-helper`. pkexec
    /// refuses relative program paths, and the GUI must not
    /// let `PATH` choose a privileged binary.
    pub helper_path: PathBuf,
    /// Launch via `pkexec` (polkit). Tests and an already-root
    /// live session may disable it; the helper's peer policy
    /// still applies either way.
    pub use_pkexec: bool,
    pub audit_log: Option<PathBuf>,
    pub user_password: Option<Secret>,
    /// LUKS passphrase (legacy name `secret`).
    pub secret: Option<Secret>,
    /// Parent for the private socket directory. Defaults to
    /// `$XDG_RUNTIME_DIR`, else the system temp dir.
    pub socket_parent: Option<PathBuf>,
    pub timeout: Duration,
}

impl HelperInvocation {
    pub fn new(mode: HelperMode, helper_path: PathBuf) -> Self {
        HelperInvocation {
            mode,
            helper_path,
            use_pkexec: true,
            audit_log: None,
            user_password: None,
            secret: None,
            socket_parent: None,
            timeout: Duration::from_secs(120),
        }
    }
}

/// One parsed helper progress event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperEvent {
    pub kind: String,
    pub fields: Vec<(String, String)>,
}

impl HelperEvent {
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// What the helper decided, as reported on its event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperOutcome {
    pub verdict: String,
    pub refusal_codes: Vec<String>,
    pub events: Vec<HelperEvent>,
    pub exit_code: Option<i32>,
}

impl HelperOutcome {
    pub fn refused(&self) -> bool {
        self.verdict == "refused"
    }
}

/// Client-side preflight: the same strict parse, envelope
/// binding and secret-presence rules the helper applies,
/// checked before any polkit prompt. A refusal here means
/// the helper is never launched.
pub fn preflight_secrets(
    request: &HelperRequest,
    mode: HelperMode,
    supplied: SecretPresence,
) -> Result<ParsedManifest, Vec<Refusal>> {
    let manifest = parse_manifest(&request.manifest_text)?;
    let mut refusals = validate_binding(request, &manifest);
    refusals.extend(secret_presence_refusals(
        &manifest,
        supplied,
        mode == HelperMode::Execute,
    ));
    if refusals.is_empty() {
        Ok(manifest)
    } else {
        Err(refusals)
    }
}

/// Legacy single-boolean preflight (LUKS presence only, user
/// password assumed absent). Execute through this shape now
/// refuses `user-password-missing` — that is the point:
/// callers must supply the user password via
/// [`preflight_secrets`].
#[deprecated(note = "two-secret protocol: use preflight_secrets")]
pub fn preflight(
    request: &HelperRequest,
    mode: HelperMode,
    luks_present: bool,
) -> Result<ParsedManifest, Vec<Refusal>> {
    preflight_secrets(
        request,
        mode,
        SecretPresence {
            user_password: false,
            luks_passphrase: luks_present,
        },
    )
}

/// The exact argv the invocation will run (secret material
/// is never part of it; the fd flags name inherited pipes
/// only: user password fd 3, LUKS passphrase fd 4). Pure, so
/// the GUI can show/log the plan safely.
pub fn plan_argv(inv: &HelperInvocation, socket_path: &Path) -> Vec<String> {
    let mut argv: Vec<String> = Vec::new();
    if inv.use_pkexec {
        argv.push(PKEXEC_PATH.to_string());
    }
    argv.push(inv.helper_path.display().to_string());
    argv.push(inv.mode.flag().to_string());
    argv.push("--socket".to_string());
    argv.push(socket_path.display().to_string());
    if let Some(log) = &inv.audit_log {
        argv.push("--audit-log".to_string());
        argv.push(log.display().to_string());
    }
    if inv.user_password.is_some() {
        argv.push("--user-password-fd".to_string());
        argv.push("3".to_string());
    }
    if inv.secret.is_some() {
        argv.push("--luks-passphrase-fd".to_string());
        argv.push("4".to_string());
    }
    argv
}

/// Strict parser for the helper's event stream
/// (`event=<kind> key=value ...`, one per line). Values are
/// restricted to `[A-Za-z0-9._/:+-]` — the helper's own
/// sanitised alphabet (codes, job names, digest hex, device
/// paths like `/dev/nvme0n1`, percents) — duplicate fields
/// refuse, and parse errors never echo the raw line back
/// (it is helper-controlled text headed for logs/UI).
/// Anything else is a protocol error, not something to render.
pub fn parse_events(text: &str) -> Result<Vec<HelperEvent>, String> {
    const MAX_EVENTS: usize = 4096;
    // Total/line/field bounds: the socket reader caps bytes,
    // but this parser is public and must not allocate
    // unbounded copies of a hostile stream on its own.
    if text.len() > 1_048_576 {
        return Err("helper event stream exceeds bound".into());
    }
    let mut events = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if line.len() > 4096 {
            return Err("helper event line exceeds bound".into());
        }
        if events.len() >= MAX_EVENTS {
            return Err("helper event stream exceeds bound".into());
        }
        let mut parts = line.split(' ');
        let head = parts.next().unwrap_or("");
        let kind = head
            .strip_prefix("event=")
            .filter(|k| {
                !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
            })
            .ok_or("malformed helper event line")?;
        let mut fields: Vec<(String, String)> = Vec::new();
        for part in parts {
            if fields.len() >= 32 {
                return Err("helper event has too many fields".into());
            }
            let (k, v) = part.split_once('=').ok_or("malformed helper event field")?;
            if k.len() > 64 || v.len() > 512 {
                return Err("helper event field exceeds bound".into());
            }
            if k.is_empty()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
                || v.is_empty()
                || !v.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'/' | b':' | b'+' | b'-')
                })
            {
                return Err("malformed helper event field".into());
            }
            if fields.iter().any(|(existing, _)| existing == k) {
                return Err("duplicate field in helper event".into());
            }
            fields.push((k.to_string(), v.to_string()));
        }
        events.push(HelperEvent {
            kind: kind.to_string(),
            fields,
        });
    }
    Ok(events)
}

/// Structural verdict extraction: exactly one `finished`
/// event and it must be last (events after `finished`, or a
/// second verdict, are a protocol error — the GUI must not
/// guess which verdict stands), the verdict must be a known
/// one, a success verdict requires exit code 0 and no
/// refusal events. Prefer [`outcome_from_events_bound`],
/// which additionally binds the verdict to the mode and the
/// approved plan; this unbound form remains for callers that
/// only have an event stream.
pub fn outcome_from_events(
    events: Vec<HelperEvent>,
    exit_code: Option<i32>,
) -> Result<HelperOutcome, String> {
    outcome_inner(events, exit_code, None)
}

/// Verdict bound to what the user approved: the mode's
/// success-verdict allowlist, exit code 0 on success, and a
/// `validated` event whose digest and target equal the
/// approved digest and typed device before any success in
/// either mode. The helper emits `validated digest=...
/// target=...` in both modes whenever the plan passes its
/// checks (before the execute gates refuse), so a success
/// without it — or with a different digest/target — is a
/// protocol error, never rendered as our plan succeeding.
/// A `validated` event naming a different plan also refuses
/// a `refused` verdict: something validated the wrong plan.
pub fn outcome_from_events_bound(
    events: Vec<HelperEvent>,
    exit_code: Option<i32>,
    mode: HelperMode,
    approved_digest: &str,
    typed_device: &str,
) -> Result<HelperOutcome, String> {
    outcome_inner(
        events,
        exit_code,
        Some((mode, approved_digest, typed_device)),
    )
}

fn outcome_inner(
    events: Vec<HelperEvent>,
    exit_code: Option<i32>,
    bound: Option<(HelperMode, &str, &str)>,
) -> Result<HelperOutcome, String> {
    // HelperEvent is pub and constructible: duplicate fields
    // (first verdict wins in field()) must refuse here too,
    // not only in parse_events.
    for event in &events {
        let mut seen: Vec<&str> = Vec::new();
        for (k, _) in &event.fields {
            if seen.contains(&k.as_str()) {
                return Err("duplicate field in helper event".into());
            }
            seen.push(k);
        }
    }
    let finished: Vec<&HelperEvent> = events.iter().filter(|e| e.kind == "finished").collect();
    if finished.is_empty() {
        return Err("helper event stream has no finished verdict".into());
    }
    if finished.len() > 1 || events.last().map(|e| e.kind.as_str()) != Some("finished") {
        return Err("helper event stream has events after finished or multiple verdicts".into());
    }
    let verdict = finished[0]
        .field("verdict")
        .ok_or("helper finished event has no verdict")?
        .to_string();
    let refusal_codes: Vec<String> = events
        .iter()
        .filter(|e| e.kind == "refused")
        .filter_map(|e| e.field("code").map(str::to_string))
        .collect();
    // A refused event without a code is still a refusal:
    // counting only coded ones let a success verdict ride
    // alongside a codeless refusal.
    let refused_events = events.iter().filter(|e| e.kind == "refused").count();
    let validated: Vec<&HelperEvent> = events.iter().filter(|e| e.kind == "validated").collect();
    if validated.len() > 1 {
        return Err("helper validated the plan more than once".into());
    }
    if let Some((mode, approved_digest, typed_device)) = bound {
        for event in &validated {
            if event.field("digest") != Some(approved_digest)
                || event.field("target") != Some(typed_device)
            {
                return Err(
                    "helper validated a different digest/target than approved; refusing verdict"
                        .into(),
                );
            }
        }
        if verdict != "refused" {
            if !mode.success_verdicts().contains(&verdict.as_str()) {
                return Err(format!(
                    "helper verdict {verdict} is not a success verdict for this mode"
                ));
            }
            if validated.is_empty() {
                return Err(
                    "helper reported success without validating the approved digest/target".into(),
                );
            }
        } else if refusal_codes.is_empty() {
            return Err("helper refused without any refusal code".into());
        }
    } else if verdict != "refused"
        && !["validated", "executed", "sandbox-executed"].contains(&verdict.as_str())
    {
        return Err(format!("unknown helper verdict {verdict}"));
    }
    if verdict == "refused" {
        // Refusal exit codes are the helper's business (gate
        // refusals exit 1); the verdict itself is the outcome.
        // But every refused event must carry its code, in
        // both bound and unbound forms: a codeless refusal
        // beside a coded one would silently drop a reason.
        if refused_events == 0 || refusal_codes.len() != refused_events {
            return Err("helper refused without a code for every refusal".into());
        }
    } else {
        if validated.len() > 1 {
            return Err("helper validated the plan more than once".into());
        }
        if exit_code != Some(0) {
            return Err(format!(
                "helper verdict {verdict} but exit code {exit_code:?}; outcome unknown"
            ));
        }
        if refused_events > 0 {
            return Err("helper reported success alongside refusal events".into());
        }
    }
    Ok(HelperOutcome {
        verdict,
        refusal_codes,
        events,
        exit_code,
    })
}

/// Where the helper binary lives when the caller does not say:
/// `$CRABBY_INSTALLER_HELPER`, else beside the current
/// executable (suite staging puts it there), else the policy
/// path the live image stages it at
/// ([`POLICY_HELPER_PATH`]). In pkexec mode the chosen file
/// is verified root-owned and not group/world-writable
/// before launch, env override included, so the override
/// cannot smuggle an unprivileged binary into polkit.
pub fn default_helper_path() -> PathBuf {
    if let Some(p) = std::env::var_os("CRABBY_INSTALLER_HELPER") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("crabby-installer-helper");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from(POLICY_HELPER_PATH)
}

/// Run one invocation end to end. Preflight refusals return
/// as `Err` with every refusal code, before anything spawns.
pub fn invoke(request: &HelperRequest, mut inv: HelperInvocation) -> Result<HelperOutcome, String> {
    // Deadline arithmetic must not overflow (Instant + a
    // hostile Duration::MAX panics), and a zero timeout
    // cannot cover a polkit prompt.
    if inv.timeout.is_zero() || inv.timeout > Duration::from_secs(3600) {
        return Err("helper timeout must be positive and at most 1h".into());
    }
    // argv is built from path display strings: a non-UTF-8
    // path would silently become a different (replacement-
    // char) path than the one verified.
    for (what, path) in [
        ("helper", Some(&inv.helper_path)),
        ("audit log", inv.audit_log.as_ref()),
        ("socket parent", inv.socket_parent.as_ref()),
    ] {
        if let Some(path) = path {
            if path.to_str().is_none() {
                return Err(format!("{what} path is not valid UTF-8; refusing"));
            }
        }
    }
    // Secret length floor before any polkit prompt, matching
    // the helper's own refusal.
    for (what, secret) in [
        ("user password", &inv.user_password),
        ("LUKS passphrase", &inv.secret),
    ] {
        if let Some(secret) = secret {
            if secret.char_len() < crate::helper::MIN_SECRET_CHARS {
                return Err(format!(
                    "{what} must be at least {} characters; refusing before launch",
                    crate::helper::MIN_SECRET_CHARS
                ));
            }
        }
    }
    if !inv.helper_path.has_root() {
        return Err(format!(
            "helper path {} is not absolute; refusing to let PATH choose a privileged binary",
            inv.helper_path.display()
        ));
    }
    if let Some(log) = &inv.audit_log {
        if !log.is_absolute() {
            return Err(format!(
                "audit log path {} is not absolute; refusing a cwd-relative privileged log",
                log.display()
            ));
        }
    }
    preflight_secrets(
        request,
        inv.mode,
        SecretPresence {
            user_password: inv.user_password.is_some(),
            luks_passphrase: inv.secret.is_some(),
        },
    )
    .map_err(|rs| {
        rs.iter()
            .map(|r| format!("[{}] {}", r.code, r.message))
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    #[cfg(target_os = "linux")]
    {
        // Pin the exact file pkexec will run: canonical path,
        // root-owned, not group/world-writable. Direct
        // (non-pkexec) launches keep dev/test behaviour.
        if inv.use_pkexec {
            inv.helper_path = unix::verify_privileged_binary(&inv.helper_path, "helper")?;
            unix::verify_privileged_binary(Path::new(PKEXEC_PATH), "pkexec")?;
        }
        unix::invoke(request, inv)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (request, inv);
        Err("helper invocation requires Linux Unix sockets and polkit".into())
    }
}

#[cfg(target_os = "linux")]
mod unix {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    const MAX_EVENT_BYTES: usize = 1_048_576;
    const MAX_STDERR_BYTES: usize = 64 * 1024;
    const O_CLOEXEC: i32 = 0o2000000;
    const O_NONBLOCK: i32 = 0o4000;

    extern "C" {
        #[link_name = "pipe2"]
        fn libc_pipe2(fds: *mut i32, flags: i32) -> i32;
        #[link_name = "dup2"]
        fn libc_dup2(old: i32, new: i32) -> i32;
        #[link_name = "close"]
        fn libc_close(fd: i32) -> i32;
        #[link_name = "fcntl"]
        fn libc_fcntl(fd: i32, cmd: i32, ...) -> i32;
        #[link_name = "poll"]
        fn libc_poll(fds: *mut PollFd, nfds: u64, timeout_ms: i32) -> i32;
        #[link_name = "geteuid"]
        fn libc_geteuid() -> u32;
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    /// Verify a binary pkexec will run as root: canonicalise
    /// it (the returned path is what gets executed, so a
    /// symlink swap after the check cannot redirect pkexec
    /// to a different name — the canonical target itself is
    /// checked), require a regular executable file owned by
    /// uid 0 and not group/world-writable.
    pub fn verify_privileged_binary(path: &Path, what: &str) -> Result<PathBuf, String> {
        let canonical =
            std::fs::canonicalize(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
        let meta = std::fs::metadata(&canonical)
            .map_err(|e| format!("{what} {}: {e}", canonical.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "{what} {} is not a regular file",
                canonical.display()
            ));
        }
        if meta.uid() != 0 {
            return Err(format!(
                "{what} {} is owned by uid {}, not root; refusing pkexec launch",
                canonical.display(),
                meta.uid()
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{what} {} is group/world-writable (mode {:o}); refusing pkexec launch",
                canonical.display(),
                meta.mode() & 0o7777
            ));
        }
        if meta.mode() & 0o111 == 0 {
            return Err(format!("{what} {} is not executable", canonical.display()));
        }
        // Ancestor directories too: a root-owned binary in a
        // user-writable directory can be renamed away and
        // replaced between this check and pkexec's exec.
        let mut ancestor = canonical.parent();
        while let Some(dir) = ancestor {
            let dir_meta =
                std::fs::metadata(dir).map_err(|e| format!("{what} {}: {e}", dir.display()))?;
            if dir_meta.uid() != 0 || dir_meta.mode() & 0o022 != 0 {
                return Err(format!(
                    "{what} directory {} is not root-owned and unwritable by others (uid {}, mode {:o}); refusing pkexec launch",
                    dir.display(),
                    dir_meta.uid(),
                    dir_meta.mode() & 0o7777
                ));
            }
            ancestor = dir.parent();
        }
        Ok(canonical)
    }

    struct PrivateDir(PathBuf);
    impl Drop for PrivateDir {
        fn drop(&mut self) {
            // Never recursive-delete through a swapped-in
            // symlink: only remove the socket entry we know
            // about and then the (verified plain) directory
            // itself. Anything else planted inside is left
            // for inspection rather than deleted blind.
            if let Ok(md) = std::fs::symlink_metadata(&self.0) {
                if md.is_dir() && !md.file_type().is_symlink() {
                    let _ = std::fs::remove_file(self.0.join("helper.sock"));
                    let _ = std::fs::remove_dir(&self.0);
                }
            }
        }
    }

    fn random_suffix() -> String {
        let mut buf = [0u8; 8];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf.iter().map(|b| format!("{b:02x}")).collect();
            }
        }
        // Fallback only if urandom is unavailable: pid + time
        // still feeds the create-exclusive retry below.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{:x}{:x}", std::process::id(), nanos)
    }

    /// Validate the socket parent and create the private
    /// 0700 directory inside it.
    ///
    /// The parent must be absolute, a plain directory (no
    /// symlink), and owned by our euid — except the shared
    /// `/tmp` fallback, which is root-owned and sticky
    /// (1777): there the create-exclusive 0700 directory with
    /// a random suffix is the protection, and the sticky bit
    /// stops other users deleting or renaming it. A
    /// group/world-writable parent without the sticky bit is
    /// always refused (someone else could plant/replace the
    /// directory). For the default-derived parent
    /// (`$XDG_RUNTIME_DIR`, normally 0700) the stricter
    /// `mode & 0o077 == 0` is required; an explicitly supplied
    /// parent (tests, already-private dirs — production never
    /// sets one) must at least be euid-owned and not
    /// world-writable, since the 0700 random child is what
    /// guards the socket itself. (Group-writable explicit
    /// parents are tolerated: a 0770 test/temp dir under a
    /// restrictive umask is not plantable by other users.)
    fn private_socket_dir(parent: &Path, strict_mode: bool) -> Result<PrivateDir, String> {
        if !parent.is_absolute() {
            return Err(format!(
                "socket parent {} is not absolute",
                parent.display()
            ));
        }
        let meta = std::fs::symlink_metadata(parent)
            .map_err(|e| format!("socket parent {}: {e}", parent.display()))?;
        if !meta.is_dir() {
            return Err(format!(
                "socket parent {} is not a plain directory",
                parent.display()
            ));
        }
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc_geteuid() };
        let mode = meta.mode();
        let sticky = mode & 0o1000 != 0;
        let shared_tmp = parent == Path::new("/tmp") && sticky;
        if meta.uid() != euid && !shared_tmp {
            return Err(format!(
                "socket parent {} is owned by uid {}, not our euid {euid}",
                parent.display(),
                meta.uid()
            ));
        }
        if mode & 0o002 != 0 && !sticky {
            return Err(format!(
                "socket parent {} is world-writable without the sticky bit (mode {:o})",
                parent.display(),
                mode & 0o7777
            ));
        }
        if strict_mode && !shared_tmp && mode & 0o077 != 0 {
            return Err(format!(
                "socket parent {} must be private (mode & 0o077 == 0, got {:o})",
                parent.display(),
                mode & 0o7777
            ));
        }
        for _ in 0..64 {
            let dir = parent.join(format!("crabby-helper-{}", random_suffix()));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(PrivateDir(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create {}: {e}", dir.display())),
            }
        }
        Err("could not create a private socket directory".into())
    }

    /// Secret pipe with single ownership: both ends are
    /// `OwnedFd`s from `pipe2(O_CLOEXEC)`, so each end is
    /// closed exactly once on every path (spawn failure
    /// included) by dropping its owner. The child dup2s the
    /// read end onto fd 3, which clears CLOEXEC on the
    /// target; if the read end already *is* fd 3, dup2 is a
    /// no-op, so CLOEXEC is cleared explicitly there.
    fn make_secret_pipe() -> Result<(OwnedFd, OwnedFd), String> {
        let mut fds = [0i32; 2];
        // SAFETY: pipe2 writes two fds into the array.
        let rc = unsafe { libc_pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
        if rc != 0 {
            return Err(format!(
                "pipe for secret fd: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: pipe2 just created both fds; each OwnedFd
        // takes sole ownership of one end.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    fn remaining(deadline: Instant) -> Duration {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    }

    fn deadline_passed(deadline: Instant) -> bool {
        Instant::now() >= deadline
    }

    /// Sanitised tail of the helper's stderr for error
    /// messages: printable ASCII only, bounded. The helper
    /// never logs secret material (contract), and this keeps
    /// control/escape sequences out of logs and the UI.
    fn stderr_tail(buf: &Arc<Mutex<Vec<u8>>>) -> String {
        let bytes = buf.lock().map(|b| b.clone()).unwrap_or_default();
        let tail = &bytes[bytes.len().saturating_sub(512)..];
        tail.iter()
            .map(|&b| {
                if b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect::<String>()
            .trim()
            .to_string()
    }

    fn with_stderr(message: String, buf: &Arc<Mutex<Vec<u8>>>) -> String {
        let tail = stderr_tail(buf);
        if tail.is_empty() {
            message
        } else {
            format!("{message} (helper stderr: {tail})")
        }
    }

    /// Kill (if still running) and reap the child. Called on
    /// every post-spawn path so no orphan helper keeps
    /// running and no zombie is left; the private socket
    /// directory is removed only after this returns.
    fn kill_and_reap(child: &mut Child) -> Option<i32> {
        match child.try_wait() {
            Ok(Some(status)) => status.code(),
            _ => {
                let _ = child.kill();
                child.wait().ok().and_then(|s| s.code())
            }
        }
    }

    pub fn invoke(
        request: &HelperRequest,
        mut inv: HelperInvocation,
    ) -> Result<HelperOutcome, String> {
        // Socket parent: explicit, else $XDG_RUNTIME_DIR when
        // it is a non-empty absolute path (per spec; a
        // relative value is ignored, never trusted), else
        // the system temp dir (/tmp sticky fallback).
        let (parent, strict_mode) = match &inv.socket_parent {
            Some(p) => (p.clone(), false),
            None => match std::env::var_os("XDG_RUNTIME_DIR") {
                Some(p) if !p.is_empty() && Path::new(&p).is_absolute() => (PathBuf::from(p), true),
                _ => (std::env::temp_dir(), true),
            },
        };
        let dir = private_socket_dir(&parent, strict_mode)?;
        let socket_path = dir.0.join("helper.sock");
        if socket_path.as_os_str().as_bytes().len() >= 100 {
            return Err(format!(
                "socket path {} too long for a Unix socket",
                socket_path.display()
            ));
        }
        // Take both secrets out of the invocation now: each
        // is dropped right after its pipe write, not held for
        // the whole exchange. User password -> fd 3, LUKS
        // passphrase -> fd 4 (plan_argv names the same fds).
        let argv = plan_argv(&inv, &socket_path);
        let mut secrets = InstallSecrets::new(inv.user_password.take(), inv.secret.take());
        let deadline = Instant::now() + inv.timeout;

        // One pipe per supplied secret: (target fd, read, write).
        let mut secret_pipes: Vec<(i32, OwnedFd, OwnedFd)> = Vec::new();
        if secrets.user_password.is_some() {
            let (read_end, write_end) = make_secret_pipe()?;
            secret_pipes.push((3, read_end, write_end));
        }
        if secrets.luks_passphrase.is_some() {
            let (read_end, write_end) = make_secret_pipe()?;
            secret_pipes.push((4, read_end, write_end));
        }
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            // Events arrive on the socket; stdout is nulled
            // so a chatty helper can never block on a full
            // stdout pipe nobody drains.
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // Minimal environment: nothing from the GUI
            // session (tokens, loader vars) reaches pkexec
            // or the helper. HOME is not needed by either.
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        if !secret_pipes.is_empty() {
            let fds: Vec<(i32, i32, i32)> = secret_pipes
                .iter()
                .map(|(target, read_end, write_end)| {
                    (*target, read_end.as_raw_fd(), write_end.as_raw_fd())
                })
                .collect();
            // SAFETY: pre_exec runs in the forked child before
            // exec; only async-signal-safe fd calls are made.
            // Each read end is first staged to a fresh fd >= 10
            // via F_DUPFD_CLOEXEC, so dup2 onto targets 3/4 can
            // never clobber the other secret's pipe (the read
            // ends may themselves be 3 and 4, in either order).
            // Originals and write ends then close, staged ends
            // dup2 onto their targets (clearing CLOEXEC) and
            // close, so EOF arrives when the parent closes its
            // write ends.
            unsafe {
                cmd.pre_exec(move || {
                    #[cfg(target_os = "macos")]
                    const F_DUPFD_CLOEXEC: i32 = 67;
                    #[cfg(not(target_os = "macos"))]
                    const F_DUPFD_CLOEXEC: i32 = 1030;
                    let mut staged: [(i32, i32); 2] = [(-1, -1), (-1, -1)];
                    for (i, (target, read_fd, _)) in fds.iter().enumerate() {
                        let fd = libc_fcntl(*read_fd, F_DUPFD_CLOEXEC, 10);
                        if fd < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        staged[i] = (*target, fd);
                    }
                    for (_, read_fd, write_fd) in &fds {
                        libc_close(*read_fd);
                        libc_close(*write_fd);
                    }
                    for (target, fd) in staged {
                        if fd < 0 {
                            continue;
                        }
                        if libc_dup2(fd, target) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        libc_close(fd);
                    }
                    Ok(())
                });
            }
        }
        // On spawn failure the OwnedFd pipe ends drop here:
        // exactly one close each, no leak, no double-close.
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("launch {}: {e}", argv.join(" ")))?;
        // Parent keeps only the write ends, keyed by target
        // fd; dropping the read ends is required for EOF.
        let secret_writes: Vec<(i32, std::fs::File)> = secret_pipes
            .into_iter()
            .map(|(target, read_end, write_end)| {
                drop(read_end);
                (target, std::fs::File::from(write_end))
            })
            .collect();

        // Drain stderr on a thread into a bounded tail
        // buffer so the helper can never block on a full
        // stderr pipe.
        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_thread = child.stderr.take().map(|mut stderr| {
            let buf = Arc::clone(&stderr_buf);
            std::thread::spawn(move || {
                let mut chunk = [0u8; 8192];
                loop {
                    match stderr.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut b) = buf.lock() {
                                b.extend_from_slice(&chunk[..n]);
                                if b.len() > MAX_STDERR_BYTES {
                                    let excess = b.len() - MAX_STDERR_BYTES;
                                    b.drain(..excess);
                                }
                            }
                        }
                    }
                }
            })
        });

        let result = exchange(
            &mut child,
            &socket_path,
            request,
            inv.use_pkexec,
            secret_writes,
            &mut secrets,
            deadline,
        );
        // Whatever happened, the secrets do not outlive the
        // exchange attempt.
        secrets.clear();
        drop(secrets);
        let exit_code = match &result {
            Ok(_) => {
                // Helper answered; reap within the same total
                // deadline. A helper that will not exit is
                // killed and its verdict is then judged with
                // the resulting exit code (success requires 0).
                let code;
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            code = status.code();
                            break;
                        }
                        Ok(None) => {
                            if deadline_passed(deadline) {
                                code = kill_and_reap(&mut child);
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
                            code = kill_and_reap(&mut child);
                            break;
                        }
                    }
                }
                code
            }
            Err(_) => kill_and_reap(&mut child),
        };
        // Give the stderr drain a brief moment to observe EOF
        // after reap; never block on a grandchild holding the
        // pipe open.
        if let Some(handle) = stderr_thread {
            for _ in 0..20 {
                if handle.is_finished() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
        // PrivateDir cleanup happens after reap (drop order:
        // explicit here, once the child is gone).
        drop(dir);
        let text = result.map_err(|e| with_stderr(e, &stderr_buf))?;
        let events = parse_events(&text).map_err(|e| with_stderr(e, &stderr_buf))?;
        outcome_from_events_bound(
            events,
            exit_code,
            inv.mode,
            &request.approved_digest,
            &request.typed_device,
        )
        .map_err(|e| with_stderr(e, &stderr_buf))
    }

    /// Connect, authenticate the peer, send request + secrets,
    /// read the event stream. Returns the raw event text;
    /// reaping and verdict binding are the caller's job. On
    /// error the socket is dropped (closed) here and the
    /// caller kills/reaps the child.
    fn exchange(
        child: &mut Child,
        socket_path: &Path,
        request: &HelperRequest,
        use_pkexec: bool,
        secret_writes: Vec<(i32, std::fs::File)>,
        secrets: &mut InstallSecrets,
        deadline: Instant,
    ) -> Result<String, String> {
        // Wait for the helper to bind its socket (pkexec may
        // sit on an auth prompt first; the deadline covers it).
        let mut stream = loop {
            match UnixStream::connect(socket_path) {
                Ok(s) => break s,
                Err(_) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        return Err(format!("helper exited ({status}) before accepting"));
                    }
                    if deadline_passed(deadline) {
                        return Err("timed out waiting for helper socket".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        // Peer authentication before a single request byte:
        // under pkexec the helper runs as root; direct mode
        // must be our own euid. Anything else squatting on
        // the socket gets nothing.
        let expected_uid = if use_pkexec {
            0
        } else {
            // SAFETY: geteuid has no preconditions.
            unsafe { libc_geteuid() }
        };
        let peer_uid = peer_uid(&stream)?;
        if peer_uid != expected_uid {
            return Err(format!(
                "socket peer uid {peer_uid} is not the expected helper uid {expected_uid}; refusing to send request"
            ));
        }
        // Request write, bounded by the total deadline. EPIPE
        // means the helper refused early and closed: proceed
        // to read its events rather than failing blind.
        let request_text = render_request(request);
        // Chunked with the timeout recomputed per chunk: a
        // peer dribbling reads must not stretch one
        // SO_SNDTIMEO into an unbounded total write.
        let write_result = (|| -> std::io::Result<()> {
            let bytes = request_text.as_bytes();
            let mut written = 0usize;
            while written < bytes.len() {
                if deadline_passed(deadline) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out sending request to helper",
                    ));
                }
                stream.set_write_timeout(Some(remaining(deadline)))?;
                match stream.write(&bytes[written..]) {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "request socket write returned zero",
                        ));
                    }
                    Ok(n) => written += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })();
        match write_result {
            Ok(()) => match stream.shutdown(std::net::Shutdown::Write) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(e) => return Err(format!("close request side: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => return Err(format!("send request to helper: {e}")),
        }
        // Secrets next, mirroring the helper's read order
        // (user password fd, then LUKS passphrase fd). Each
        // is taken, written, cleared and dropped immediately;
        // the write-end File drops (single close) for EOF.
        // EPIPE (helper already refused/exited) proceeds to
        // events rather than failing blind.
        let mut writes = secret_writes.into_iter();
        for (label, slot) in [
            ("user password", &mut secrets.user_password),
            ("LUKS passphrase", &mut secrets.luks_passphrase),
        ] {
            if let Some(mut secret_value) = slot.take() {
                let (_, write_end) = writes
                    .next()
                    .ok_or_else(|| format!("{label} pipe missing"))?;
                let result = write_secret(&write_end, &secret_value, deadline);
                drop(write_end);
                secret_value.clear();
                drop(secret_value);
                match result {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                    Err(e) => return Err(format!("write {label} to helper: {e}")),
                }
            }
        }
        drop(writes);
        // Read events to EOF, recomputing the remaining
        // deadline before every read so the total bound
        // holds however the helper dribbles bytes.
        let mut text = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if deadline_passed(deadline) {
                return Err("timed out reading helper events".into());
            }
            stream
                .set_read_timeout(Some(remaining(deadline)))
                .map_err(|e| format!("socket timeout: {e}"))?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    text.extend_from_slice(&chunk[..n]);
                    if text.len() > MAX_EVENT_BYTES {
                        return Err("helper event stream exceeds bound".into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read helper events: {e}")),
            }
        }
        String::from_utf8(text).map_err(|_| "helper event stream is not valid UTF-8".into())
    }

    /// SO_PEERCRED uid of the connected peer (Linux/Android;
    /// fail closed elsewhere, mirroring the helper).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_uid(stream: &UnixStream) -> Result<u32, String> {
        #[repr(C)]
        #[derive(Default)]
        struct UCred {
            pid: i32,
            uid: u32,
            gid: u32,
        }
        extern "C" {
            fn getsockopt(
                fd: i32,
                level: i32,
                optname: i32,
                optval: *mut std::ffi::c_void,
                optlen: *mut u32,
            ) -> i32;
        }
        const SOL_SOCKET: i32 = 1;
        const SO_PEERCRED: i32 = 17;
        let mut cred = UCred::default();
        let mut len = std::mem::size_of::<UCred>() as u32;
        // SAFETY: cred/len are valid out-params; the fd is
        // the connected stream's own descriptor.
        let rc = unsafe {
            getsockopt(
                stream.as_raw_fd(),
                SOL_SOCKET,
                SO_PEERCRED,
                &mut cred as *mut UCred as *mut std::ffi::c_void,
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<UCred>() {
            return Err(format!(
                "reading peer credentials: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(cred.uid)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn peer_uid(_stream: &UnixStream) -> Result<u32, String> {
        Err("peer credentials (SO_PEERCRED) unavailable on this platform; refusing".into())
    }

    /// Write the secret + newline to the pipe, bounded by
    /// the deadline via poll on a non-blocking write end.
    /// The write copy is zeroed (and black-boxed so the
    /// zeroing is not optimised away) on every path.
    fn write_secret(
        write_end: &std::fs::File,
        secret: &Secret,
        deadline: Instant,
    ) -> std::io::Result<()> {
        let fd = write_end.as_raw_fd();
        // SAFETY: fcntl F_GETFL/F_SETFL on our own pipe fd.
        // O_NONBLOCK is per open-file-description, so the
        // child's read end is unaffected.
        unsafe {
            let flags = libc_fcntl(fd, 3); // F_GETFL
            if flags >= 0 {
                libc_fcntl(fd, 4, flags | O_NONBLOCK); // F_SETFL
            }
        }
        let mut bytes = secret.expose().to_vec();
        bytes.push(b'\n');
        let mut written = 0usize;
        let mut result = Ok(());
        while written < bytes.len() {
            if deadline_passed(deadline) {
                result = Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out writing secret to helper",
                ));
                break;
            }
            let mut pfd = PollFd {
                fd,
                events: 0x4, // POLLOUT
                revents: 0,
            };
            let timeout_ms = remaining(deadline).as_millis().min(i32::MAX as u128) as i32;
            // SAFETY: pfd is a valid pollfd for our pipe fd.
            let rc = unsafe { libc_poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                result = Err(e);
                break;
            }
            if rc == 0 {
                result = Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out writing secret to helper",
                ));
                break;
            }
            match (&*write_end).write(&bytes[written..]) {
                Ok(0) => {
                    result = Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "secret pipe write returned zero",
                    ));
                    break;
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        for b in &mut bytes {
            *b = 0;
        }
        std::hint::black_box(&bytes);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::build_manifest;
    use crate::model::InstallerState;

    fn request(encrypt: bool) -> HelperRequest {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        state.encrypt_root = encrypt;
        let m = build_manifest(&state).unwrap();
        HelperRequest {
            typed_device: m.disk_device.clone(),
            approved_digest: m.digest_hex.clone(),
            manifest_text: m.render_text(),
        }
    }

    #[test]
    fn preflight_refuses_before_any_prompt() {
        let presence = |user: bool, luks: bool| SecretPresence {
            user_password: user,
            luks_passphrase: luks,
        };
        // Plain execute: user password required, LUKS forbidden.
        assert!(
            preflight_secrets(&request(false), HelperMode::Execute, presence(true, false)).is_ok()
        );
        let rs = preflight_secrets(&request(false), HelperMode::Execute, presence(false, false))
            .unwrap_err();
        assert!(
            rs.iter().any(|r| r.code == "user-password-missing"),
            "{rs:?}"
        );
        let rs = preflight_secrets(&request(false), HelperMode::Execute, presence(true, true))
            .unwrap_err();
        assert!(
            rs.iter().any(|r| r.code == "luks-passphrase-unexpected"),
            "{rs:?}"
        );
        // LUKS execute: both required.
        assert!(
            preflight_secrets(&request(true), HelperMode::Execute, presence(true, true)).is_ok()
        );
        let rs = preflight_secrets(&request(true), HelperMode::Execute, presence(true, false))
            .unwrap_err();
        assert!(
            rs.iter().any(|r| r.code == "luks-passphrase-missing"),
            "{rs:?}"
        );
        // Validation: neither secret, ever.
        assert!(
            preflight_secrets(&request(true), HelperMode::Validate, presence(false, false)).is_ok()
        );
        let rs = preflight_secrets(&request(false), HelperMode::Validate, presence(true, false))
            .unwrap_err();
        assert!(
            rs.iter().any(|r| r.code == "user-password-unexpected"),
            "{rs:?}"
        );
        // Wrong typed device: binding refusal, no spawn.
        let mut bad = request(false);
        bad.typed_device = "/dev/sdz".into();
        let rs = preflight_secrets(&bad, HelperMode::Validate, presence(false, false)).unwrap_err();
        assert!(rs.iter().any(|r| r.code.contains("typed")), "{rs:?}");
    }

    #[test]
    fn plan_argv_never_carries_secret_material() {
        let mut inv = HelperInvocation::new(HelperMode::Execute, PathBuf::from(POLICY_HELPER_PATH));
        inv.audit_log = Some(PathBuf::from("/var/log/crabby-helper.log"));
        inv.user_password = Some(Secret::from_bytes(b"user-hunter2".to_vec()).unwrap());
        inv.secret = Some(Secret::from_bytes(b"luks-hunter2".to_vec()).unwrap());
        let argv = plan_argv(
            &inv,
            Path::new("/run/user/1000/crabby-helper-1-0/helper.sock"),
        );
        assert_eq!(
            argv,
            vec![
                "/usr/bin/pkexec",
                "/usr/local/bin/crabby-installer-helper",
                "--execute",
                "--socket",
                "/run/user/1000/crabby-helper-1-0/helper.sock",
                "--audit-log",
                "/var/log/crabby-helper.log",
                "--user-password-fd",
                "3",
                "--luks-passphrase-fd",
                "4",
            ]
        );
        assert!(!argv.join(" ").contains("hunter2"));
        inv.use_pkexec = false;
        inv.user_password = None;
        inv.secret = None;
        let argv = plan_argv(&inv, Path::new("/tmp/x/helper.sock"));
        assert_eq!(argv[0], "/usr/local/bin/crabby-installer-helper");
        assert!(!argv
            .iter()
            .any(|a| a.contains("password-fd") || a.contains("passphrase-fd")));
    }

    #[test]
    fn event_stream_parses_strictly_and_yields_verdict() {
        let text = "event=request_received\nevent=refused code=target-unprobed\nevent=finished verdict=refused\n";
        let outcome = outcome_from_events(parse_events(text).unwrap(), Some(1)).unwrap();
        assert!(outcome.refused());
        assert_eq!(outcome.refusal_codes, vec!["target-unprobed"]);
        assert_eq!(outcome.exit_code, Some(1));
        // Forged/malformed lines refuse, missing verdict refuses.
        assert!(parse_events("hello\n").is_err());
        assert!(parse_events("event=refused code=a b\n").is_err());
        assert!(parse_events("event=Refused\n").is_err());
        assert!(
            outcome_from_events(parse_events("event=request_received\n").unwrap(), None).is_err()
        );
    }

    #[test]
    fn event_values_restricted_and_errors_do_not_echo() {
        // Legit alphabet: device path, digest, percent, code.
        assert!(parse_events(
            "event=validated digest=abc123 target=/dev/nvme0n1\nevent=job_done job=mount percent=40\n"
        )
        .is_ok());
        for bad in [
            "event=refused code=a;b\n",
            "event=refused code=a|b\n",
            "event=refused code=$(id)\n",
            "event=refused code=a'b\n",
            "event=refused code=\n",
            "event=refused code=a code=b\n",
        ] {
            let err = parse_events(bad).unwrap_err();
            assert!(!err.contains("code="), "error echoes raw line: {err}");
            assert!(!err.contains("$(id)"), "error echoes raw line: {err}");
        }
    }

    #[test]
    fn verdict_binding_mode_digest_target_exit() {
        let req = request(false);
        let digest = &req.approved_digest;
        let device = &req.typed_device;
        let bound = |text: &str, exit: Option<i32>, mode: HelperMode| {
            outcome_from_events_bound(parse_events(text).unwrap(), exit, mode, digest, device)
        };
        // Validate success with matching validated event.
        let ok = format!(
            "event=validated digest={digest} target={device}\nevent=finished verdict=validated\n"
        );
        assert!(bound(&ok, Some(0), HelperMode::Validate).is_ok());
        // Same stream is not an execute success.
        assert!(bound(&ok, Some(0), HelperMode::Execute).is_err());
        // Execute success verdicts, bound to digest/target.
        for verdict in ["executed", "sandbox-executed"] {
            let text = format!(
                "event=validated digest={digest} target={device}\nevent=finished verdict={verdict}\n"
            );
            assert!(
                bound(&text, Some(0), HelperMode::Execute).is_ok(),
                "{verdict}"
            );
            // Success requires exit 0.
            assert!(bound(&text, Some(1), HelperMode::Execute).is_err());
            assert!(bound(&text, None, HelperMode::Execute).is_err());
        }
        // Success without a validated event refuses.
        assert!(bound(
            "event=finished verdict=validated\n",
            Some(0),
            HelperMode::Validate
        )
        .is_err());
        // Validated a different digest/target refuses, even
        // under a refused verdict.
        let wrong = format!(
            "event=validated digest={} target={device}\nevent=finished verdict=validated\n",
            "a".repeat(64)
        );
        assert!(bound(&wrong, Some(0), HelperMode::Validate).is_err());
        let wrong_target = format!(
            "event=validated digest={digest} target=/dev/sdz\nevent=refused code=qemu-gate\nevent=finished verdict=refused\n"
        );
        assert!(bound(&wrong_target, Some(1), HelperMode::Execute).is_err());
        // Gate refusal after validating our plan is honest.
        let refused = format!(
            "event=validated digest={digest} target={device}\nevent=refused code=qemu-gate\nevent=finished verdict=refused\n"
        );
        let outcome = bound(&refused, Some(1), HelperMode::Execute).unwrap();
        assert!(outcome.refused());
        // Refused without codes, unknown verdict, events
        // after finished, and double verdicts all refuse.
        assert!(bound(
            "event=finished verdict=refused\n",
            Some(1),
            HelperMode::Execute
        )
        .is_err());
        assert!(bound(
            "event=finished verdict=banana\n",
            Some(0),
            HelperMode::Validate
        )
        .is_err());
        let trailing = format!("{ok}event=job_started job=mount\n");
        assert!(bound(&trailing, Some(0), HelperMode::Validate).is_err());
        let double = format!("{ok}event=finished verdict=validated\n");
        assert!(bound(&double, Some(0), HelperMode::Validate).is_err());
        // Success alongside refusal codes refuses.
        let mixed = format!(
            "event=validated digest={digest} target={device}\nevent=refused code=qemu-gate\nevent=finished verdict=validated\n"
        );
        assert!(bound(&mixed, Some(0), HelperMode::Validate).is_err());
    }

    #[test]
    fn relative_helper_path_refused() {
        let inv = HelperInvocation::new(
            HelperMode::Validate,
            PathBuf::from("crabby-installer-helper"),
        );
        let err = invoke(&request(false), inv).unwrap_err();
        assert!(err.contains("not absolute"), "{err}");
    }

    #[test]
    fn relative_audit_log_refused() {
        let mut inv =
            HelperInvocation::new(HelperMode::Validate, PathBuf::from(POLICY_HELPER_PATH));
        inv.audit_log = Some(PathBuf::from("helper.log"));
        let err = invoke(&request(false), inv).unwrap_err();
        assert!(err.contains("audit log"), "{err}");
    }

    #[cfg(target_os = "linux")]
    mod unix_tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn temp_parent(tag: &str, mode: u32) -> PathBuf {
            let dir = std::env::temp_dir()
                .join(format!("crabby-client-unit-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            dir
        }

        fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn direct_inv(helper: PathBuf, parent: &Path) -> HelperInvocation {
            let mut inv = HelperInvocation::new(HelperMode::Validate, helper);
            inv.use_pkexec = false;
            inv.socket_parent = Some(parent.to_path_buf());
            inv.timeout = Duration::from_secs(10);
            inv
        }

        #[test]
        fn pkexec_mode_refuses_writable_helper() {
            // Group/world-writable helper must never reach
            // pkexec, env-override style paths included.
            let dir = temp_parent("writable-helper", 0o700);
            let helper = write_script(&dir, "helper", "#!/bin/sh\nexit 0\n");
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o777)).unwrap();
            let mut inv = HelperInvocation::new(HelperMode::Validate, helper);
            inv.socket_parent = Some(dir.clone());
            let err = invoke(&request(false), inv).unwrap_err();
            assert!(err.contains("writable"), "{err}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn socket_parent_must_be_absolute_and_not_writable() {
            let dir = temp_parent("parent", 0o700);
            let helper = write_script(&dir, "helper", "#!/bin/sh\nexit 0\n");
            let mut inv = direct_inv(helper.clone(), Path::new("relative/parent"));
            inv.timeout = Duration::from_secs(2);
            let err = invoke(&request(false), inv).unwrap_err();
            assert!(err.contains("not absolute"), "{err}");

            let open = temp_parent("parent-open", 0o777);
            let inv = direct_inv(helper, &open);
            let err = invoke(&request(false), inv).unwrap_err();
            assert!(err.contains("writable"), "{err}");
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&open);
        }

        #[test]
        fn hung_helper_is_killed_reaped_and_dir_cleaned() {
            if !Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = temp_parent("hung", 0o700);
            let pid_file = dir.join("pid");
            let script = format!(
                "#!/usr/bin/python3\nimport os, time\nopen({pid:?}, 'w').write(str(os.getpid()))\ntime.sleep(30)\n",
                pid = pid_file.display().to_string()
            );
            let helper = write_script(&dir, "helper", &script);
            let mut inv = direct_inv(helper, &dir);
            inv.timeout = Duration::from_millis(400);
            let err = invoke(&request(false), inv).unwrap_err();
            assert!(err.contains("timed out"), "{err}");
            let pid: i32 = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            // Reaped: no live process, no zombie entry.
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "helper {pid} still exists after timeout"
            );
            // Only our own files remain; private dir removed.
            let names: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                !names.iter().any(|n| n.starts_with("crabby-helper-")),
                "{names:?}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn early_refusal_and_stderr_flood_still_yield_verdict() {
            if !Path::new("/usr/bin/python3").exists() {
                return;
            }
            let dir = temp_parent("flood", 0o700);
            let req = request(true);
            // Fake helper: accept, flood stderr well past a
            // pipe buffer, refuse without reading the secret
            // (client secret write hits EPIPE or the buffer;
            // either way the verdict must surface).
            let script = format!(
                "#!/usr/bin/python3\n\
                 import socket, sys\n\
                 path = sys.argv[sys.argv.index('--socket') + 1]\n\
                 srv = socket.socket(socket.AF_UNIX)\n\
                 srv.bind(path)\n\
                 srv.listen(1)\n\
                 conn, _ = srv.accept()\n\
                 conn.recv(65536)\n\
                 sys.stderr.write('x' * 200000)\n\
                 sys.stderr.flush()\n\
                 conn.sendall(b'event=request_received\\n"
            ) + &format!(
                "event=validated digest={} target={}\\n",
                req.approved_digest, req.typed_device
            ) + "event=refused code=qemu-gate\\n\
                 event=finished verdict=refused\\n')\n\
                 conn.close()\n";
            let helper = write_script(&dir, "helper", &script);
            let mut inv = direct_inv(helper, &dir);
            inv.mode = HelperMode::Execute;
            inv.user_password = Some(Secret::from_bytes(b"user correct horse".to_vec()).unwrap());
            inv.secret = Some(Secret::from_bytes(b"correct horse battery".to_vec()).unwrap());
            let outcome = invoke(&req, inv).unwrap();
            assert!(outcome.refused(), "{outcome:?}");
            assert_eq!(outcome.refusal_codes, vec!["qemu-gate"]);
            assert!(!format!("{outcome:?}").contains("correct horse"));
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn helper_exiting_before_socket_errors_with_stderr_tail() {
            let dir = temp_parent("early-exit", 0o700);
            let helper = write_script(
                &dir,
                "helper",
                "#!/bin/sh\necho 'boom detail' >&2\nexit 3\n",
            );
            let inv = direct_inv(helper, &dir);
            let err = invoke(&request(false), inv).unwrap_err();
            assert!(err.contains("before accepting"), "{err}");
            assert!(err.contains("boom detail"), "{err}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn hostile_event_shapes_and_invocation_bounds_refuse() {
        // Duplicate verdict field in a constructed event
        // (parse_events would refuse it; outcome must too).
        let events = vec![HelperEvent {
            kind: "finished".into(),
            fields: vec![
                ("verdict".into(), "validated".into()),
                ("verdict".into(), "refused".into()),
            ],
        }];
        assert!(outcome_from_events(events, Some(0)).is_err());
        // Codeless refusal beside a coded one, refused verdict.
        let text = "event=refused code=qemu-gate\nevent=refused\nevent=finished verdict=refused\n";
        assert!(outcome_from_events(parse_events(text).unwrap(), Some(1)).is_err());
        // Oversized line / field counts.
        assert!(parse_events(&format!("event=x {}\n", "k=v ".repeat(40))).is_err());
        assert!(parse_events(&format!("event=x k={}\n", "v".repeat(600))).is_err());
        // Hostile timeout must refuse, not panic on Instant + MAX.
        let mut inv =
            HelperInvocation::new(HelperMode::Validate, PathBuf::from(POLICY_HELPER_PATH));
        inv.timeout = Duration::MAX;
        assert!(invoke(&request(false), inv).is_err());
        // Short secret refuses before launch.
        let mut inv = HelperInvocation::new(HelperMode::Execute, PathBuf::from(POLICY_HELPER_PATH));
        inv.user_password = Some(Secret::from_bytes(b"short".to_vec()).unwrap());
        let err = invoke(&request(false), inv).unwrap_err();
        assert!(err.contains("at least"), "{err}");
    }

    #[test]
    fn codeless_refusal_beside_success_refuses() {
        // event=refused with no code= still contradicts a
        // success verdict; counting only coded refusals let
        // this through as validated.
        let req = request(false);
        let text = format!(
            "event=validated digest={} target={}\nevent=refused\nevent=finished verdict=validated\n",
            req.approved_digest, req.typed_device
        );
        assert!(outcome_from_events(parse_events(&text).unwrap(), Some(0)).is_err());
        assert!(outcome_from_events_bound(
            parse_events(&text).unwrap(),
            Some(0),
            HelperMode::Validate,
            &req.approved_digest,
            &req.typed_device
        )
        .is_err());
    }
}
