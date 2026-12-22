//! Guarded SPICE client spawn for a VM's unix-socket display.
//!
//! Registered VM specs carry a `spice_socket` path; QEMU creates
//! that socket when the VM starts. This module plans and spawns
//! a SPICE client (`remote-viewer` from virt-viewer, or `spicy`
//! from spice-gtk) against it as `spice+unix://<socket path>`.
//!
//! Access control is the unix socket's filesystem permissions:
//! there is deliberately no ticket/password anywhere in the
//! plan or argv (a ticket in argv would be visible in `ps`).
//! Whoever can open the socket can see and drive the guest
//! display, so the socket directory's permissions are the
//! security boundary.
//!
//! Honest limits: the argv shapes here are fixture-proven only
//! (fake client scripts in tests). No live SPICE client or QEMU
//! session has been verified against this code. Clipboard,
//! drag-and-drop, and dynamic resolution additionally need the
//! SPICE guest tools (vdagent) running inside the guest; this
//! module neither installs nor probes for them.

use std::path::{Path, PathBuf};

/// Longest usable unix socket path: `sun_path` is 108 bytes
/// including the terminating NUL, so 107 usable bytes.
const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Session variables the client legitimately needs to reach the
/// display. Everything else is cleared at spawn, so `LD_*` /
/// `DYLD_*` loader injection and unrelated secrets in the parent
/// environment never reach the client.
const CLIENT_ENV_PASSTHROUGH: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XAUTHORITY",
    "HOME",
    "PATH",
    "DBUS_SESSION_BUS_ADDRESS",
    "LANG",
    "LC_ALL",
];

const CLIENT_CAPTURE_CAP: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpiceClientKind {
    RemoteViewer,
    Spicy,
}

impl SpiceClientKind {
    pub fn label(self) -> &'static str {
        match self {
            SpiceClientKind::RemoteViewer => "remote-viewer",
            SpiceClientKind::Spicy => "spicy",
        }
    }

    pub fn binary_name(self) -> &'static str {
        self.label()
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "remote-viewer" => Some(SpiceClientKind::RemoteViewer),
            "spicy" => Some(SpiceClientKind::Spicy),
            _ => None,
        }
    }

    /// The single URI argument this client takes: remote-viewer
    /// takes the URI positionally, spicy takes `--uri=<uri>`.
    fn uri_arg(self, uri: &str) -> String {
        match self {
            SpiceClientKind::RemoteViewer => uri.to_string(),
            SpiceClientKind::Spicy => format!("--uri={uri}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpiceClientPlan {
    pub kind: SpiceClientKind,
    pub socket_path: PathBuf,
    /// `[resolved absolute binary, uri arg]`.
    pub argv: Vec<String>,
    /// `spice+unix://<socket path>`.
    pub uri: String,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpiceSocketProbe {
    /// Nothing exists at the path (QEMU has not created it, or
    /// the VM is not running).
    Absent,
    /// A non-symlink socket file exists at the path.
    Present,
    /// Something exists but must not be used as a SPICE socket,
    /// or the path could not be inspected. Carries the reason.
    Refused(String),
}

/// Inspect the socket path without connecting: `Absent` when
/// nothing is there, `Present` for a non-symlink socket file,
/// `Refused` (with reason) for a symlink, a non-socket, or any
/// other inspection error. Never opens or connects to the
/// socket, so probing cannot disturb a running VM.
pub fn probe_spice_socket(socket: &Path) -> SpiceSocketProbe {
    let shown = socket.display();
    match std::fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_symlink() => SpiceSocketProbe::Refused(format!(
            "spice socket {shown} is a symlink; refusing to use it"
        )),
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if meta.file_type().is_socket() {
                    SpiceSocketProbe::Present
                } else {
                    SpiceSocketProbe::Refused(format!(
                        "spice socket {shown} exists and is not a socket"
                    ))
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                SpiceSocketProbe::Refused(format!(
                    "spice socket {shown} exists, but unix sockets cannot be verified on this platform"
                ))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SpiceSocketProbe::Absent,
        Err(e) => SpiceSocketProbe::Refused(format!("cannot inspect spice socket {shown}: {e}")),
    }
}

/// True for a regular, non-symlink file with an execute bit
/// (on non-unix, a regular non-symlink file).
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Shared socket-path validator for plan and spawn: the path
/// rides inside `spice+unix://<path>`, so URI metacharacters
/// (`# ? % @` and friends) would let the client parse a
/// different authority/query/fragment than the socket named.
/// Absolute, UTF-8, at most 107 bytes, names a file, and free
/// of comma/whitespace/control/URI-metacharacters.
fn validate_spice_socket_path(socket: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let shown = socket.display().to_string();
    if !socket.is_absolute() {
        errors.push(format!("spice socket {shown} is not absolute"));
    }
    if socket.to_str().is_none() {
        errors.push("spice socket path must be valid UTF-8".into());
    }
    if shown.len() > MAX_SOCKET_PATH_BYTES {
        errors.push(format!(
            "spice socket {shown} is {} bytes, over the {MAX_SOCKET_PATH_BYTES}-byte \
             unix socket path limit",
            shown.len()
        ));
    }
    // Spelling must be canonical: `//host/...` would make the
    // URI authority a host, and `.`/`..`/empty components let
    // the client resolve a different socket than the one named.
    if shown.starts_with("//")
        || shown.contains("//")
        || shown.split('/').any(|part| part == "." || part == "..")
    {
        errors.push(format!(
            "spice socket {shown} is not a canonical absolute path \
             (empty, '.' or '..' components)"
        ));
    }
    if socket.file_name().is_none() {
        errors.push(format!("spice socket {shown} names no file"));
    }
    if shown.contains(',') {
        errors.push(format!(
            "spice socket {shown} contains a comma, which option parsing would split on"
        ));
    }
    if shown
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || crate::textfmt::is_format_char(c))
    {
        errors.push(
            "spice socket path contains whitespace or control characters (the URI must \
             stay unambiguous)"
                .into(),
        );
    }
    if let Some(meta) = shown.chars().find(|c| {
        matches!(
            c,
            '#' | '?'
                | '%'
                | '@'
                | '&'
                | ';'
                | '='
                | '+'
                | '\\'
                | '<'
                | '>'
                | '"'
                | '\''
                | '`'
                | '^'
                | '|'
                | '{'
                | '}'
                | '['
                | ']'
        )
    }) {
        errors.push(format!(
            "spice socket {shown} contains URI metacharacter {meta:?}; \
             refusing a path the client would parse as a different URI"
        ));
    }
    errors
}

/// Plan a SPICE client spawn, spawning nothing. All problems
/// are collected and returned together.
///
/// The socket path must be absolute, free of commas, whitespace,
/// and control characters (the URI and any printed steps must
/// stay unambiguous), and at most 107 bytes (`sun_path`). If
/// something already exists there it must be a real socket: a
/// symlink or non-socket is an error. An absent socket is only
/// a warning — QEMU creates it at VM start, so planning before
/// starting the VM is legitimate; the client will fail until
/// the socket exists. A missing parent directory likewise
/// warns rather than errors.
///
/// The client binary is pinned by basename: an explicit
/// `client_bin` override must be absolute, an executable
/// regular non-symlink file, and named exactly
/// `kind.binary_name()`, so a plan can never be pointed at an
/// arbitrary executable. Without an override, the binary is
/// resolved by name in `path_dirs` (absolute dirs only, so the
/// planned argv[0] is always absolute).
pub fn plan_spice_client(
    socket: &Path,
    kind: SpiceClientKind,
    client_bin: Option<&Path>,
    path_dirs: &[PathBuf],
) -> Result<SpiceClientPlan, Vec<String>> {
    let mut errors = validate_spice_socket_path(socket);
    let mut warnings = Vec::new();
    let shown = socket.display().to_string();

    match probe_spice_socket(socket) {
        SpiceSocketProbe::Present => {}
        SpiceSocketProbe::Absent => warnings.push(format!(
            "spice socket {shown} does not exist yet; QEMU creates it at VM start and \
             the client will fail until then"
        )),
        SpiceSocketProbe::Refused(reason) => errors.push(reason),
    }
    if let Some(parent) = socket.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.is_dir() {
            warnings.push(format!(
                "spice socket parent directory {} does not exist",
                parent.display()
            ));
        }
    }

    let binary = match client_bin {
        Some(override_bin) => {
            let mut ok = true;
            if !override_bin.is_absolute() {
                errors.push(format!(
                    "client binary {} is not absolute",
                    override_bin.display()
                ));
                ok = false;
            }
            if override_bin
                .file_name()
                .is_none_or(|n| n != kind.binary_name())
            {
                errors.push(format!(
                    "client binary {} must be named exactly {} for this client kind; \
                     refusing an arbitrary executable",
                    override_bin.display(),
                    kind.binary_name()
                ));
                ok = false;
            }
            if !is_executable_file(override_bin) {
                errors.push(format!(
                    "client binary {} is not an executable regular non-symlink file",
                    override_bin.display()
                ));
                ok = false;
            }
            ok.then(|| override_bin.to_path_buf())
        }
        None => {
            let found = path_dirs
                .iter()
                .filter(|dir| dir.is_absolute())
                .map(|dir| dir.join(kind.binary_name()))
                .find(|candidate| is_executable_file(candidate));
            if found.is_none() {
                errors.push(format!(
                    "client binary {} not found executable on the probed PATH dirs",
                    kind.binary_name()
                ));
            }
            found
        }
    };

    if !errors.is_empty() {
        return Err(errors);
    }
    let binary = binary.expect("binary resolved when no errors");
    let uri = format!("spice+unix://{}", socket.display());
    Ok(SpiceClientPlan {
        kind,
        socket_path: socket.to_path_buf(),
        argv: vec![binary.display().to_string(), kind.uri_arg(&uri)],
        uri,
        warnings,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpiceClientOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Spawn the client from a plan. The plan shape is re-validated
/// (fields are pub, so a hand-built plan must not smuggle extra
/// arguments or an arbitrary binary past the planner): argv is
/// exactly `[absolute executable named for the kind, the URI
/// argument for the kind]`, and the URI matches the socket
/// path. The socket must currently probe `Present` — spawning
/// against an absent socket is a guaranteed failure, so it is
/// refused honestly instead. The environment is cleared except
/// for the display/session allowlist. Output is captured up to
/// 64 KiB per stream with truncation flagged; on timeout the
/// direct child is killed.
pub fn spawn_spice_client(
    plan: &SpiceClientPlan,
    timeout: std::time::Duration,
) -> Result<SpiceClientOutcome, Vec<String>> {
    // Deadline first, checked and capped: an overflowing
    // timeout must refuse before spawning, not panic after.
    const MAX_CLIENT_TIMEOUT: std::time::Duration =
        std::time::Duration::from_secs(7 * 24 * 60 * 60);
    if timeout > MAX_CLIENT_TIMEOUT {
        return Err(vec![format!(
            "spice client timeout {timeout:?} exceeds the {MAX_CLIENT_TIMEOUT:?} cap"
        )]);
    }
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            vec![format!(
                "spice client timeout {timeout:?} overflows the clock"
            )]
        })?;
    // Revalidate the socket path shape at spawn (plan fields are
    // pub and may be hand-built): absolute, length, URI
    // metacharacters — the same validator the planner uses.
    let path_errors = validate_spice_socket_path(&plan.socket_path);
    if !path_errors.is_empty() {
        return Err(path_errors);
    }
    // Parent must be a plain directory path (no symlinked
    // component redirecting to a different socket) and not
    // group/world accessible: whoever can reach the socket can
    // drive the guest display.
    if let Some(parent) = plan
        .socket_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        if let Err(e) =
            crate::detection::refuse_symlinked_dir_components(parent, "spice socket parent")
        {
            return Err(vec![e]);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::symlink_metadata(parent) {
                Ok(meta) if meta.permissions().mode() & 0o077 != 0 => {
                    return Err(vec![format!(
                        "spice socket parent {} is group/world accessible; \
                         chmod 700 it first",
                        parent.display()
                    )]);
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(vec![format!(
                        "cannot inspect spice socket parent {}: {e}",
                        parent.display()
                    )]);
                }
            }
        }
    }
    if plan.argv.len() != 2 {
        return Err(vec![format!(
            "spice client plan argv must hold exactly the binary and the URI argument, \
             got {} entries",
            plan.argv.len()
        )]);
    }
    let expected_uri = format!("spice+unix://{}", plan.socket_path.display());
    if plan.uri != expected_uri {
        return Err(vec![format!(
            "spice client plan uri {:?} does not match socket path {}",
            plan.uri,
            plan.socket_path.display()
        )]);
    }
    if plan.argv[1] != plan.kind.uri_arg(&plan.uri) {
        return Err(vec![format!(
            "spice client plan argument {:?} is not the {} URI argument for {:?}",
            plan.argv[1],
            plan.kind.label(),
            plan.uri
        )]);
    }
    let binary = PathBuf::from(&plan.argv[0]);
    if !binary.is_absolute()
        || binary
            .file_name()
            .is_none_or(|n| n != plan.kind.binary_name())
        || !is_executable_file(&binary)
    {
        return Err(vec![format!(
            "spice client binary {} is not an absolute executable file named {}",
            binary.display(),
            plan.kind.binary_name()
        )]);
    }
    match probe_spice_socket(&plan.socket_path) {
        SpiceSocketProbe::Present => {}
        SpiceSocketProbe::Absent => {
            return Err(vec![format!(
                "spice socket {} is absent; start the VM first (spawning against an \
                 absent socket cannot succeed)",
                plan.socket_path.display()
            )])
        }
        SpiceSocketProbe::Refused(reason) => return Err(vec![reason]),
    }

    let mut command = std::process::Command::new(&binary);
    command
        .args(&plan.argv[1..])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for key in CLIENT_ENV_PASSTHROUGH {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command
        .spawn()
        .map_err(|e| vec![format!("cannot spawn {}: {e}", binary.display())])?;
    // Readers report over a channel so a grandchild holding the
    // pipe open after the client exits (or is killed) cannot
    // hang the spawn; late output past the grace wait is dropped.
    let (tx, rx) = std::sync::mpsc::channel::<(bool, String, bool)>();
    if let Some(pipe) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let (text, truncated) = read_capped(pipe);
            let _ = tx.send((true, text, truncated));
        });
    }
    if let Some(pipe) = child.stderr.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let (text, truncated) = read_capped(pipe);
            let _ = tx.send((false, text, truncated));
        });
    }
    drop(tx);
    let (exit_code, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.code(), false),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().ok();
                    break (status.and_then(|s| s.code()), true);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(vec![format!("cannot wait for spice client: {e}")]),
        }
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let grace = std::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(2))
        .unwrap_or_else(std::time::Instant::now);
    for _ in 0..2 {
        let wait = grace.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(wait) {
            Ok((true, text, truncated)) => {
                stdout = text;
                stdout_truncated = truncated;
            }
            Ok((false, text, truncated)) => {
                stderr = text;
                stderr_truncated = truncated;
            }
            Err(_) => break,
        }
    }
    Ok(SpiceClientOutcome {
        exit_code,
        timed_out,
        stdout,
        stderr,
        truncated: stdout_truncated || stderr_truncated,
    })
}

fn read_capped<R: std::io::Read>(mut pipe: R) -> (String, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < CLIENT_CAPTURE_CAP {
                    let take = (CLIENT_CAPTURE_CAP - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                    truncated |= take < n;
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&kept).into_owned(), truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-spice-client-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn write_executable(path: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn kind_labels_and_parse() {
        assert_eq!(SpiceClientKind::RemoteViewer.label(), "remote-viewer");
        assert_eq!(SpiceClientKind::RemoteViewer.binary_name(), "remote-viewer");
        assert_eq!(SpiceClientKind::Spicy.label(), "spicy");
        assert_eq!(SpiceClientKind::Spicy.binary_name(), "spicy");
        assert_eq!(
            SpiceClientKind::parse("remote-viewer"),
            Some(SpiceClientKind::RemoteViewer)
        );
        assert_eq!(
            SpiceClientKind::parse("spicy"),
            Some(SpiceClientKind::Spicy)
        );
        for bad in [
            "",
            "Remote-Viewer",
            "remote_viewer",
            "spicy ",
            "virt-viewer",
        ] {
            assert_eq!(SpiceClientKind::parse(bad), None, "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn plan_ok_both_kinds_with_absent_socket_warning() {
        let dir = test_dir("plan-ok");
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        write_executable(&bin_dir.join("remote-viewer"), "#!/bin/sh\n");
        write_executable(&bin_dir.join("spicy"), "#!/bin/sh\n");
        let socket = dir.join("vm.spice");

        let plan = plan_spice_client(
            &socket,
            SpiceClientKind::RemoteViewer,
            None,
            &[bin_dir.clone()],
        )
        .unwrap();
        assert_eq!(plan.uri, format!("spice+unix://{}", socket.display()));
        assert_eq!(
            plan.argv,
            vec![
                bin_dir.join("remote-viewer").display().to_string(),
                plan.uri.clone()
            ]
        );
        assert_eq!(plan.warnings.len(), 1, "{:?}", plan.warnings);
        assert!(plan.warnings[0].contains("does not exist yet"));

        // Override form, spicy's --uri= argument shape.
        let spicy = bin_dir.join("spicy");
        let plan = plan_spice_client(&socket, SpiceClientKind::Spicy, Some(&spicy), &[]).unwrap();
        assert_eq!(
            plan.argv,
            vec![
                spicy.display().to_string(),
                format!("--uri=spice+unix://{}", socket.display())
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn plan_missing_parent_warns() {
        let dir = test_dir("plan-parent");
        write_executable(&dir.join("remote-viewer"), "#!/bin/sh\n");
        let socket = dir.join("nope").join("vm.spice");
        let plan = plan_spice_client(
            &socket,
            SpiceClientKind::RemoteViewer,
            Some(&dir.join("remote-viewer")),
            &[],
        )
        .unwrap();
        assert_eq!(plan.warnings.len(), 2, "{:?}", plan.warnings);
        assert!(
            plan.warnings.iter().any(|w| w.contains("parent directory")),
            "{:?}",
            plan.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn plan_socket_shape_errors() {
        let dir = test_dir("plan-shape");
        write_executable(&dir.join("remote-viewer"), "#!/bin/sh\n");
        let bin = dir.join("remote-viewer");
        let kind = SpiceClientKind::RemoteViewer;

        let errors =
            plan_spice_client(Path::new("relative/vm.spice"), kind, Some(&bin), &[]).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("not absolute")),
            "{errors:?}"
        );

        let comma = dir.join("vm,spice");
        let errors = plan_spice_client(&comma, kind, Some(&bin), &[]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("comma")), "{errors:?}");

        let spaced = dir.join("vm spice");
        let errors = plan_spice_client(&spaced, kind, Some(&bin), &[]).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("whitespace")),
            "{errors:?}"
        );

        let long = PathBuf::from(format!("/{}/vm.spice", "a".repeat(120)));
        let errors = plan_spice_client(&long, kind, Some(&bin), &[]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("107")), "{errors:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn plan_refuses_symlink_and_regular_file_socket() {
        let dir = test_dir("plan-refused");
        write_executable(&dir.join("remote-viewer"), "#!/bin/sh\n");
        let bin = dir.join("remote-viewer");
        let kind = SpiceClientKind::RemoteViewer;

        let regular = dir.join("regular.spice");
        std::fs::write(&regular, b"not a socket").unwrap();
        let errors = plan_spice_client(&regular, kind, Some(&bin), &[]).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("not a socket")),
            "{errors:?}"
        );

        let linked = dir.join("linked.spice");
        std::os::unix::fs::symlink(&regular, &linked).unwrap();
        let errors = plan_spice_client(&linked, kind, Some(&bin), &[]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("symlink")), "{errors:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn plan_binary_resolution_errors() {
        let dir = test_dir("plan-binary");
        let socket = dir.join("vm.spice");
        let kind = SpiceClientKind::RemoteViewer;

        // Not found on the probed dirs.
        let errors = plan_spice_client(&socket, kind, None, &[dir.clone()]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("not found")), "{errors:?}");

        // Non-executable file does not resolve.
        std::fs::write(dir.join("remote-viewer"), "#!/bin/sh\n").unwrap();
        let errors = plan_spice_client(&socket, kind, None, &[dir.clone()]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("not found")), "{errors:?}");

        // Override basename mismatch: pinned against arbitrary exec.
        let other = dir.join("evil");
        write_executable(&other, "#!/bin/sh\n");
        let errors = plan_spice_client(&socket, kind, Some(&other), &[]).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("named exactly")),
            "{errors:?}"
        );

        // Relative override refused even with the right basename.
        let errors = plan_spice_client(&socket, kind, Some(Path::new("bin/remote-viewer")), &[])
            .unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("not absolute")),
            "{errors:?}"
        );

        // Symlinked binary refused, via override and via PATH dirs.
        let real = dir.join("real-viewer");
        write_executable(&real, "#!/bin/sh\n");
        let link_dir = dir.join("linkbin");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::os::unix::fs::symlink(&real, link_dir.join("remote-viewer")).unwrap();
        let errors = plan_spice_client(&socket, kind, Some(&link_dir.join("remote-viewer")), &[])
            .unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("non-symlink")),
            "{errors:?}"
        );
        let errors = plan_spice_client(&socket, kind, None, &[link_dir]).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("not found")), "{errors:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn probe_absent_present_refused() {
        let dir = test_dir("probe");
        let socket = dir.join("vm.spice");
        assert_eq!(probe_spice_socket(&socket), SpiceSocketProbe::Absent);

        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert_eq!(probe_spice_socket(&socket), SpiceSocketProbe::Present);
        drop(listener);
        let _ = std::fs::remove_file(&socket);

        std::fs::write(&socket, b"regular").unwrap();
        assert!(matches!(
            probe_spice_socket(&socket),
            SpiceSocketProbe::Refused(_)
        ));
        let linked = dir.join("linked.spice");
        std::os::unix::fs::symlink(&socket, &linked).unwrap();
        match probe_spice_socket(&linked) {
            SpiceSocketProbe::Refused(reason) => assert!(reason.contains("symlink")),
            other => panic!("expected refusal, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_fake_client_outcome() {
        let dir = test_dir("spawn-ok");
        // Socket parent must not be group/world accessible at spawn.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        write_executable(
            &bin_dir.join("remote-viewer"),
            "#!/bin/sh\necho \"arg=$1\"\necho oops >&2\nexit 3\n",
        );
        let socket = dir.join("vm.spice");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let plan =
            plan_spice_client(&socket, SpiceClientKind::RemoteViewer, None, &[bin_dir]).unwrap();
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        let outcome = spawn_spice_client(&plan, std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(outcome.exit_code, Some(3));
        assert!(!outcome.timed_out);
        assert!(!outcome.truncated);
        assert_eq!(outcome.stdout, format!("arg={}\n", plan.uri));
        assert_eq!(outcome.stderr, "oops\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_timeout_kills_client() {
        let dir = test_dir("spawn-timeout");
        // Socket parent must not be group/world accessible at spawn.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_executable(&dir.join("spicy"), "#!/bin/sh\nsleep 30\n");
        let socket = dir.join("vm.spice");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let plan = plan_spice_client(
            &socket,
            SpiceClientKind::Spicy,
            Some(&dir.join("spicy")),
            &[],
        )
        .unwrap();
        let outcome = spawn_spice_client(&plan, std::time::Duration::from_millis(200)).unwrap();
        assert!(outcome.timed_out);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_refuses_absent_socket_and_bad_plan_shape() {
        let dir = test_dir("spawn-refused");
        // Socket parent must not be group/world accessible at spawn.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_executable(&dir.join("remote-viewer"), "#!/bin/sh\nexit 0\n");
        let socket = dir.join("vm.spice");
        // Planning against an absent socket warns; spawning refuses.
        let plan = plan_spice_client(
            &socket,
            SpiceClientKind::RemoteViewer,
            Some(&dir.join("remote-viewer")),
            &[],
        )
        .unwrap();
        let errors = spawn_spice_client(&plan, std::time::Duration::from_secs(1)).unwrap_err();
        assert!(errors[0].contains("absent"), "{errors:?}");

        // Hand-built hostile plan shapes are refused, never spawned.
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let mut hostile = plan.clone();
        hostile.argv.push("--evil".into());
        assert!(spawn_spice_client(&hostile, std::time::Duration::from_secs(1)).is_err());
        hostile.argv = vec![plan.argv[0].clone(), "spice://127.0.0.1:5900".into()];
        assert!(spawn_spice_client(&hostile, std::time::Duration::from_secs(1)).is_err());
        hostile.argv = plan.argv.clone();
        hostile.uri = "spice+unix:///elsewhere.spice".into();
        assert!(spawn_spice_client(&hostile, std::time::Duration::from_secs(1)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_env_is_allowlisted() {
        let dir = test_dir("spawn-env");
        // Socket parent must not be group/world accessible at spawn.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_executable(
            &dir.join("remote-viewer"),
            "#!/bin/sh\necho \"secret=${CRABBY_SPICE_TEST_SECRET:-unset}\"\necho \"home=${HOME:-unset}\"\n",
        );
        let socket = dir.join("vm.spice");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let plan = plan_spice_client(
            &socket,
            SpiceClientKind::RemoteViewer,
            Some(&dir.join("remote-viewer")),
            &[],
        )
        .unwrap();
        // Unique var name: tests run in parallel and env is
        // process-global, so nothing else reads or writes this.
        std::env::set_var("CRABBY_SPICE_TEST_SECRET", "hunter2");
        let outcome = spawn_spice_client(&plan, std::time::Duration::from_secs(10)).unwrap();
        std::env::remove_var("CRABBY_SPICE_TEST_SECRET");
        assert!(
            outcome.stdout.contains("secret=unset"),
            "{}",
            outcome.stdout
        );
        if let Ok(home) = std::env::var("HOME") {
            assert!(
                outcome.stdout.contains(&format!("home={home}")),
                "{}",
                outcome.stdout
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn uri_metachars_refused_at_plan_and_spawn_and_parent_checked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("spawn-metachars");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_executable(&dir.join("remote-viewer"), "#!/bin/sh\nexit 0\n");
        for name in [
            "vm#x.spice",
            "vm?x.spice",
            "vm%x.spice",
            "vm@x.spice",
            "vm&x.spice",
        ] {
            let socket = dir.join(name);
            let errors =
                plan_spice_client(&socket, SpiceClientKind::RemoteViewer, None, &[dir.clone()])
                    .unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains("metacharacter")),
                "{name}: {errors:?}"
            );
            // Hand-built plan with a real socket at a metachar
            // path still refuses at spawn.
            let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let uri = format!("spice+unix://{}", socket.display());
            let plan = SpiceClientPlan {
                kind: SpiceClientKind::RemoteViewer,
                socket_path: socket.clone(),
                argv: vec![dir.join("remote-viewer").display().to_string(), uri.clone()],
                uri,
                warnings: Vec::new(),
            };
            let errors = spawn_spice_client(&plan, std::time::Duration::from_secs(1)).unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains("metacharacter")),
                "{name}: {errors:?}"
            );
            let _ = std::fs::remove_file(&socket);
        }
        // Relative / overlong hand-built socket paths refuse at spawn.
        let socket = dir.join("vm.spice");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let plan = plan_spice_client(&socket, SpiceClientKind::RemoteViewer, None, &[dir.clone()])
            .unwrap();
        // Group/world-accessible parent refuses at spawn.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let errors = spawn_spice_client(&plan, std::time::Duration::from_secs(1)).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("group/world accessible")),
            "{errors:?}"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Overflowing timeout refuses before spawn.
        let errors = spawn_spice_client(&plan, std::time::Duration::MAX).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("cap")), "{errors:?}");
        // Clean spawn still works.
        let outcome = spawn_spice_client(&plan, std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_socket_path_spelling_refused() {
        for bad in [
            "//tmp/spice.sock",
            "/tmp/./spice.sock",
            "/tmp/../tmp/spice.sock",
            "/tmp//spice.sock",
        ] {
            let errors = validate_spice_socket_path(Path::new(bad));
            assert!(!errors.is_empty(), "{bad} accepted: {errors:?}");
        }
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_spice_socket_format_chars_refused() {
        let errors = validate_spice_socket_path(Path::new("/tmp/evil\u{202e}.sock"));
        assert!(!errors.is_empty(), "format-char spice socket accepted");
    }
}
