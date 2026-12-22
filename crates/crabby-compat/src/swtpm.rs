//! Guarded `swtpm` supervisor (Leap 8).
//!
//! A Windows 11 guest needs a TPM 2.0; with QEMU that is an
//! emulated TPM served by the `swtpm` daemon over a Unix control
//! socket (`-chardev socket,id=chrtpm,path=<socket>` +
//! `-tpmdev emulator,id=tpm0,chardev=chrtpm` +
//! `-device tpm-tis,tpmdev=tpm0`). Planning that socket is not
//! enough: `swtpm` must be running, with its per-VM state
//! directory, before QEMU starts, and must stop when QEMU exits
//! or it leaks holding the TPM state.
//!
//! This module is the one place a planned `swtpm` argv becomes a
//! process, with the same discipline as the `virtiofsd`
//! supervisor in [`crate::daemon`]: exact argv shape re-validated
//! at spawn (a hand-built plan cannot smuggle extra flags such as
//! `--daemon` or a second control channel), the binary pinned to
//! a detected absolute `swtpm` executable, an existing socket
//! path refused instead of replaced, environment cleared, and
//! readiness proven by the socket appearing while the child is
//! alive — never assumed. The TPM state directory holds key
//! material, so it is explicit and absolute, created `0700` when
//! missing, and refused when symlinked, under a symlinked
//! ancestor, or group/world accessible; a symlinked socket
//! parent is refused the same way. [`SwtpmSupervisor::stop`] (also run on drop)
//! kills and reaps the child and removes its socket; the state
//! directory itself is never deleted — it is the VM's TPM
//! identity across boots.
//!
//! Honest limit: evidence is a fake-`swtpm` fixture script. No
//! real swtpm has been spawned and no guest TPM verified; that
//! needs a Linux host with swtpm + QEMU.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// One validated `swtpm` plan, decomposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwtpmSpec {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
}

impl SwtpmSpec {
    /// The exact argv [`parse_swtpm_argv`] accepts and the
    /// supervisor spawns (with argv[0] replaced by the detected
    /// binary). `--tpm2` pins TPM 2.0 (the Windows 11
    /// requirement); `--log level=0` keeps the daemon quiet.
    pub fn argv(&self) -> Vec<String> {
        vec![
            "swtpm".into(),
            "socket".into(),
            "--tpmstate".into(),
            format!("dir={}", self.state_dir.display()),
            "--ctrl".into(),
            format!("type=unixio,path={}", self.socket_path.display()),
            "--tpm2".into(),
            "--log".into(),
            "level=0".into(),
        ]
    }
}

fn argv_safe_path(p: &Path) -> bool {
    // Both paths ride inside comma-separated swtpm option values
    // (`dir=...`, `type=unixio,path=...`), so a comma would
    // smuggle a second option field; whitespace/control bytes
    // are refused for the same argv-safety reason as elsewhere.
    // Non-UTF-8 refused (not lossy-mangled): argv() prints paths
    // with display(), so a lossy path would spawn different
    // arguments than the spec names.
    let Some(s) = p.to_str() else { return false };
    p.is_absolute()
        && !s.chars().any(|c| {
            c == ',' || c.is_control() || c.is_whitespace() || crate::textfmt::is_format_char(c)
        })
        && !s.split('/').any(|part| part == "..")
}

fn validate_paths(socket_path: &Path, state_dir: &Path) -> Result<(), String> {
    if !argv_safe_path(socket_path) {
        return Err(format!(
            "swtpm socket path {:?} must be absolute and argv-safe \
             (no comma, whitespace, control, or .. components)",
            socket_path.display()
        ));
    }
    if socket_path.as_os_str().len() > 107 {
        return Err(format!(
            "swtpm socket path {:?} exceeds the 107-byte sun_path limit",
            socket_path.display()
        ));
    }
    if socket_path.file_name().is_none() {
        return Err(format!(
            "swtpm socket path {:?} must name a file",
            socket_path.display()
        ));
    }
    // The socket parent must exist as a plain directory path:
    // `is_dir()` follows links, so a symlinked parent would land
    // the control socket in the link target.
    match socket_path.parent() {
        Some(parent) => {
            crate::detection::refuse_symlinked_dir_components(parent, "swtpm socket parent")?
        }
        None => {
            return Err(format!(
                "swtpm socket parent {:?} does not exist",
                socket_path.parent().map(|p| p.display().to_string())
            ))
        }
    }
    if !argv_safe_path(state_dir) {
        return Err(format!(
            "swtpm state dir {:?} must be absolute and argv-safe \
             (no comma, whitespace, control, or .. components)",
            state_dir.display()
        ));
    }
    if state_dir == Path::new("/") {
        return Err("swtpm state dir must not be the filesystem root".into());
    }
    Ok(())
}

/// Build a validated plan. The state directory need not exist
/// yet (the supervisor creates it `0700`); the socket parent
/// must, matching QEMU's own requirement.
pub fn plan_swtpm(socket_path: &Path, state_dir: &Path) -> Result<SwtpmSpec, String> {
    validate_paths(socket_path, state_dir)?;
    Ok(SwtpmSpec {
        socket_path: socket_path.to_path_buf(),
        state_dir: state_dir.to_path_buf(),
    })
}

/// Parse and validate one planned argv. Only the exact shape
/// [`SwtpmSpec::argv`] emits is accepted; anything else — extra
/// flags, `--daemon`, a TCP control channel, relative paths —
/// is refused, so a tampered plan cannot widen what runs.
pub fn parse_swtpm_argv(argv: &[String]) -> Result<SwtpmSpec, String> {
    if argv.first().map(String::as_str) != Some("swtpm") {
        return Err("swtpm argv must start with the bare name \"swtpm\"".into());
    }
    if argv.len() != 9 {
        return Err(format!(
            "swtpm argv must have 9 elements, got {}",
            argv.len()
        ));
    }
    if argv[1] != "socket" || argv[2] != "--tpmstate" || argv[4] != "--ctrl" {
        return Err("swtpm argv must be: swtpm socket --tpmstate dir=<abs> \
                    --ctrl type=unixio,path=<abs> --tpm2 --log level=0"
            .into());
    }
    let state_dir = argv[3]
        .strip_prefix("dir=")
        .map(PathBuf::from)
        .ok_or("swtpm argv[3] must be dir=<path>")?;
    let socket_path = argv[5]
        .strip_prefix("type=unixio,path=")
        .map(PathBuf::from)
        .ok_or("swtpm argv[5] must be type=unixio,path=<path>")?;
    if argv[6] != "--tpm2" || argv[7] != "--log" || argv[8] != "level=0" {
        return Err("swtpm argv must end with --tpm2 --log level=0".into());
    }
    validate_paths(&socket_path, &state_dir)?;
    Ok(SwtpmSpec {
        socket_path,
        state_dir,
    })
}

/// `swtpm` on the given PATH dirs (absolute, executable). No
/// libexec fallback: unlike `virtiofsd`, distributions ship
/// `swtpm` on PATH.
pub fn detect_swtpm(path_dirs: &[PathBuf]) -> Option<PathBuf> {
    path_dirs
        .iter()
        .map(|dir| dir.join("swtpm"))
        .find(|cand| cand.is_absolute() && is_executable_file(cand))
}

fn is_executable_file(p: &Path) -> bool {
    // Non-symlink regular executable: a symlinked binary would
    // run whatever the link currently points at.
    let Ok(meta) = std::fs::symlink_metadata(p) else {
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

fn socket_ready(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        // symlink_metadata: a symlink to a socket is not our
        // socket appearing; readiness must not follow it.
        std::fs::symlink_metadata(path)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.exists()
    }
}

/// Ensure the TPM state directory exists with owner-only access.
/// Created `0700` when missing (parent must already exist — no
/// implicit tree creation); an existing directory is refused
/// when symlinked, not a directory, or group/world accessible,
/// because it holds TPM key material.
fn ensure_state_dir(dir: &Path) -> Result<(), String> {
    // Ancestors must be plain directories too: the state dir
    // itself is symlink-checked below, but creating or using it
    // under a symlinked ancestor would put TPM key material in
    // the link target.
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() {
            crate::detection::refuse_symlinked_dir_components(parent, "swtpm state dir parent")?;
        }
    }
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "swtpm state dir {:?} exists and is not a plain directory; \
                     refusing to use it",
                    dir.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(format!(
                        "swtpm state dir {:?} is group/world accessible; \
                         TPM state holds key material — chmod 700 it first",
                        dir.display()
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match dir.parent() {
                Some(parent) if parent.is_dir() => {}
                _ => {
                    return Err(format!(
                        "swtpm state dir parent {:?} does not exist",
                        dir.parent().map(|p| p.display().to_string())
                    ))
                }
            }
            // Created restricted atomically (mode applies at
            // mkdir, subject to umask only clearing bits), so
            // there is no umask-dependent window where the empty
            // dir is group/world accessible.
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|e| format!("cannot create swtpm state dir {:?}: {e}", dir.display()))?;
            Ok(())
        }
        Err(e) => Err(format!(
            "cannot inspect swtpm state dir {:?}: {e}",
            dir.display()
        )),
    }
}

/// A running `swtpm` plus its socket path. Dropping the
/// supervisor stops it, so a QEMU launch that fails after the
/// TPM started cannot leak it. The state directory is left in
/// place on stop — it is the VM's TPM identity.
#[derive(Debug, Default)]
pub struct SwtpmSupervisor {
    // Socket identity (dev, inode) pinned when readiness was
    // proven, so stop() never removes a foreign socket that
    // replaced ours.
    child: Option<(Child, PathBuf, Option<(u64, u64)>)>,
}

fn socket_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_socket())
            .map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

impl SwtpmSupervisor {
    /// Polls the child: a daemon that died after readiness is
    /// reported not-running (and reaped) rather than assumed up.
    pub fn is_running(&mut self) -> bool {
        match &mut self.child {
            Some((child, _, _)) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Spawn the planned `swtpm` with the detected `binary`
    /// (absolute, executable, named `swtpm`) and wait until its
    /// control socket is listening. Any failure leaves nothing
    /// running; an existing socket path is refused, never
    /// replaced (another VM's TPM may be using it).
    pub fn spawn(spec: &SwtpmSpec, binary: &Path, ready_timeout: Duration) -> Result<Self, String> {
        // Deadline computed (checked, capped) before anything is
        // spawned: an overflowing Duration must refuse here, not
        // panic with a live child orphaned.
        const MAX_READY_TIMEOUT: Duration = Duration::from_secs(600);
        if ready_timeout > MAX_READY_TIMEOUT {
            return Err(format!(
                "swtpm ready timeout {ready_timeout:?} exceeds the {MAX_READY_TIMEOUT:?} cap"
            ));
        }
        let deadline = Instant::now()
            .checked_add(ready_timeout)
            .ok_or_else(|| format!("swtpm ready timeout {ready_timeout:?} overflows the clock"))?;
        // Re-validate the spec itself: it may have been built by
        // hand or long ago.
        let spec = parse_swtpm_argv(&spec.argv())?;
        // The control socket is the TPM security boundary: its
        // parent must not be group/world accessible, or another
        // local user could reach (or replace) the socket.
        #[cfg(unix)]
        if let Some(parent) = spec.socket_path.parent() {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::symlink_metadata(parent) {
                Ok(meta) if meta.is_dir() && meta.permissions().mode() & 0o077 != 0 => {
                    return Err(format!(
                        "swtpm socket parent {:?} is group/world accessible; \
                         chmod 700 it first",
                        parent.display()
                    ));
                }
                _ => {}
            }
        }
        if !binary.is_absolute()
            || binary.file_name().map(|n| n != "swtpm").unwrap_or(true)
            || !is_executable_file(binary)
        {
            return Err(format!(
                "swtpm binary {:?} must be an absolute executable named swtpm",
                binary.display()
            ));
        }
        if std::fs::symlink_metadata(&spec.socket_path).is_ok() {
            return Err(format!(
                "swtpm socket {:?} already exists; refusing to replace it \
                 (another TPM may be using it)",
                spec.socket_path.display()
            ));
        }
        ensure_state_dir(&spec.state_dir)?;
        // Rebuild argv from the validated spec rather than
        // forwarding plan strings verbatim.
        let argv = spec.argv();
        let mut cmd = Command::new(binary);
        cmd.args(&argv[1..])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot spawn swtpm for {:?}: {e}", spec.state_dir.display()))?;
        // Failure cleanup: remove the socket this spawn created
        // (identity captured, then re-verified before removal,
        // parent still plain) so a respawn is not blocked by a
        // stale socket. A socket whose identity was never
        // captured as ours is left alone.
        let cleanup_socket = |identity: Option<(u64, u64)>| {
            if let Some(identity) = identity {
                let parent_plain = spec
                    .socket_path
                    .parent()
                    .map(|parent| {
                        crate::detection::refuse_symlinked_dir_components(
                            parent,
                            "swtpm socket parent",
                        )
                        .is_ok()
                    })
                    .unwrap_or(false);
                if parent_plain && socket_identity(&spec.socket_path) == Some(identity) {
                    let _ = std::fs::remove_file(&spec.socket_path);
                }
            }
        };
        let identity = loop {
            // Child-exit checked first: if another process bound
            // the socket path after our existence check, swtpm
            // fails to bind and exits — that must be an error,
            // not readiness on a foreign socket.
            match child.try_wait() {
                Ok(Some(status)) => {
                    // Socket appeared during this spawn (absent
                    // at the pre-check) and the child is gone:
                    // it is this spawn's stale socket unless an
                    // identity captured while alive says
                    // otherwise. Remove identity-checked so
                    // respawn works.
                    let identity = socket_identity(&spec.socket_path);
                    cleanup_socket(identity);
                    return Err(format!(
                        "swtpm for {:?} exited ({status}) before its socket appeared",
                        spec.state_dir.display()
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    cleanup_socket(socket_identity(&spec.socket_path));
                    return Err(format!("cannot poll swtpm child: {e}"));
                }
            }
            if socket_ready(&spec.socket_path) {
                let identity = socket_identity(&spec.socket_path);
                // Re-check the child is still alive after the
                // socket appears: a daemon that bound then died
                // is not ready, and its stale socket is removed.
                // Brief settle, then re-check: catches the
                // bind-then-die daemon whose exit lands just
                // after the socket appears.
                std::thread::sleep(Duration::from_millis(25));
                match child.try_wait() {
                    Ok(None) => break identity,
                    Ok(Some(status)) => {
                        cleanup_socket(identity);
                        return Err(format!(
                            "swtpm for {:?} exited ({status}) as its socket appeared",
                            spec.state_dir.display()
                        ));
                    }
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        cleanup_socket(identity);
                        return Err(format!("cannot poll swtpm child: {e}"));
                    }
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                cleanup_socket(socket_identity(&spec.socket_path));
                return Err(format!(
                    "swtpm for {:?} did not create its socket within {:?}",
                    spec.state_dir.display(),
                    ready_timeout
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        Ok(Self {
            child: Some((child, spec.socket_path, identity)),
        })
    }

    /// Kill and reap the daemon and remove its socket file (only
    /// if it is still the socket pinned at readiness — a foreign
    /// replacement is left alone). SIGKILL-only: swtpm writes TPM
    /// state through on each operation, and a graceful-shutdown
    /// protocol would need the control channel; noted honestly.
    /// The state directory is deliberately kept. Idempotent;
    /// also called on drop.
    pub fn stop(&mut self) {
        if let Some((child, socket, identity)) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
            // Never remove through a parent swapped for a symlink
            // after spawn, even with the identity pin.
            let parent_plain = socket
                .parent()
                .map(|p| {
                    crate::detection::refuse_symlinked_dir_components(p, "swtpm socket parent")
                        .is_ok()
                })
                .unwrap_or(false);
            // Only the socket pinned at readiness: an unpinned
            // identity (capture failed) removes nothing.
            if parent_plain
                && identity.is_some()
                && socket_ready(socket)
                && socket_identity(socket) == *identity
            {
                let _ = std::fs::remove_file(socket);
            }
        }
        self.child = None;
    }
}

impl Drop for SwtpmSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    #[test]
    fn plan_and_parse_round_trip_and_refuse_hostile_argv() {
        let dir = fixture_dir("swtpm-parse");
        let socket = dir.join("tpm.sock");
        let state = dir.join("tpm-state");
        let spec = plan_swtpm(&socket, &state).unwrap();
        assert_eq!(parse_swtpm_argv(&spec.argv()).unwrap(), spec);

        // Extra flag, daemonizing, TCP control, wrong program.
        let mut hostile = spec.argv();
        hostile.push("--daemon".into());
        assert!(parse_swtpm_argv(&hostile).is_err());
        let mut bad = spec.argv();
        bad[5] = "type=tcp,port=2321".into();
        assert!(parse_swtpm_argv(&bad).is_err());
        let mut bad = spec.argv();
        bad[0] = "/bin/sh".into();
        assert!(parse_swtpm_argv(&bad).is_err());
        let mut bad = spec.argv();
        bad[6] = "--tpm1".into();
        assert!(parse_swtpm_argv(&bad).is_err());
        // Comma smuggling, relative paths, .., root state dir,
        // missing socket parent.
        assert!(plan_swtpm(&dir.join("a,b.sock"), &state).is_err());
        assert!(plan_swtpm(Path::new("rel.sock"), &state).is_err());
        assert!(plan_swtpm(&socket, Path::new("/tmp/../etc")).is_err());
        assert!(plan_swtpm(&socket, Path::new("/")).is_err());
        assert!(plan_swtpm(&dir.join("nope/tpm.sock"), &state).is_err());
        // detect: nothing in an empty dir; the fixture binary is
        // found once executable.
        assert!(detect_swtpm(&[dir.clone()]).is_none());
    }

    #[cfg(unix)]
    fn fake_swtpm(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("swtpm");
        // Binds the requested control socket and sleeps, like the
        // real daemon from the supervisor's point of view. Also
        // records argv so the test can pin the exact shape.
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv.txt\"\n\
             for a in \"$@\"; do case \"$a\" in type=unixio,path=*) S=${a#type=unixio,path=};; esac; done\n\
             exec python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(30)' \"$S\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_spawns_waits_and_cleans_up_keeping_state() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("swtpm-sup");
        // Socket parent must not be group/world accessible.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bin = fake_swtpm(&dir);
        assert_eq!(detect_swtpm(&[dir.clone()]), Some(bin.clone()));
        let socket = dir.join("tpm.sock");
        let state = dir.join("tpm-state");
        let spec = plan_swtpm(&socket, &state).unwrap();
        let mut sup = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap();
        assert!(sup.is_running());
        assert!(socket_ready(&socket));
        // State dir created owner-only; argv exactly as planned.
        let mode = std::fs::metadata(&state).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let recorded = std::fs::read_to_string(dir.join("argv.txt")).unwrap();
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            spec.argv()[1..]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        sup.stop();
        assert!(!sup.is_running());
        assert!(!socket.exists(), "socket removed on stop");
        assert!(state.is_dir(), "state dir kept across stop");
        sup.stop(); // idempotent
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_refusals_leave_nothing_running() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("swtpm-refuse");
        // Socket parent must not be group/world accessible.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bin = fake_swtpm(&dir);
        let socket = dir.join("tpm.sock");
        let state = dir.join("tpm-state");
        let spec = plan_swtpm(&socket, &state).unwrap();
        // Existing socket path is never replaced.
        std::fs::write(&socket, b"stale").unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&socket).unwrap(), b"stale");
        std::fs::remove_file(&socket).unwrap();
        // Binary must be an absolute executable named swtpm.
        assert!(SwtpmSupervisor::spawn(&spec, Path::new("swtpm"), Duration::from_secs(5)).is_err());
        assert!(!socket.exists());
        // Group/world-accessible state dir refused (key material).
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("group/world"), "{err}");
        assert!(!socket.exists());
        // Symlinked state dir refused even when target is 0700.
        std::fs::remove_dir(&state).unwrap();
        let real = dir.join("real-state");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, &state).unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("not a plain directory"), "{err}");
        assert!(!socket.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_socket_or_state_parent_refused_victim_intact() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("swtpm-parent-link");
        // Socket parent must not be group/world accessible.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bin = fake_swtpm(&dir);
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        // Symlinked socket parent: planning refuses, nothing
        // appears in the target.
        let err = plan_swtpm(&link.join("tpm.sock"), &dir.join("tpm-state")).unwrap_err();
        assert!(err.contains("symlinked component"), "{err}");
        assert!(!victim.join("tpm.sock").exists());
        // State dir under a symlinked ancestor: spawn refuses
        // before creating it in the target.
        let socket = dir.join("tpm.sock");
        let spec = SwtpmSpec {
            socket_path: socket.clone(),
            state_dir: link.join("tpm-state"),
        };
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("symlinked component"), "{err}");
        assert!(!victim.join("tpm-state").exists());
        assert!(!socket.exists());
        // Existing 0700 state dir under a symlinked ancestor is
        // refused too, and left untouched.
        std::fs::create_dir_all(victim.join("tpm-state")).unwrap();
        std::fs::set_permissions(
            victim.join("tpm-state"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("symlinked component"), "{err}");
        assert!(victim.join("tpm-state").is_dir());
        assert!(!socket.exists());
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_reports_early_exit_and_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("swtpm-fail");
        // Socket parent must not be group/world accessible.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.join("tpm.sock");
        let state = dir.join("tpm-state");
        let spec = plan_swtpm(&socket, &state).unwrap();
        let bin = dir.join("swtpm");
        std::fs::write(&bin, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("exited"), "{err}");
        // Sleeper that never creates the socket: timeout, killed.
        std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_millis(200)).unwrap_err();
        assert!(err.contains("did not create"), "{err}");
        assert!(!socket.exists());
    }
    #[cfg(unix)]
    #[test]
    fn spawn_guards_parent_binary_timeout_and_stale_socket_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("swtpm-guards");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bin = fake_swtpm(&dir);
        let socket = dir.join("tpm.sock");
        let state = dir.join("tpm-state");
        let spec = plan_swtpm(&socket, &state).unwrap();

        // Over-cap / overflowing timeout refuses before spawn.
        assert!(SwtpmSupervisor::spawn(&spec, &bin, Duration::MAX).is_err());
        assert!(!socket.exists());

        // Symlinked binary refuses (detect and spawn).
        let link_dir = dir.join("link-bin");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::os::unix::fs::symlink(&bin, link_dir.join("swtpm")).unwrap();
        assert!(detect_swtpm(&[link_dir.clone()]).is_none());
        assert!(
            SwtpmSupervisor::spawn(&spec, &link_dir.join("swtpm"), Duration::from_secs(5)).is_err()
        );
        assert!(!socket.exists());

        // Group/world-accessible socket parent refuses.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("group/world accessible"), "{err}");
        assert!(!socket.exists());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Child that binds the socket then exits: failure cleans
        // the stale socket so respawn works.
        let bind_exit = dir.join("bind-exit");
        std::fs::create_dir_all(&bind_exit).unwrap();
        let flaky = bind_exit.join("swtpm");
        std::fs::write(
            &flaky,
            "#!/bin/sh\n\
             for a in \"$@\"; do case \"$a\" in type=unixio,path=*) S=${a#type=unixio,path=};; esac; done\n\
             python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' \"$S\"\n\
             exit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&flaky, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(SwtpmSupervisor::spawn(&spec, &flaky, Duration::from_secs(5)).is_err());
        assert!(!socket.exists(), "stale socket cleaned after failure");
        // Respawn with the good binary now succeeds.
        let mut sup = SwtpmSupervisor::spawn(&spec, &bin, Duration::from_secs(5)).unwrap();
        assert!(sup.is_running());
        sup.stop();
        assert!(!socket.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn socket_ready_refuses_symlink_to_socket() {
        let dir = fixture_dir("swtpm-sock-link");
        let real = dir.join("real.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&real).unwrap();
        assert!(socket_ready(&real));
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(!socket_ready(&link));
        assert!(socket_identity(&link).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_swtpm_paths_format_chars_refused() {
        let tmp = std::env::temp_dir();
        assert!(plan_swtpm(&tmp.join("evil\u{202e}.sock"), &tmp.join("state")).is_err());
        assert!(plan_swtpm(&tmp.join("ok.sock"), &tmp.join("sta\u{2060}te")).is_err());
    }
}
