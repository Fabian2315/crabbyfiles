//! Guarded `virtiofsd` daemon supervision (Leap 8).
//!
//! [`crate::vm::VmPlan::daemons`] carries one planned daemon argv
//! per virtiofs shared folder. Planning alone cannot start a VM:
//! QEMU connects to each daemon's vhost-user socket, so the
//! daemons must be running (and their sockets listening) before
//! QEMU starts, and must be stopped when QEMU exits or they leak
//! with a stale socket behind them.
//!
//! This module is the one place those argv lines become
//! processes, with the same discipline as the image executor:
//! exact argv shape re-validated at spawn (a hand-built plan
//! cannot smuggle extra `virtiofsd` flags), the binary pinned to
//! a detected absolute `virtiofsd` executable, an existing socket
//! path refused instead of replaced, shared directory re-checked
//! (exists, not a sensitive host root), environment cleared, and
//! readiness proven by the socket appearing while the child is
//! alive — never assumed. [`DaemonSupervisor::stop`] (also run
//! on drop) kills and reaps every child and removes its socket.
//!
//! Honest limit: evidence is a fake-`virtiofsd` fixture script.
//! No real virtiofsd has been spawned and no guest mount
//! verified; that needs a Linux host with virtiofsd + QEMU.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// One validated daemon argv, decomposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonSpec {
    pub socket_path: PathBuf,
    pub shared_dir: PathBuf,
    pub read_only: bool,
}

fn argv_safe_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    p.is_absolute()
        && !s.contains([',', '\n', '\r'])
        && !s
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
}

/// Parse and validate one planned daemon argv. Only the exact
/// shape `build_vm_plan` emits is accepted:
/// `virtiofsd --socket-path=<abs> --shared-dir=<abs>
/// --cache=auto [--readonly]`. Anything else — extra flags, a
/// different cache mode, relative paths, a missing shared
/// directory, a sensitive root — is refused, so a tampered plan
/// cannot widen what the daemon exposes.
pub fn parse_daemon_argv(argv: &[String]) -> Result<DaemonSpec, String> {
    if argv.first().map(String::as_str) != Some("virtiofsd") {
        return Err("daemon argv must start with the bare name \"virtiofsd\"".into());
    }
    if !(4..=5).contains(&argv.len()) {
        return Err(format!(
            "daemon argv must have 4 or 5 elements, got {}",
            argv.len()
        ));
    }
    let socket_path = argv[1]
        .strip_prefix("--socket-path=")
        .map(PathBuf::from)
        .ok_or("daemon argv[1] must be --socket-path=<path>")?;
    let shared_dir = argv[2]
        .strip_prefix("--shared-dir=")
        .map(PathBuf::from)
        .ok_or("daemon argv[2] must be --shared-dir=<path>")?;
    if argv[3] != "--cache=auto" {
        return Err("daemon argv[3] must be --cache=auto".into());
    }
    let read_only = match argv.get(4).map(String::as_str) {
        None => false,
        Some("--readonly") => true,
        Some(other) => return Err(format!("unexpected daemon argument {other:?}")),
    };
    if !argv_safe_path(&socket_path) {
        return Err(format!(
            "daemon socket path {:?} must be absolute and argv-safe",
            socket_path.display()
        ));
    }
    if !argv_safe_path(&shared_dir) {
        return Err(format!(
            "daemon shared dir {:?} must be absolute and argv-safe",
            shared_dir.display()
        ));
    }
    match socket_path.parent() {
        Some(parent) if parent.is_dir() => {}
        _ => {
            return Err(format!(
                "daemon socket parent {:?} does not exist",
                socket_path.parent().map(|p| p.display().to_string())
            ))
        }
    }
    // Re-check the shared directory against live state: the plan
    // may have been built long ago (or by hand).
    let canonical = std::fs::canonicalize(&shared_dir).map_err(|e| {
        format!(
            "daemon shared dir {:?} cannot be resolved: {e}",
            shared_dir.display()
        )
    })?;
    if !canonical.is_dir() {
        return Err(format!(
            "daemon shared dir {:?} is not a directory",
            shared_dir.display()
        ));
    }
    if crate::vm::sensitive_share_root(&canonical) {
        return Err(format!(
            "daemon shared dir {:?} is a sensitive host root; \
             share a specific subdirectory instead",
            canonical.display()
        ));
    }
    Ok(DaemonSpec {
        socket_path,
        shared_dir: canonical,
        read_only,
    })
}

fn is_executable_file(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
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
        // symlink_metadata, never metadata: a symlink to a
        // socket is not the socket this daemon bound, and
        // must neither count as readiness nor be removed as
        // ours on stop (same rule as the swtpm supervisor).
        std::fs::symlink_metadata(path)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.exists()
    }
}

/// `(dev, ino)` of the socket at `path`, when it is a plain
/// (non-symlink) socket: pinned at readiness so stop/failure
/// cleanup removes only the socket this daemon bound, never
/// a foreign replacement swapped onto the path.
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

/// Running daemons plus their socket paths. Dropping the
/// supervisor stops everything, so a QEMU launch that fails
/// after daemons started cannot leak them.
#[derive(Debug, Default)]
pub struct DaemonSupervisor {
    children: Vec<(Child, PathBuf, Option<(u64, u64)>)>,
}

impl DaemonSupervisor {
    pub fn len(&self) -> usize {
        self.children.len()
    }

    pub fn is_empty(&self) -> bool {
        self.children.is_empty()
    }

    /// Spawn every planned daemon with the detected `binary`
    /// (absolute, executable, named `virtiofsd`) and wait until
    /// each socket is listening. Any failure stops the daemons
    /// already started and reports which one failed; nothing is
    /// left running half-configured.
    pub fn spawn_all(
        daemons: &[Vec<String>],
        binary: &Path,
        ready_timeout: Duration,
    ) -> Result<Self, String> {
        if daemons.is_empty() {
            return Ok(Self::default());
        }
        if !binary.is_absolute()
            || binary.file_name().map(|n| n != "virtiofsd").unwrap_or(true)
            || !is_executable_file(binary)
        {
            return Err(format!(
                "virtiofsd binary {:?} must be an absolute executable named virtiofsd",
                binary.display()
            ));
        }
        let mut supervisor = Self::default();
        for argv in daemons {
            let spec = parse_daemon_argv(argv)?;
            if let Some(parent) = spec.socket_path.parent() {
                crate::detection::refuse_symlinked_dir_components(
                    parent,
                    "daemon socket parent directory",
                )?;
                // A group/world-writable socket parent lets
                // another local user plant or replace the
                // vhost-user socket QEMU will connect to;
                // refuse before spawning anything. A sticky
                // parent (/tmp, mode 1777) is exempt: others
                // cannot delete or replace our socket there,
                // and a pre-planted socket is refused by the
                // existing-path check below. The derived
                // virtiofs socket lives directly in temp_dir,
                // so without this exemption execute would
                // always refuse.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(parent)
                        .map_err(|e| {
                            format!(
                                "cannot stat daemon socket parent {:?}: {e}",
                                parent.display()
                            )
                        })?
                        .permissions()
                        .mode();
                    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                        return Err(format!(
                            "daemon socket parent {:?} is group/world-writable \
                             (mode {:o}); refusing to spawn virtiofsd there",
                            parent.display(),
                            mode & 0o7777
                        ));
                    }
                }
            }
            if std::fs::symlink_metadata(&spec.socket_path).is_ok() {
                return Err(format!(
                    "daemon socket {:?} already exists; refusing to replace it \
                     (another daemon may be using it)",
                    spec.socket_path.display()
                ));
            }
            // Rebuild argv from the validated spec rather than
            // forwarding the plan's strings verbatim.
            let mut cmd = Command::new(binary);
            cmd.arg(format!("--socket-path={}", spec.socket_path.display()))
                .arg(format!("--shared-dir={}", spec.shared_dir.display()))
                .arg("--cache=auto");
            if spec.read_only {
                cmd.arg("--readonly");
            }
            cmd.env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut child = cmd.spawn().map_err(|e| {
                format!(
                    "cannot spawn virtiofsd for {:?}: {e}",
                    spec.shared_dir.display()
                )
            })?;
            let deadline = Instant::now() + ready_timeout;
            // Readiness is socket-present AND child-alive,
            // checked on both sides of the socket check: a
            // daemon that binds its socket and immediately
            // exits must not be reported ready (QEMU would
            // connect to a dead daemon's stale socket).
            let mut readiness_error: Option<String> = None;
            let mut identity: Option<(u64, u64)> = None;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        readiness_error = Some(format!(
                            "virtiofsd for {:?} exited ({status}) before readiness was proven",
                            spec.shared_dir.display()
                        ));
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        readiness_error = Some(format!("cannot poll virtiofsd child: {e}"));
                        break;
                    }
                }
                if socket_ready(&spec.socket_path) {
                    identity = socket_identity(&spec.socket_path);
                    // Settle: a daemon that binds then dies can
                    // still look alive at the first poll after
                    // the socket appears; give it a brief window
                    // to exit, then re-prove alive + socket.
                    std::thread::sleep(Duration::from_millis(50));
                    if socket_identity(&spec.socket_path) != identity {
                        readiness_error = Some(format!(
                            "virtiofsd for {:?} socket was replaced during startup; refusing",
                            spec.shared_dir.display()
                        ));
                        break;
                    }
                    if !socket_ready(&spec.socket_path) {
                        readiness_error = Some(format!(
                            "virtiofsd for {:?} socket vanished before readiness was proven",
                            spec.shared_dir.display()
                        ));
                        break;
                    }
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            readiness_error = Some(format!(
                                "virtiofsd for {:?} exited ({status}) before readiness was proven",
                                spec.shared_dir.display()
                            ));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            readiness_error = Some(format!("cannot poll virtiofsd child: {e}"));
                        }
                    }
                    break;
                }
                if Instant::now() >= deadline {
                    readiness_error = Some(format!(
                        "virtiofsd for {:?} did not create its socket within {:?}",
                        spec.shared_dir.display(),
                        ready_timeout
                    ));
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if let Some(error) = readiness_error {
                let _ = child.kill();
                let _ = child.wait();
                // Remove a socket the failed daemon left
                // behind so it cannot be mistaken for a live
                // daemon's (parent was already proven plain
                // and not group/world-writable above, and the
                // path was absent before spawn). Prefer the
                // inode pinned while it was starting; a
                // bind-then-die daemon can exit before the
                // first readiness poll pins it, so fall back
                // to the socket identity present now — the
                // same cleanup shape as the swtpm supervisor.
                // A non-socket replacement is never removed.
                let cleanup_identity = identity.or_else(|| socket_identity(&spec.socket_path));
                if cleanup_identity.is_some()
                    && socket_identity(&spec.socket_path) == cleanup_identity
                {
                    let _ = std::fs::remove_file(&spec.socket_path);
                }
                return Err(error);
            }
            supervisor
                .children
                .push((child, spec.socket_path, identity));
        }
        Ok(supervisor)
    }

    /// Kill and reap every daemon and remove its socket file.
    /// Idempotent; also called on drop.
    pub fn stop(&mut self) {
        for (child, socket, identity) in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
            let parent_plain = socket
                .parent()
                .map(|parent| {
                    crate::detection::refuse_symlinked_dir_components(
                        parent,
                        "daemon socket parent directory",
                    )
                    .is_ok()
                })
                .unwrap_or(false);
            #[cfg(unix)]
            let ours = identity.is_some() && socket_identity(socket) == *identity;
            #[cfg(not(unix))]
            let ours = socket_ready(socket);
            if parent_plain && ours {
                let _ = std::fs::remove_file(socket);
            }
        }
        self.children.clear();
    }
}

impl Drop for DaemonSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn argv(socket: &Path, shared: &Path, ro: bool) -> Vec<String> {
        let mut v = vec![
            "virtiofsd".into(),
            format!("--socket-path={}", socket.display()),
            format!("--shared-dir={}", shared.display()),
            "--cache=auto".into(),
        ];
        if ro {
            v.push("--readonly".into());
        }
        v
    }

    /// Fixture dirs inherit the test process umask (0770 in
    /// some environments); socket parents must be private
    /// for spawn_all, so pin them to 0700.
    #[cfg(unix)]
    fn make_private(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn parse_accepts_plan_shape_and_refuses_hostile_argv() {
        let dir = fixture_dir("daemon-parse");
        let shared = dir.join("share");
        std::fs::create_dir_all(&shared).unwrap();
        let socket = dir.join("v.sock");
        let spec = parse_daemon_argv(&argv(&socket, &shared, true)).unwrap();
        assert!(spec.read_only);
        assert_eq!(spec.socket_path, socket);

        // Extra flag smuggled into a hand-built plan.
        let mut hostile = argv(&socket, &shared, false);
        hostile.push("--sandbox=none".into());
        assert!(parse_daemon_argv(&hostile).is_err());
        // Different cache mode, wrong program, relative paths,
        // missing shared dir, sensitive root.
        let mut bad = argv(&socket, &shared, false);
        bad[3] = "--cache=always".into();
        assert!(parse_daemon_argv(&bad).is_err());
        let mut bad = argv(&socket, &shared, false);
        bad[0] = "/bin/sh".into();
        assert!(parse_daemon_argv(&bad).is_err());
        assert!(parse_daemon_argv(&argv(Path::new("rel.sock"), &shared, false)).is_err());
        assert!(parse_daemon_argv(&argv(&socket, &dir.join("gone"), false)).is_err());
        assert!(parse_daemon_argv(&argv(&socket, Path::new("/etc"), false)).is_err());
        assert!(parse_daemon_argv(&argv(&dir.join("nope/v.sock"), &shared, false)).is_err());
    }

    #[cfg(unix)]
    fn fake_virtiofsd(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("virtiofsd");
        // Binds the requested Unix socket and sleeps, like the
        // real daemon from the supervisor's point of view.
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             for a in \"$@\"; do case \"$a\" in --socket-path=*) S=${a#--socket-path=};; esac; done\n\
             exec python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(30)' \"$S\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_spawns_waits_and_cleans_up() {
        let dir = fixture_dir("daemon-sup");
        make_private(&dir);
        let shared = dir.join("share");
        std::fs::create_dir_all(&shared).unwrap();
        let bin = fake_virtiofsd(&dir);
        let socket = dir.join("v.sock");
        let mut sup = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(sup.len(), 1);
        assert!(socket_ready(&socket));
        sup.stop();
        assert!(sup.is_empty());
        assert!(!socket.exists(), "socket removed on stop");
        sup.stop(); // idempotent
                    // A foreign file swapped onto the socket path after
                    // readiness is not ours: stop leaves it exactly as
                    // found (identity pinned at readiness, symlink to a
                    // socket never counts as ours either).
        let mut sup = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap();
        std::fs::remove_file(&socket).unwrap();
        std::fs::write(&socket, b"foreign").unwrap();
        sup.stop();
        assert_eq!(std::fs::read(&socket).unwrap(), b"foreign");
        std::fs::remove_file(&socket).unwrap();
        let victim = dir.join("victim.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, &socket).unwrap();
        assert!(!socket_ready(&socket), "symlink to socket is not ready");
        assert_eq!(socket_identity(&socket), None);
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_refusals_leave_nothing_running() {
        let dir = fixture_dir("daemon-refuse");
        make_private(&dir);
        let shared = dir.join("share");
        std::fs::create_dir_all(&shared).unwrap();
        let bin = fake_virtiofsd(&dir);
        let socket = dir.join("v.sock");
        // Existing socket path is never replaced.
        std::fs::write(&socket, b"stale").unwrap();
        let err = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&socket).unwrap(), b"stale");
        // Binary must be an absolute executable named virtiofsd.
        std::fs::remove_file(&socket).unwrap();
        assert!(DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            Path::new("virtiofsd"),
            Duration::from_secs(5),
        )
        .is_err());
        assert!(!socket.exists());
        // Symlinked socket parent refuses before any spawn: the
        // daemon must not create its socket in the link target.
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("linked")).unwrap();
        let err = DaemonSupervisor::spawn_all(
            &[argv(&dir.join("linked/v.sock"), &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("symlinked component"), "{err}");
        assert!(!target.join("v.sock").exists());
        // Empty plan is a no-op, binary not consulted.
        assert!(
            DaemonSupervisor::spawn_all(&[], Path::new("virtiofsd"), Duration::ZERO)
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_refuses_writable_socket_parent_and_dead_daemon() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("daemon-writable");
        make_private(&dir);
        let shared = dir.join("share");
        std::fs::create_dir_all(&shared).unwrap();
        let bin = fake_virtiofsd(&dir);
        // Group-writable socket parent: refuse before spawn.
        let parent = dir.join("sockdir");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        let socket = parent.join("v.sock");
        let err = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("group/world-writable"), "{err}");
        assert!(!socket.exists(), "nothing spawned into a writable parent");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Daemon that binds its socket and immediately exits
        // is not ready, and its stale socket is removed.
        let bin = dir.join("virtiofsd");
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             for a in \"$@\"; do case \"$a\" in --socket-path=*) S=${a#--socket-path=};; esac; done\n\
             exec python3 -c 'import os,socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); os._exit(3)' \"$S\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("exited"), "{err}");
        assert!(!socket.exists(), "dead daemon's socket removed");
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_reports_early_exit_and_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("daemon-fail");
        make_private(&dir);
        let shared = dir.join("share");
        std::fs::create_dir_all(&shared).unwrap();
        let socket = dir.join("v.sock");
        let bin = dir.join("virtiofsd");
        std::fs::write(&bin, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("exited"), "{err}");
        // Sleeper that never creates the socket: timeout, killed.
        std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
        let err = DaemonSupervisor::spawn_all(
            &[argv(&socket, &shared, false)],
            &bin,
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(err.contains("did not create"), "{err}");
        assert!(!socket.exists());
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_daemon_socket_format_chars_refused() {
        let shared = std::env::temp_dir();
        let argv: Vec<String> = vec![
            "virtiofsd".into(),
            format!("--socket-path={}/evil\u{202e}.sock", shared.display()),
            format!("--shared-dir={}", shared.display()),
            "--cache=auto".into(),
        ];
        assert!(
            parse_daemon_argv(&argv).is_err(),
            "format-char daemon socket accepted"
        );
    }
}
