//! `vm shared` managed shared-folder contract: a
//! registered VM is resolved to its saved `--share` /
//! `--share-virtiofs` folders; plan/status are read-only
//! (status probes metadata only, never connects), serve
//! supervises the virtiofsd daemons and is dry-run unless
//! `--execute`, and a 9p-only spec has nothing to
//! supervise. Fixture dirs and a fake-`virtiofsd` script
//! only — no QEMU or real virtiofsd is spawned, and no
//! guest mount is verified.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
        .args(args)
        .output()
        .expect("spawn crabby-compat")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct Fixture {
    dir: std::path::PathBuf,
    registry: String,
    /// Unique-per-fixture tag prefix (`[a-z0-9_-]`, short):
    /// virtiofs sockets are derived from the tag, so tests
    /// running in parallel must not share one.
    tag: String,
}

/// Register VM `lin` (Linux guest, so virtiofs is legal)
/// with the given extra `vm registry add` args. Host share
/// dirs are created by the caller under `fx.dir` before
/// registering shares that point at them, via
/// [`Fixture::share_arg`]-style paths built from `fx.dir`;
/// to keep that ordering simple the fixture is created
/// empty and [`register`] does the add.
fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "crabby-vm-shared-test-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let registry = dir.join("vms.txt");
    Fixture {
        tag: format!("sh{}x{seq}", std::process::id() % 100_000),
        registry: registry.to_str().unwrap().to_string(),
        dir,
    }
}

fn register(fx: &Fixture, extra: &[&str]) {
    let disk = fx.dir.join("disk.qcow2");
    std::fs::write(&disk, b"fixture").unwrap();
    let mut args = vec![
        "vm",
        "registry",
        "add",
        &fx.registry,
        "lin",
        "--disk",
        disk.to_str().unwrap(),
        "--guest",
        "linux",
    ];
    args.extend_from_slice(extra);
    let out = run(&args);
    assert_eq!(code(&out), 0, "registry add: {}", stderr(&out));
}

/// Create `fx.dir/<name>` and return its path string.
fn host_dir(fx: &Fixture, name: &str) -> String {
    let path = fx.dir.join(name);
    std::fs::create_dir_all(&path).unwrap();
    path.to_str().unwrap().to_string()
}

/// Mixed 9p + virtiofs fixture: returns (fx, 9p tag,
/// virtiofs tag, 9p host path, virtiofs host path).
fn mixed_fixture() -> (Fixture, String, String, String, String) {
    let fx = fixture();
    let nine_host = host_dir(&fx, "nine");
    let vfs_host = host_dir(&fx, "vfs");
    let nine_tag = format!("{}n", fx.tag);
    let vfs_tag = format!("{}v", fx.tag);
    let nine_arg = format!("{nine_tag}={nine_host}");
    let vfs_arg = format!("{vfs_tag}={vfs_host}:ro");
    register(&fx, &["--share", &nine_arg, "--share-virtiofs", &vfs_arg]);
    (fx, nine_tag, vfs_tag, nine_host, vfs_host)
}

/// The `--socket-path=` value from a serve dry-run / plan
/// print, so the test does not hard-code core's socket
/// derivation.
fn socket_path_from(text: &str) -> std::path::PathBuf {
    let start = text
        .find("--socket-path=")
        .expect("daemon argv carries --socket-path=");
    let rest = &text[start + "--socket-path=".len()..];
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    std::path::PathBuf::from(&rest[..end])
}

#[test]
fn plan_prints_both_backends_read_only() {
    let (fx, nine_tag, vfs_tag, nine_host, vfs_host) = mixed_fixture();
    let out = run(&["vm", "shared", &fx.registry, "lin", "plan"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains(&nine_tag), "{text}");
    assert!(text.contains(&vfs_tag), "{text}");
    assert!(text.contains("9p"), "{text}");
    assert!(text.contains("virtiofs"), "{text}");
    assert!(text.contains(&nine_host.replace('\\', "\\\\")), "{text}");
    assert!(text.contains(&vfs_host.replace('\\', "\\\\")), "{text}");
    assert!(text.contains("vm shared"), "{text}");
    // Plan spawns nothing: the virtiofs socket the daemon
    // would bind is still absent afterwards.
    let dry = run(&["vm", "shared", &fx.registry, "lin", "serve"]);
    assert_eq!(code(&dry), 0, "{}", stderr(&dry));
    let socket = socket_path_from(&stdout(&dry));
    assert!(
        !socket.exists(),
        "plan/dry-run created {}",
        socket.display()
    );
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn status_ready_and_not_ready() {
    // 9p-only with an existing host dir: ready, rc0.
    let fx = fixture();
    let host = host_dir(&fx, "nine");
    let tag = format!("{}n", fx.tag);
    let arg = format!("{tag}={host}");
    register(&fx, &["--share", &arg]);
    let out = run(&["vm", "shared", &fx.registry, "lin", "status"]);
    assert_eq!(code(&out), 0, "{} {}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains(&tag), "{}", stdout(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);

    // Missing host dir: not ready, rc1, folder named.
    let fx = fixture();
    let tag = format!("{}n", fx.tag);
    let missing = fx.dir.join("gone");
    let arg = format!("{tag}={}", missing.display());
    register(&fx, &["--share", &arg]);
    let out = run(&["vm", "shared", &fx.registry, "lin", "status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains(&tag), "{}", stdout(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);

    // Mixed spec with no daemon serving: the virtiofs
    // socket is absent, so not all folders are ready.
    let (fx, _nine_tag, vfs_tag, _nine_host, _vfs_host) = mixed_fixture();
    let out = run(&["vm", "shared", &fx.registry, "lin", "status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains(&vfs_tag), "{}", stdout(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn no_folders_refused_with_remedy() {
    let fx = fixture();
    register(&fx, &[]);
    for action in ["plan", "status", "serve"] {
        let out = run(&["vm", "shared", &fx.registry, "lin", action]);
        assert_eq!(code(&out), 1, "{action}");
        assert!(
            stderr(&out).contains("--share"),
            "{action}: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("--share-virtiofs"),
            "{action}: {}",
            stderr(&out)
        );
    }
    // Unknown VM is the same rc1 refusal as the other
    // managed bridges.
    let out = run(&["vm", "shared", &fx.registry, "nope", "plan"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("no VM named"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[test]
fn strict_args_before_registry_read() {
    // A nonexistent registry proves validation happens
    // first: reading it would be rc1, never rc2.
    let missing = "/nonexistent-crabby-vm-shared-registry/vms.txt";
    for args in [
        vec!["vm", "shared", missing, "lin", "bogus"],
        vec!["vm", "shared", missing, "lin", "plan", "--execute"],
        vec!["vm", "shared", missing, "lin", "plan", "extra"],
        vec!["vm", "shared", missing, "lin", "status", "--execute"],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "status",
            "--timeout-secs",
            "5",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "status",
            "--virtiofsd",
            "/x/virtiofsd",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--execute",
            "--execute",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--virtiofsd",
            "/a/virtiofsd",
            "--virtiofsd",
            "/b/virtiofsd",
        ],
        vec!["vm", "shared", missing, "lin", "serve", "--virtiofsd"],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--virtiofsd",
            "--execute",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--timeout-secs",
            "5",
            "--timeout-secs",
            "6",
        ],
        vec!["vm", "shared", missing, "lin", "serve", "--timeout-secs"],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--timeout-secs",
            "0",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--timeout-secs",
            "3601",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--timeout-secs",
            "05",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--timeout-secs",
            "+5",
        ],
        vec![
            "vm",
            "shared",
            missing,
            "lin",
            "serve",
            "--timeout-secs",
            "abc",
        ],
        vec!["vm", "shared", missing, "lin", "serve", "--bogus"],
        vec!["vm", "shared", missing, "lin", "serve", "extra"],
        vec!["vm", "shared", missing, "lin"],
        vec!["vm", "shared", missing],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("usage:"), "{args:?}");
        assert!(
            stderr(&out).contains("vm shared <registry.txt> <name> plan|status|serve"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    // The accepted serve form passes validation and only
    // then reads the registry (rc1, not usage).
    let out = run(&[
        "vm",
        "shared",
        missing,
        "lin",
        "serve",
        "--execute",
        "--timeout-secs",
        "5",
    ]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}

#[test]
fn serve_dry_run_spawns_nothing_and_9p_only_choice() {
    // Mixed spec: dry-run prints the daemon argv, binds
    // nothing.
    let (fx, _nine_tag, _vfs_tag, _nine_host, vfs_host) = mixed_fixture();
    let out = run(&["vm", "shared", &fx.registry, "lin", "serve"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("virtiofsd"), "{text}");
    assert!(text.contains(&format!("--shared-dir={vfs_host}")), "{text}");
    assert!(text.contains("--readonly"), "{text}");
    assert!(text.contains("dry run"), "{text}");
    let socket = socket_path_from(&text);
    assert!(!socket.exists(), "dry run bound {}", socket.display());
    let _ = std::fs::remove_dir_all(&fx.dir);

    // 9p-only: dry-run prints the plan + QEMU-built-in
    // note at rc0; execute refuses rc1 (nothing to hold).
    let fx = fixture();
    let host = host_dir(&fx, "nine");
    let tag = format!("{}n", fx.tag);
    let arg = format!("{tag}={host}");
    register(&fx, &["--share", &arg]);
    let out = run(&["vm", "shared", &fx.registry, "lin", "serve"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains(&tag), "{text}");
    assert!(text.contains("9p"), "{text}");
    assert!(text.contains("dry run"), "{text}");
    let out = run(&["vm", "shared", &fx.registry, "lin", "serve", "--execute"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("9p"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[cfg(unix)]
fn fake_virtiofsd(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("virtiofsd");
    // Binds the requested Unix socket and sleeps, like the
    // real daemon from the supervisor's point of view
    // (same fixture approach as daemon.rs).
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
fn serve_execute_supervises_fake_virtiofsd() {
    let (fx, _nine_tag, _vfs_tag, _nine_host, _vfs_host) = mixed_fixture();
    // Learn the socket path from the dry-run, and clear
    // any stale leftover from an earlier crashed run.
    let dry = run(&["vm", "shared", &fx.registry, "lin", "serve"]);
    assert_eq!(code(&dry), 0, "{}", stderr(&dry));
    let socket = socket_path_from(&stdout(&dry));
    let _ = std::fs::remove_file(&socket);

    let bin = fake_virtiofsd(&fx.dir);
    let serve = Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
        .args([
            "vm",
            "shared",
            &fx.registry,
            "lin",
            "serve",
            "--execute",
            "--virtiofsd",
            bin.to_str().unwrap(),
            "--timeout-secs",
            "2",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn vm shared serve");
    // The daemon socket appears while serve holds it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "serve never bound {}",
            socket.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    {
        use std::os::unix::fs::FileTypeExt;
        let md = std::fs::symlink_metadata(&socket).unwrap();
        assert!(md.file_type().is_socket(), "bound path is a socket");
    }
    let out = serve.wait_with_output().expect("serve exits");
    assert_eq!(code(&out), 0, "serve: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("serving"), "{text}");
    assert!(text.contains("stopped"), "{text}");
    assert!(!socket.exists(), "supervisor removes the socket on stop");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[cfg(unix)]
#[test]
fn serve_execute_refuses_unusable_pinned_virtiofsd() {
    let (fx, _nine_tag, _vfs_tag, _nine_host, _vfs_host) = mixed_fixture();
    // Pinned binary that does not exist: honest rc1,
    // nothing spawned, no socket.
    let dry = run(&["vm", "shared", &fx.registry, "lin", "serve"]);
    let socket = socket_path_from(&stdout(&dry));
    let _ = std::fs::remove_file(&socket);
    let missing_bin = fx.dir.join("nope/virtiofsd");
    let out = run(&[
        "vm",
        "shared",
        &fx.registry,
        "lin",
        "serve",
        "--execute",
        "--virtiofsd",
        missing_bin.to_str().unwrap(),
        "--timeout-secs",
        "1",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("refused:"), "{}", stderr(&out));
    assert!(!socket.exists());
    // A pinned path not named virtiofsd is refused too,
    // even when it is a real executable.
    let out = run(&[
        "vm",
        "shared",
        &fx.registry,
        "lin",
        "serve",
        "--execute",
        "--virtiofsd",
        "/bin/true",
        "--timeout-secs",
        "1",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(!socket.exists());
    let _ = std::fs::remove_dir_all(&fx.dir);
}
