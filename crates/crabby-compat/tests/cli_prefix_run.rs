//! `prefix run` CLI contract: managed-prefix Wine/Proton launch
//! resolved from a registry file. Fixture prefixes and a fake
//! `wine` on a fixture PATH only — no real Wine/Proton is spawned
//! (the fake writes a marker if it ever runs, and the refusal and
//! dry-run tests assert the marker never appears).

use std::path::PathBuf;
use std::process::{Command, Output};

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Minimal PE header the structural classifier accepts
/// (MZ + PE signature + machine type), mirroring exec.rs tests.
fn pe_bytes(machine: u16) -> Vec<u8> {
    let mut head = vec![0u8; 0x90];
    head[0] = b'M';
    head[1] = b'Z';
    head[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    head[0x80..0x84].copy_from_slice(b"PE\0\0");
    head[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    head
}

/// Minimal ELF header the sniffer accepts, for the host arch, so
/// routing honestly says "native".
fn native_elf_bytes() -> Vec<u8> {
    let machine: u16 = if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "aarch64") {
        183
    } else if cfg!(target_arch = "x86") {
        3
    } else if cfg!(target_arch = "arm") {
        40
    } else if cfg!(target_arch = "riscv64") {
        243
    } else {
        62
    };
    let mut head = vec![0u8; 64];
    head[0..4].copy_from_slice(b"\x7fELF");
    head[4] = 2; // 64-bit class
    head[5] = 1; // little-endian
    head[6] = 1; // EI_VERSION
    head[18..20].copy_from_slice(&machine.to_le_bytes());
    head
}

struct Fixture {
    dir: PathBuf,
    home: PathBuf,
    bin: PathBuf,
    prefix: PathBuf,
    registry: PathBuf,
    program: PathBuf,
}

fn make_prefix(root: &PathBuf) {
    std::fs::create_dir_all(root.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(root.join("drive_c/windows/syswow64")).unwrap();
    std::fs::write(root.join("system.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::write(root.join("user.reg"), "WINE REGISTRY\n").unwrap();
    std::fs::create_dir_all(root.join("dosdevices")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../drive_c", root.join("dosdevices/c:")).unwrap();
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "crabby-prefix-run-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let home = dir.join("home");
    let bin = dir.join("bin");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    // Fake wine: detected as a system Wine runtime, and leaves a
    // marker if anything ever actually executes it.
    let wine = bin.join("wine");
    std::fs::write(&wine, "#!/bin/sh\ntouch \"$HOME/wine-ran\"\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let prefix = dir.join("game-pfx");
    make_prefix(&prefix);
    let program = dir.join("Game.exe");
    std::fs::write(&program, pe_bytes(0x8664)).unwrap();
    Fixture {
        registry: dir.join("prefixes.txt"),
        dir,
        home,
        bin,
        prefix,
        program,
    }
}

impl Fixture {
    /// Run the CLI with runtime detection confined to the fixture:
    /// HOME has no Steam/runner installs and PATH holds only the
    /// fake wine, so plans are deterministic on any host.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
            .args(args)
            .env("HOME", &self.home)
            .env("PATH", &self.bin)
            .output()
            .expect("spawn crabby-compat")
    }

    fn register(&self) {
        let out = self.run(&[
            "prefix",
            "registry",
            "add",
            self.registry.to_str().unwrap(),
            self.prefix.to_str().unwrap(),
            "--name",
            "Game",
        ]);
        assert_eq!(code(&out), 0, "register: {}", stderr(&out));
    }

    fn wine_ran(&self) -> bool {
        self.home.join("wine-ran").exists()
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn dry_run_prints_header_route_and_plan() {
    let fx = fixture();
    fx.register();
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
        "--",
        "--fullscreen",
    ]);
    assert_eq!(
        code(&out),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("prefix: game ("), "{text}");
    assert!(text.contains("kind: Wine prefix"), "{text}");
    assert!(text.contains("runtime: (kind default)"), "{text}");
    assert!(text.contains("route: Wine/Proton"), "{text}");
    assert!(text.contains("dry run (nothing executed)"), "{text}");
    // The registered prefix and the verbatim program args reach
    // the rendered plan.
    assert!(text.contains("WINEPREFIX="), "{text}");
    assert!(text.contains(&fx.prefix.display().to_string()), "{text}");
    assert!(text.contains("--fullscreen"), "{text}");
    assert!(!fx.wine_ran(), "dry run must not spawn wine");
    fx.cleanup();
}

#[test]
fn unknown_id_and_missing_registry_refuse() {
    let fx = fixture();
    fx.register();
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "nope",
        fx.program.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("nope"), "{}", stderr(&out));
    assert!(!fx.wine_ran());

    // Missing registry: refused, and never created.
    let missing = fx.dir.join("no-such-registry.txt");
    let out = fx.run(&[
        "prefix",
        "run",
        missing.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(!missing.exists(), "registry must not be created");
    fx.cleanup();
}

#[cfg(unix)]
#[test]
fn symlinked_registered_path_refused_victim_intact() {
    let fx = fixture();
    fx.register();
    // Swap the registered directory for a symlink to a victim
    // prefix; the launch must refuse without touching the target.
    let victim = fx.dir.join("victim-pfx");
    make_prefix(&victim);
    std::fs::write(victim.join("drive_c/keep.dat"), b"keep me").unwrap();
    std::fs::remove_dir_all(&fx.prefix).unwrap();
    std::os::unix::fs::symlink(&victim, &fx.prefix).unwrap();

    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
        "--execute",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert_eq!(
        std::fs::read(victim.join("drive_c/keep.dat")).unwrap(),
        b"keep me"
    );
    assert!(fx
        .prefix
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!fx.wine_ran());
    fx.cleanup();
}

#[test]
fn partial_prefix_refused_even_with_execute() {
    let fx = fixture();
    fx.register();
    std::fs::remove_file(fx.prefix.join("system.reg")).unwrap();
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
        "--execute",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("prefix: game ("), "{}", stdout(&out));
    assert!(stderr(&out).contains("partial"), "{}", stderr(&out));
    assert!(!fx.wine_ran(), "nothing may spawn into a partial prefix");
    fx.cleanup();
}

#[test]
fn native_elf_refused_with_raw_run_remedy() {
    let fx = fixture();
    fx.register();
    let tool = fx.dir.join("tool");
    std::fs::write(&tool, native_elf_bytes()).unwrap();
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        tool.to_str().unwrap(),
        "--execute",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("route: native"), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("Wine/Proton programs only"), "{err}");
    assert!(err.contains("crabby-compat run"), "{err}");
    assert!(!fx.wine_ran());
    fx.cleanup();
}

#[test]
fn missing_profile_store_fails_closed() {
    let fx = fixture();
    fx.register();
    let store = fx.dir.join("no-such-store.txt");
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
        "--profile-store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("profile store"), "{}", stderr(&out));
    assert!(!fx.wine_ran());
    fx.cleanup();
}

#[test]
fn zero_timeout_mirrors_raw_run_parse_then_plan_refuses() {
    // Raw `run` parses --timeout-secs as a plain u64 (0 parses);
    // the command plan then refuses timeouts outside (0, 24h].
    let fx = fixture();
    fx.register();
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
        "--timeout-secs",
        "0",
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stderr(&out).contains("timeout"), "{}", stderr(&out));
    assert!(!fx.wine_ran());
    fx.cleanup();
}

#[test]
fn corrupt_registry_lines_warned_not_fatal() {
    let fx = fixture();
    fx.register();
    let mut text = std::fs::read_to_string(&fx.registry).unwrap();
    text.push_str("this is not a registry line\n");
    std::fs::write(&fx.registry, text).unwrap();
    let out = fx.run(&[
        "prefix",
        "run",
        fx.registry.to_str().unwrap(),
        "game",
        fx.program.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("corrupt registry line"),
        "{}",
        stderr(&out)
    );
    assert!(!fx.wine_ran());
    fx.cleanup();
}

#[test]
fn strict_args_validated_before_registry_is_read() {
    let fx = fixture();
    // Nonexistent registry throughout: rc2 (not rc1) proves flag
    // validation precedes any registry/program read.
    let reg = fx.dir.join("no-such-registry.txt");
    let reg = reg.to_str().unwrap();
    let prog = fx.program.to_str().unwrap();
    for args in [
        vec!["prefix", "run"],
        vec!["prefix", "run", reg],
        vec!["prefix", "run", reg, "game"],
        vec!["prefix", "run", reg, "game", "--execute"],
        vec!["prefix", "run", reg, "game", prog, "--bogus"],
        vec!["prefix", "run", reg, "game", prog, "extra"],
        vec!["prefix", "run", reg, "game", prog, "--prefix", "/tmp/x"],
        vec!["prefix", "run", reg, "game", prog, "--execute", "--execute"],
        vec!["prefix", "run", reg, "game", prog, "--dry-run", "--dry-run"],
        vec!["prefix", "run", reg, "game", prog, "--execute", "--dry-run"],
        vec!["prefix", "run", reg, "game", prog, "--dry-run", "--execute"],
        vec![
            "prefix",
            "run",
            reg,
            "game",
            prog,
            "--timeout-secs",
            "5",
            "--timeout-secs",
            "6",
        ],
        vec!["prefix", "run", reg, "game", prog, "--timeout-secs", "abc"],
        vec!["prefix", "run", reg, "game", prog, "--timeout-secs", "-1"],
        vec!["prefix", "run", reg, "game", prog, "--timeout-secs"],
        vec![
            "prefix",
            "run",
            reg,
            "game",
            prog,
            "--timeout-secs",
            "--execute",
        ],
        vec![
            "prefix",
            "run",
            reg,
            "game",
            prog,
            "--profile-store",
            "a",
            "--profile-store",
            "b",
        ],
        vec!["prefix", "run", reg, "game", prog, "--profile-store"],
        vec![
            "prefix",
            "run",
            reg,
            "game",
            prog,
            "--profile-store",
            "--execute",
        ],
    ] {
        let out = fx.run(&args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stdout(&out));
    }
    assert!(!fx.dir.join("no-such-registry.txt").exists());
    assert!(!fx.wine_ran());
    fx.cleanup();
}
