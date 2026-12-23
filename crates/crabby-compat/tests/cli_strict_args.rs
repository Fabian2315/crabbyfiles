//! CLI strict-args contract: repeated flags, conflicting
//! flags, and extra positionals are usage errors (rc2) in
//! every subcommand parser, never silently last-wins or
//! ignored — matching the spice/gaming/open/vm parsers.
//! All invocations here are dry-run/plan/read-only shapes;
//! nothing is spawned, bound, created, or deleted.

use std::process::Command;

fn run(args: &[&str]) -> i32 {
    Command::new(env!("CARGO_BIN_EXE_crabby-compat"))
        .args(args)
        .output()
        .expect("spawn crabby-compat")
        .status
        .code()
        .expect("exit code")
}

#[test]
fn repeated_and_conflicting_flags_are_usage_errors() {
    for args in [
        &["looking-glass", "plan", "--width", "800", "--width", "900"][..],
        &[
            "looking-glass",
            "plan",
            "--height",
            "600",
            "--height",
            "700",
        ][..],
        &[
            "looking-glass",
            "plan",
            "--refresh",
            "60",
            "--refresh",
            "30",
        ][..],
        &[
            "looking-glass",
            "plan",
            "--shm",
            "/tmp/a",
            "--shm",
            "/tmp/b",
        ][..],
        &[
            "looking-glass",
            "plan",
            "--spice-port",
            "5900",
            "--spice-port",
            "5901",
        ][..],
        &[
            "looking-glass",
            "plan",
            "--spice-port",
            "5900",
            "--no-spice",
        ][..],
        &[
            "looking-glass",
            "plan",
            "--no-spice",
            "--spice-port",
            "5900",
        ][..],
        &[
            "looking-glass",
            "plan",
            "--guest",
            "linux",
            "--guest",
            "windows",
        ][..],
        &["looking-glass", "plan", "--shm", "--execute"][..],
        &[
            "image",
            "create",
            "/tmp/x.qcow2",
            "20G",
            "--format",
            "raw",
            "--format",
            "qcow2",
        ][..],
        &[
            "image",
            "create",
            "/tmp/x.qcow2",
            "20G",
            "--execute",
            "--execute",
        ][..],
        &[
            "image",
            "snapshot-create",
            "/tmp/r.txt",
            "img1",
            "snap",
            "--state",
            "stopped",
            "--state",
            "stopped",
        ][..],
        &[
            "image",
            "clone",
            "/tmp/r.txt",
            "img1",
            "/tmp/d.qcow2",
            "--state",
            "stopped",
            "--execute",
            "--execute",
        ][..],
        &[
            "vfio",
            "groups",
            "--sysfs-root",
            "/tmp",
            "--sysfs-root",
            "/tmp",
        ][..],
        &["vfio", "groups", "0000:01:00.0"][..],
        &["vfio", "plan", "0000:01:00.0", "0000:01:00.0"][..],
        &[
            "vfio",
            "plan",
            "0000:01:00.0",
            "--primary",
            "0000:01:00.0",
            "--primary",
            "0000:02:00.0",
        ][..],
        &[
            "vfio",
            "plan",
            "0000:01:00.0",
            "--romfile",
            "0000:01:00.0=/tmp/a",
            "--romfile",
            "0000:01:00.0=/tmp/b",
        ][..],
        &[
            "prefix",
            "plan-create",
            "/tmp/pfx",
            "base",
            "--proton",
            "--proton",
        ][..],
        &[
            "prefix",
            "plan-create",
            "/tmp/pfx",
            "base",
            "--win32",
            "--win32",
        ][..],
        &[
            "run",
            "/tmp/x.exe",
            "--prefix",
            "/tmp/a",
            "--prefix",
            "/tmp/b",
        ][..],
        &[
            "run",
            "/tmp/x.exe",
            "--timeout-secs",
            "5",
            "--timeout-secs",
            "6",
        ][..],
        &["run", "/tmp/x.exe", "--execute", "--dry-run"][..],
        &["run", "/tmp/x.exe", "--execute", "--execute"][..],
        &["plan", "/tmp/x.exe", "--wine", "--proton"][..],
        &["plan", "/tmp/x.exe", "--wine", "--wine"][..],
        &[
            "plan",
            "/tmp/x.exe",
            "--prefix",
            "/tmp/a",
            "--prefix",
            "/tmp/b",
        ][..],
        &["plan", "/tmp/x.exe", "--prefix"][..],
        &[
            "guest-agent",
            "serve",
            "/tmp/x.sock",
            "--timeout-secs",
            "5",
            "--timeout-secs",
            "6",
        ][..],
        &[
            "guest-agent",
            "serve",
            "/tmp/x.sock",
            "--max-messages",
            "5",
            "--max-messages",
            "6",
        ][..],
        &[
            "guest-agent",
            "client",
            "/tmp/x.sock",
            "--execute",
            "--execute",
        ][..],
        &[
            "qmp",
            "exec",
            "/tmp/q.sock",
            "query-status",
            "--timeout-secs",
            "5",
            "--timeout-secs",
            "6",
        ][..],
    ] {
        assert_eq!(run(args), 2, "expected rc2 for {args:?}");
    }
}

#[test]
fn extra_positionals_are_usage_errors() {
    for args in [
        &["detect", "extra"][..],
        &["tools", "extra"][..],
        &["probe-plan", "a", "b"][..],
        &["prefix", "inspect", "/tmp", "extra"][..],
        &["image", "inspect", "/tmp/x.qcow2", "extra"][..],
        &["qmp", "check", "/tmp/t.txt", "extra"][..],
    ] {
        assert_eq!(run(args), 2, "expected rc2 for {args:?}");
    }
}

#[test]
fn valid_invocations_still_work() {
    assert_eq!(run(&["detect"]), 0);
    assert_eq!(run(&["tools"]), 0);
    assert_eq!(
        run(&[
            "looking-glass",
            "plan",
            "--width",
            "1280",
            "--height",
            "720"
        ]),
        0
    );
    assert_eq!(run(&["looking-glass", "plan", "--no-spice"]), 0);
    // Absolute fixture paths: `/tmp/...` is not absolute on
    // Windows, and image create rightly refuses it there.
    let tmp = std::env::temp_dir();
    let image = tmp.join(format!("crabby-strict-args-{}.qcow2", std::process::id()));
    let _ = std::fs::remove_file(&image);
    assert_eq!(run(&["image", "create", image.to_str().unwrap(), "20G"]), 0);
    assert_eq!(run(&["prefix", "inspect", tmp.to_str().unwrap()]), 0);
}
