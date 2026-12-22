#!/usr/bin/env python3
"""Proof46 hostile/false-ready regressions for guest-agent.

Fixture/offline evidence only: fake agent/tools in a temp
dir, no live guest, VM, display, or clipboard. Each check
names a hole that must fail closed; run directly:

    python3 packaging/guest-agent/test-guest-agent-proof46.py

Wiring into packaging/test-packaging.py is integrator-owned
(shared file); this suite is standalone until then.
"""
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHECKER = HERE / "check-guest-agent.py"
SCRIPT = HERE / "crabby-guest-sync.sh"

FAILURES = []
CHECKS = 0


def check(cond, label, detail=""):
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"ok {CHECKS} - {label}")
    else:
        FAILURES.append(label)
        print(f"FAIL {CHECKS} - {label} {detail}")


def run(args, env=None):
    return subprocess.run(args, capture_output=True, text=True,
                          env=env, timeout=30)


# ---------- checker fixtures ----------

def checker_fixture(tmp, name, mutate):
    root = tmp / name
    dest = root / "packaging/guest-agent"
    dest.parent.mkdir(parents=True)
    shutil.copytree(HERE, dest)
    # The suite itself is not part of the pinned surface.
    (dest / pathlib.Path(__file__).name).unlink(missing_ok=True)
    mutate(dest)
    return run([sys.executable, str(CHECKER), "--root", str(root)])


def checker_tests(tmp):
    proc = checker_fixture(tmp, "clean", lambda d: None)
    check(proc.returncode == 0, "checker accepts clean fixture",
          proc.stderr)

    def symlinked_unit(dest):
        unit = dest / "systemd/crabby-guest-sync.service"
        outside = tmp / "outside.service"
        outside.write_text(unit.read_text())
        unit.unlink()
        unit.symlink_to(outside)
    proc = checker_fixture(tmp, "unit-symlink", symlinked_unit)
    check(proc.returncode == 1,
          "checker refuses symlinked unit with identical content")

    def symlinked_script(dest):
        script = dest / "crabby-guest-sync.sh"
        outside = tmp / "outside.sh"
        outside.write_text(script.read_text())
        outside.chmod(0o755)
        script.unlink()
        script.symlink_to(outside)
    proc = checker_fixture(tmp, "script-symlink", symlinked_script)
    check(proc.returncode == 1,
          "checker refuses symlinked sync script")

    def weaken_unit(dest):
        unit = dest / "systemd/crabby-guest-sync.service"
        text = unit.read_text().replace(
            "[Install]",
            "NoNewPrivileges=false\nProtectSystem=false\n"
            "PrivateTmp=false\nRuntimeDirectoryMode=0777\n"
            "ReadWritePaths=/\nExecStart=\nExecStart=/bin/true\n"
            "\n[Install]")
        unit.write_text(text)
    proc = checker_fixture(tmp, "unit-weaken", weaken_unit)
    check(proc.returncode == 1,
          "checker refuses duplicate weakening unit keys / "
          "ExecStart reset")

    def comment_unit_needle(dest):
        unit = dest / "systemd/crabby-guest-sync.service"
        lines = unit.read_text().splitlines()
        lines = ["#" + ln if ln.startswith("ExecStart=")
                 else ln for ln in lines]
        lines.append("ExecStart=/bin/true")
        # Move the real ExecStart into [Service] position is
        # unnecessary: needles must not count from comments
        # wherever the replacement sits.
        unit.write_text("\n".join(lines) + "\n")
    proc = checker_fixture(tmp, "unit-comment", comment_unit_needle)
    check(proc.returncode == 1,
          "checker does not count unit needles in comments")

    def comment_script_needle(dest):
        script = dest / "crabby-guest-sync.sh"
        script.write_text(script.read_text().replace(
            '"$agent_bin" clipboard --from',
            '#"$agent_bin" clipboard --from'))
    proc = checker_fixture(tmp, "script-comment",
                           comment_script_needle)
    check(proc.returncode == 1,
          "checker does not count script code needles in comments")

    def writable(dest):
        (dest / "crabby-guest-sync.sh").chmod(0o777)
        (dest / "systemd/crabby-guest-agent.service").chmod(0o666)
    proc = checker_fixture(tmp, "writable", writable)
    check(proc.returncode == 1,
          "checker refuses world-writable script/unit")

    def no_shebang(dest):
        script = dest / "crabby-guest-sync.sh"
        script.write_text(script.read_text().replace(
            "#!/bin/sh", "# not a shebang", 1))
    proc = checker_fixture(tmp, "shebang", no_shebang)
    check(proc.returncode == 1, "checker pins #!/bin/sh shebang")

    def control_chars(dest):
        script = dest / "crabby-guest-sync.sh"
        with script.open("a") as fh:
            fh.write("# \x1b[31mred\u202eevil\r\n")
    proc = checker_fixture(tmp, "control", control_chars)
    check(proc.returncode == 1,
          "checker refuses ESC/bidi/CR in sync script")

    def eval_evasion(dest):
        script = dest / "crabby-guest-sync.sh"
        with script.open("a") as fh:
            fh.write("e''val \"$1\"\ns''h -c \"$1\"\n")
    proc = checker_fixture(tmp, "eval-evasion", eval_evasion)
    check(proc.returncode == 1,
          "checker refuses quote-split eval / sh -c")

    def readme_comment(dest):
        (dest / "README.md").write_text(
            "<!-- systemctl --user never run these as root "
            "no live QEMU crabby-guest-sync.sh --once "
            "window-control --apply wayland "
            "window-control --apply hyprland title-matched -->\n"
            "# empty\n")
    proc = checker_fixture(tmp, "readme-comment", readme_comment)
    check(proc.returncode == 1,
          "checker does not count README needles in HTML comments")


# ---------- sync script fixtures ----------

FAKE_AGENT = r'''#!/usr/bin/env python3
import os, pathlib, sys, time
args = sys.argv[1:]
def val(flag):
    return args[args.index(flag) + 1] if flag in args else None
clip = pathlib.Path(os.environ["FAKE_CLIP"])
if args and args[0] == "window-control":
    log = os.environ.get("FAKE_WC_LOG")
    if log:
        with open(log, "a") as fh:
            fh.write(" ".join(args) + "\n")
    sys.exit(0)
if args and args[0] == "drag-drop":
    if os.environ.get("FAKE_DRAG_FAIL"):
        sys.stderr.write("\x1b[31mboom\nFAKELOG forged\n")
        sys.exit(1)
    sys.exit(0)
if args and args[0] == "feed":
    if os.environ.get("FAKE_SWAP_CONTROL_FIFO"):
        seam = pathlib.Path(os.environ["FAKE_CONTROL_SEAM"])
        seam.unlink()
        os.mkfifo(seam)
    out = val("--out")
    feed = os.environ.get("FAKE_FEED", "513\tNative\tfocused\n")
    pathlib.Path(out).write_text(feed)
    sys.exit(0)
if "--apply" in args:
    if os.environ.get("FAKE_SWAP_APPLIED_LINK") \
            and "--execute" not in args:
        applied = pathlib.Path(os.environ["FAKE_APPLIED"])
        applied.unlink(missing_ok=True)
        applied.symlink_to(os.environ["FAKE_VICTIM"])
    if val("--apply") in ("x11", "wayland") \
            and "--execute" in args:
        clip.write_bytes(pathlib.Path(val("--seam")).read_bytes())
        time.sleep(0.3)
    sys.exit(0)
if args and args[0] == "clipboard" and val("--from") \
        in ("x11", "wayland"):
    pathlib.Path(val("--out")).write_bytes(clip.read_bytes())
    sys.exit(0)
src, out = val("--input"), val("--out")
data = pathlib.Path(src).read_bytes() if src else b""
pathlib.Path(out).write_bytes(data)
'''

FAKE_XCLIP = r'''#!/bin/sh
mode=${FAKE_XCLIP_MODE:-normal}
for a in "$@"; do
  if [ "$a" = -o ]; then
    case $mode in
      partial-fail) printf 'partial'; exit 1 ;;
      missing) exit 127 ;;
      swap-applied-dir)
        rm -f "$FAKE_APPLIED"; mkdir "$FAKE_APPLIED"
        printf 'guest new'; exit 0 ;;
      *) cat "$FAKE_CLIP"; exit 0 ;;
    esac
  fi
  if [ "$a" = -i ]; then cat > "$FAKE_CLIP"; exit 0; fi
done
exit 2
'''

FAKE_WMCTRL = r'''#!/bin/sh
echo "$@" >> "$FAKE_WMCTRL_LOG"
echo '0x1 0 host Title'
'''


class Fixture:
    def __init__(self, tmp):
        self.tmp = tmp
        self.bindir = tmp / "bin"
        self.bindir.mkdir()
        self.agent = self.bindir / "crabby-guest-agent"
        self.agent.write_text(FAKE_AGENT)
        self.agent.chmod(0o755)
        self.xclip = self.bindir / "xclip"
        self.xclip.write_text(FAKE_XCLIP)
        self.xclip.chmod(0o755)
        self.wmctrl = self.bindir / "wmctrl"
        self.wmctrl.write_text(FAKE_WMCTRL)
        self.wmctrl.chmod(0o755)
        self.clip = tmp / "clip"
        self.clip.write_text("guest hello")
        self.wmctrl_log = tmp / "wmctrl.log"
        self.wmctrl_log.write_text("")
        self.wc_log = tmp / "wc.log"
        self.wc_log.write_text("")
        self.env = dict(os.environ)
        self.env.update({
            "FAKE_CLIP": str(self.clip),
            "FAKE_WMCTRL_LOG": str(self.wmctrl_log),
            "FAKE_WC_LOG": str(self.wc_log),
            "CRABBY_GUEST_XCLIP_BIN": str(self.xclip),
            "CRABBY_GUEST_WMCTRL_BIN": str(self.wmctrl),
        })
        # Keep auto-detect out of explicit-flag runs.
        for key in ("SWAYSOCK", "HYPRLAND_INSTANCE_SIGNATURE",
                    "WAYLAND_DISPLAY", "DISPLAY"):
            self.env.pop(key, None)

    def sync(self, state, feed="none", clip="none", extra=(),
             env_extra=None, execute=True):
        env = dict(self.env)
        if env_extra:
            env.update(env_extra)
        args = [str(SCRIPT), "--once", "--state-dir", str(state),
                "--feed", feed, "--clipboard", clip,
                "--drag-drop", "none",
                "--agent-bin", str(self.agent), *extra]
        if execute:
            args.append("--execute")
        return run(args, env=env)


def sync_tests(tmp):
    fx = Fixture(tmp)

    # Canonical numerics: leading-zero interval is octal in
    # shell arithmetic (0100 -> 64ms, below the 100ms floor).
    proc = run([str(SCRIPT), "--interval-ms", "0100"],
               env=fx.env)
    check(proc.returncode == 2,
          "sync refuses leading-zero --interval-ms 0100",
          f"rc{proc.returncode}")
    proc = run([str(SCRIPT), "--help", "--bogus"], env=fx.env)
    check(proc.returncode == 2,
          "sync --help does not mask later unknown argument")
    proc = run([str(SCRIPT), "--once", "--loop", "--help"],
               env=fx.env)
    check(proc.returncode == 2,
          "sync --help does not mask --once/--loop conflict")

    # State dir through a symlinked parent: refusal must
    # happen before mkdir/chmod side effects in the victim.
    victim = tmp / "victim"
    victim.mkdir()
    link = tmp / "parent-link"
    link.symlink_to(victim, target_is_directory=True)
    proc = fx.sync(link / "sub")
    check(proc.returncode == 1 and not (victim / "sub").exists(),
          "sync refuses symlinked state parent before creating "
          "anything through it", f"rc{proc.returncode}")

    # Dot-dot component escapes the named root.
    escape = tmp / "a" / ".." / "escaped-state"
    proc = fx.sync(escape)
    check(proc.returncode != 0
          and not (tmp / "escaped-state").exists(),
          "sync refuses .. component in --state-dir",
          f"rc{proc.returncode}")

    # Agent binary through a symlinked parent dir.
    binlink = tmp / "bin-link"
    binlink.symlink_to(fx.bindir, target_is_directory=True)
    state = tmp / "state-agent-link"
    proc = run([str(SCRIPT), "--once", "--execute",
                "--state-dir", str(state), "--feed", "none",
                "--clipboard", "none", "--drag-drop", "none",
                "--agent-bin",
                str(binlink / "crabby-guest-agent")], env=fx.env)
    check(proc.returncode == 1,
          "sync refuses agent binary via symlinked parent",
          f"rc{proc.returncode}")

    # Clipboard reader partial output + failure must not
    # publish a partial clipboard as genuine.
    state = tmp / "state-partial"
    state.mkdir()
    (state / "clipboard.seam").write_text("seam before")
    proc = fx.sync(state, clip="xclip",
                   env_extra={"FAKE_XCLIP_MODE": "partial-fail"})
    check(proc.returncode == 1
          and (state / "clipboard.seam").read_text()
          == "seam before",
          "sync refuses partial clipboard reader output on "
          "reader failure", f"rc{proc.returncode}")
    # Reader missing (127, empty) is not "no owner" success.
    proc = fx.sync(state, clip="xclip",
                   env_extra={"FAKE_XCLIP_MODE": "missing"})
    check(proc.returncode == 1,
          "sync reports missing clipboard reader, not silent "
          "success", f"rc{proc.returncode}")

    # Applied copy must not follow a symlink swapped in
    # during apply validation (victim truncation).
    state = tmp / "state-applied-link"
    state.mkdir()
    (state / "clipboard.seam").write_text("host bytes")
    victim_file = tmp / "victim-file"
    victim_file.write_text("victim intact")
    proc = fx.sync(
        state, clip="xclip",
        env_extra={"FAKE_SWAP_APPLIED_LINK": "1",
                   "FAKE_APPLIED": str(state / "clipboard.applied"),
                   "FAKE_VICTIM": str(victim_file)})
    applied = state / "clipboard.applied"
    check(proc.returncode == 0
          and victim_file.read_text() == "victim intact"
          and applied.is_file() and not applied.is_symlink()
          and applied.read_text() == "host bytes",
          "sync applied-copy replaces swapped symlink instead "
          "of truncating its target", f"rc{proc.returncode}")

    # Publish with applied swapped to a directory: failure
    # must surface, not false success with echo state lost.
    state = tmp / "state-publish-dir"
    state.mkdir()
    (state / "clipboard.seam").write_text("old seam")
    (state / "clipboard.applied").write_text("old seam")
    proc = fx.sync(
        state, clip="xclip",
        env_extra={"FAKE_XCLIP_MODE": "swap-applied-dir",
                   "FAKE_APPLIED": str(state / "clipboard.applied")})
    check(proc.returncode == 1,
          "sync publish failure (applied is a directory) is "
          "reported, not false success", f"rc{proc.returncode}")

    # Window control: leading-zero wid is octal to printf
    # (010 -> 0x8, the wrong window); refuse whole.
    state = tmp / "state-wid-octal"
    state.mkdir()
    (state / "window-control.seam").write_text(
        "#session sess-1\n1\tclose\t010\n")
    fx.wmctrl_log.write_text("")
    proc = fx.sync(state, feed="wmctrl")
    check(proc.returncode == 1
          and "-i" not in fx.wmctrl_log.read_text(),
          "sync refuses leading-zero window id (octal trap)",
          f"rc{proc.returncode} log={fx.wmctrl_log.read_text()!r}")
    # Leading-zero seq likewise non-canonical.
    (state / "window-control.seam").write_text(
        "#session sess-1\n01\tclose\t42\n")
    proc = fx.sync(state, feed="wmctrl")
    check(proc.returncode == 1
          and "-i" not in fx.wmctrl_log.read_text(),
          "sync refuses leading-zero window-control seq")

    # Malformed applied state must fail closed, never reset
    # to zero and replay close requests.
    state = tmp / "state-applied-bogus"
    state.mkdir()
    (state / "window-control.seam").write_text(
        "#session sess-1\n1\tclose\t42\n")
    (state / "window-control.applied").write_text("sess-1 bogus\n")
    fx.wmctrl_log.write_text("")
    proc = fx.sync(state, feed="wmctrl")
    check(proc.returncode == 1
          and "-i" not in fx.wmctrl_log.read_text()
          and (state / "window-control.applied").read_text()
          == "sess-1 bogus\n",
          "sync malformed window-control applied state refuses "
          "instead of replaying", f"rc{proc.returncode}")
    # Oversized applied seq silently skipped everything rc0.
    (state / "window-control.applied").write_text(
        "sess-1 99999999999999999999\n")
    proc = fx.sync(state, feed="wmctrl")
    check(proc.returncode == 1
          and "-i" not in fx.wmctrl_log.read_text(),
          "sync oversized applied seq refuses instead of "
          "silent rc0 skip", f"rc{proc.returncode}")

    # Control seam swapped to a FIFO mid-cycle (during feed)
    # is not "absent": refuse, do not report success.
    state = tmp / "state-control-fifo"
    state.mkdir()
    (state / "window-control.seam").write_text(
        "#session sess-1\n1\tfocus\t42\n")
    proc = fx.sync(
        state, feed="x11",
        env_extra={"FAKE_SWAP_CONTROL_FIFO": "1",
                   "FAKE_CONTROL_SEAM":
                   str(state / "window-control.seam")})
    check(proc.returncode == 1,
          "sync refuses non-regular window-control seam "
          "swapped in mid-cycle", f"rc{proc.returncode}")

    # Duplicate feed id with different titles: identity is
    # ambiguous, first-wins title guess must not apply.
    state = tmp / "state-dup-feed"
    state.mkdir()
    (state / "window-control.seam").write_text(
        "#session sess-1\n1\tclose\t513\n")
    fx.wc_log.write_text("")
    proc = fx.sync(
        state, feed="wayland",
        env_extra={"FAKE_FEED":
                   "513\tFirst Title\tfocused\n"
                   "513\tSecond Title\n"})
    check(proc.returncode == 0
          and fx.wc_log.read_text() == ""
          and "unapplied" in proc.stderr,
          "sync duplicate feed id title is unapplied, not "
          "first-wins guessed",
          f"rc{proc.returncode} log={fx.wc_log.read_text()!r}")

    # Agent error text must not inject terminal escapes or
    # forged log lines into sync's stderr.
    state = tmp / "state-log-inject"
    proc = run([str(SCRIPT), "--once", "--execute",
                "--state-dir", str(state), "--feed", "none",
                "--clipboard", "none", "--drag-drop", "watch",
                "--window-control", "none",
                "--agent-bin", str(fx.agent)],
               env={**fx.env, "FAKE_DRAG_FAIL": "1"})
    check(proc.returncode == 1 and "\x1b" not in proc.stderr
          and "\nFAKELOG" not in proc.stderr,
          "sync sanitizes agent error excerpt (no ESC / forged "
          "log line)", repr(proc.stderr))

    # Sanity: a normal cycle still works end to end.
    state = tmp / "state-normal"
    fx.clip.write_text("guest hello")
    proc = fx.sync(state, feed="wmctrl", clip="xclip")
    check(proc.returncode == 0
          and (state / "clipboard.seam").read_text()
          == "guest hello"
          and stat.S_IMODE(state.stat().st_mode) == 0o700,
          "sync normal fake-tool cycle still succeeds",
          f"rc{proc.returncode} {proc.stderr}")


def main():
    with tempfile.TemporaryDirectory(
            prefix="guest-proof46-") as td:
        tmp = pathlib.Path(td)
        (tmp / "checker").mkdir()
        (tmp / "sync").mkdir()
        checker_tests(tmp / "checker")
        sync_tests(tmp / "sync")
    print(f"{CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        print("failures: " + "; ".join(FAILURES))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
