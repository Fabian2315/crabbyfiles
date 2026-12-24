#!/usr/bin/env python3
"""Prose-vs-code drift checker for the distro docs.

The dated sections of docs/DISTRO.md are a build log: counts and
claims there were true when written and are not re-checked.
What must never drift is the *current-state* prose a reader
acts on today:

- the `<!-- current-state:start -->` blocks in docs/DISTRO.md
  and docs/DISTRO_INSTALLER.md,
- packaging/distro/README.md and packaging/distro/PERSISTENCE.md
  (current-state documents end to end),
- the header comment of packaging/distro/build-iso.sh.

Checked against the tree, not against other prose:

- every "<n> binaries" claim in those surfaces equals the
  packaging/suite-apps.tsv catalog count;
- the crabby-installer "<n> tests" claim equals the #[test]
  count in crates/crabby-installer/src/;
- no stale claim survives in a current surface (installer "not
  in prototype", CI "not added yet", "GRUB splash unthemed",
  persistence "design only", Firefox shipped, ...);
- required honest claims are present and backed by files:
  installer dry-run, persistence setup refused with no --yes,
  opt-in LUKS persistent entry, QEMU persistence harness +
  fixtures exist and are named in the docs, LUKS QEMU harness
  implemented but green ISO run still owed, and
  real-USB proof still owed, manual-only CI with the
  persistence boot test behind an explicit dispatch input;
- no stale workflow draft (*.yml.draft) survives under
  packaging/ beside the landed workflow;
- mechanism strings agree across hook/probe/harness/docs
  (persistence-encryption=luks, the CRABBY_PERSIST_* markers,
  first-boot-done), and the package list really carries
  live-boot and really omits xterm/firefox.

Usage: check-doc-drift.py [--root DIR] [--self-test]
--self-test copies the checked surfaces to a temp tree, proves
the clean tree passes and that a mutated binary count and a
reintroduced stale claim are both caught.
Exit 1 with one line per drift.
"""
import os
import pathlib
import re
import stat
import sys
import tempfile

CURRENT_BLOCK = re.compile(
    r"<!-- current-state:start -->(.*?)<!-- current-state:end -->", re.S)


def strip_html_comments(text):
    """Visible prose only: a required claim (or a correct count)
    hidden in an HTML comment is not current-state prose a
    reader acts on. An unterminated comment hides the rest."""
    out, rest = [], text
    while True:
        start = rest.find("<!--")
        if start < 0:
            out.append(rest)
            return "".join(out)
        out.append(rest[:start])
        end = rest.find("-->", start + 4)
        if end < 0:
            return "".join(out)
        rest = rest[end + 3:]


def code_only(text):
    """Shell/YAML code with comments removed (quote-aware for
    inline comments): mechanism markers spelled in a header
    comment prove nothing about what the script does."""
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        quote, cut = None, len(line)
        for i, ch in enumerate(line):
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "#" and i > 0 and line[i - 1] in " \t":
                cut = i
                break
        lines.append(line[:cut])
    return "\n".join(lines)


STALE = [
    "two-boot",
    "guest-probe-owed",
    "per-app icons do not exist",
    "pr #289",
    "pr #290",
    "not in prototype",
    "not added yet",
    "no installer",
    "grub splash unthemed",
    "design only",
    "not enabled in the iso",
    "ci-distro-iso.yml.draft",
    "firefox esr (optional",
    "when the crabby shell layer exists",
    "tint2",
]

# (file, required substrings, case-insensitive)
REQUIRED = [
    ("packaging/distro/README.md",
     ["dry-run", "qemu-persistence-test.sh", "fixtures",
      "persistence setup is refused", "not a public distro"]),
    ("packaging/distro/PERSISTENCE.md",
     ["/home/crabby union", "persistence-encryption=luks",
      "qemu-persistence-test.sh", "fixtures/persistence",
      "no `--yes`", "real usb",
      "green run against a built iso still owed",
      "fail closed"]),
    ("docs/DISTRO.md",
     ["dry-run", "qemu-persistence-test.sh", "current state"]),
    ("docs/DISTRO_INSTALLER.md",
     ["dry-run only", "qemu-persistence-test.sh", "execute_real"]),
]


MAX_READ = 1024 * 1024


def read(root, rel, problems=None):
    """Bounded UTF-8 read; None when missing/unreadable.

    Unreadable (oversized, non-UTF-8, IO error) is a listed
    problem, never a traceback and never silently treated as
    an empty surface that could pass.
    """
    path = root / rel
    # O_NONBLOCK + fstat regular-file check: a fifo planted at a
    # checked surface (or swapped in after a stat) must refuse,
    # never hang the checker on open. Symlink-to-regular is
    # still followed, as before.
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        if problems is not None:
            problems.append(f"{rel}: unreadable ({exc.strerror or exc})")
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            if problems is not None:
                problems.append(f"{rel}: refusing to read "
                                "non-regular file")
            return None
        chunks, total = [], 0
        while total < MAX_READ + 1:
            chunk = os.read(fd, min(65536, MAX_READ + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    except OSError as exc:
        if problems is not None:
            problems.append(f"{rel}: unreadable ({exc.strerror or exc})")
        return None
    finally:
        os.close(fd)
    if len(data) > MAX_READ:
        if problems is not None:
            problems.append(f"{rel}: over {MAX_READ} bytes, refusing")
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        if problems is not None:
            problems.append(f"{rel}: not valid UTF-8")
        return None


def current_surfaces(root, problems=None):
    """(name, text) for every prose surface that must be current."""
    surfaces = []
    for rel in ("docs/DISTRO.md", "docs/DISTRO_INSTALLER.md"):
        text = read(root, rel, problems)
        if text is None:
            surfaces.append((rel, None))
            continue
        blocks = CURRENT_BLOCK.findall(text)
        surfaces.append((rel + " [current-state block]",
                         strip_html_comments("\n".join(blocks))
                         if blocks else None))
    for rel in ("packaging/distro/README.md",
                "packaging/distro/PERSISTENCE.md",
                "packaging/distro/fixtures/README.md"):
        text = read(root, rel, problems)
        surfaces.append((rel, strip_html_comments(text)
                         if text is not None else None))
    # Script headers are current-state prose too: harness usage,
    # ack values and marker contracts live there and drifted
    # before (stale ack value, stale PR numbers, two-boot).
    for rel in ("packaging/distro/build-iso.sh",
                "packaging/distro/qemu-install-test.sh",
                "packaging/distro/qemu-persistence-test.sh",
                "packaging/distro/qemu-powerloss-test.sh",
                "packaging/distro/live-build/config/includes.chroot"
                "/usr/local/bin/crabby-persistence-setup"):
        text = read(root, rel, problems)
        header = None
        if text is not None:
            header = "\n".join(l for l in text.splitlines()
                               if l.startswith("#"))
        surfaces.append((rel + " [header]", header))
    return surfaces


def check(root):
    problems = []

    def fail(msg):
        problems.append(msg)

    # --- ground truth from the tree ---
    catalog = read(root, "packaging/suite-apps.tsv", problems)
    if catalog is None:
        return problems or ["packaging/suite-apps.tsv missing"]
    binaries = sum(1 for line in catalog.splitlines()
                   if line.strip() and not line.startswith("#")
                   and not line.startswith("id\t"))
    installer_tests = 0
    src = root / "crates/crabby-installer/src"
    if src.is_dir():
        for rs in sorted(src.rglob("*.rs")):
            text = read(root, rs.relative_to(root).as_posix(), problems)
            installer_tests += (text or "").count("#[test]")

    surfaces = current_surfaces(root, problems)
    for name, text in surfaces:
        if text is None:
            fail(f"{name}: missing file or current-state block")
            continue
        for claim in re.findall(
                r"(?<![0-9])([0-9]{1,9})[ \t\r\n-]+binaries(?![0-9])",
                text, re.I):
            if int(claim) != binaries:
                fail(f"{name}: claims {claim} binaries, "
                     f"catalog has {binaries}")
        lowered = " ".join(text.lower().split())
        for stale in STALE:
            if stale in lowered:
                fail(f"{name}: stale claim {stale!r} in current prose")

    # At least one surface must state the count, so deleting the
    # claim cannot silently pass.
    if not any(text and re.search(
            rf"(?<![0-9]){binaries}[ \t\r\n-]+binaries(?![0-9])",
            text, re.I) for _, text in surfaces):
        fail(f"no current surface states the catalog count "
             f"({binaries} binaries)")

    # Installer test count claim (whole doc: its Tests section
    # is current-state prose even outside the block).
    installer_doc = read(root, "docs/DISTRO_INSTALLER.md", problems) or ""
    claims = re.findall(
        r"cargo test -p crabby-installer` — (?<![0-9])([0-9]{1,9}) (?:tests|`#\[test\]` in `src/`)",
        installer_doc)
    if not claims:
        fail("docs/DISTRO_INSTALLER.md: no installer test-count claim")
    # Every claim, not just the first: a stacked second claim
    # (union-merge artifact) stale-passes if only claims[0]
    # is compared. Digit caps keep a several-thousand-digit
    # claim from tripping int()'s conversion limit as a
    # traceback instead of a listed drift.
    for claim in claims:
        if int(claim) != installer_tests:
            fail(f"docs/DISTRO_INSTALLER.md: claims {claim} installer "
                 f"tests, source has {installer_tests} #[test]")

    for rel, needles in REQUIRED:
        text = read(root, rel, problems)
        if text is None:
            fail(f"{rel}: missing")
            continue
        lowered = " ".join(
            strip_html_comments(text).lower().split())
        for needle in needles:
            if needle.lower() not in lowered:
                fail(f"{rel}: required claim missing: {needle!r}")

    # --- claims backed by files / mechanism strings ---
    hook = code_only(read(
        root, "packaging/distro/live-build/config/hooks/normal/"
        "0910-crabby-boot-menu.hook.binary", problems) or "")
    if "persistence persistence-encryption=luks" not in hook:
        fail("boot-menu hook no longer derives the LUKS persistent entry "
             "the docs describe")
    probe = code_only(read(
        root, "packaging/distro/live-build/config/includes.chroot"
        "/usr/local/bin/crabby-boot-smoke", problems) or "")
    harness = read(root, "packaging/distro/qemu-persistence-test.sh", problems)
    if harness is not None:
        harness = code_only(harness)
    if harness is None:
        fail("packaging/distro/qemu-persistence-test.sh missing "
             "(docs name it as the persistence QEMU harness)")
        harness = ""
    for marker in ("CRABBY_PERSIST_WRITE_OK", "CRABBY_PERSIST_CHECK_OK",
                   "CRABBY_PERSIST_ABSENT_OK", "CRABBY_PERSIST_FAIL"):
        if marker not in probe:
            fail(f"guest probe does not emit {marker}")
        if marker not in harness:
            fail(f"QEMU persistence harness does not assert {marker}")
    if "first-boot-done" not in probe:
        fail("guest probe no longer checks the first-boot-done marker")
    for rel in ("packaging/distro/fixtures/persistence/persistence.conf",
                "packaging/distro/fixtures/boot-menu/grub.cfg",
                "packaging/distro/fixtures/boot-menu/isolinux-live.cfg",
                "packaging/distro/check-persistence.py"):
        if read(root, rel, problems) is None:
            fail(f"{rel} missing (docs/validator reference it)")
    fixture = read(root, "packaging/distro/fixtures/persistence/"
                         "persistence.conf", problems)
    if fixture is not None and fixture != "/home/crabby union\n":
        fail("persistence fixture conf is not exactly the home-only line")

    # A workflow draft beside the real workflow drifts silently
    # (the removed ci-distro-iso.yml.draft still pinned
    # checkout@v4, no read-only permissions, and the obsolete
    # host build path). Drafts are not a surface: delete or land.
    packaging = root / "packaging"
    if packaging.is_dir():
        for draft in sorted(packaging.rglob("*.y*ml.draft")):
            fail(f"{draft.relative_to(root)}: stale workflow draft; "
                 f"the landed workflow is the only copy")

    workflow = code_only(
        read(root, ".github/workflows/distro-iso.yml", problems) or "")
    if "workflow_dispatch" not in workflow:
        fail("distro-iso.yml is no longer manual-dispatch (docs say it is)")
    if "qemu-boot-test.sh" not in workflow:
        fail("distro-iso.yml no longer QEMU-boot-tests (docs say it does)")
    if "qemu-persistence-test.sh" in workflow \
            and "run_persistence" not in workflow:
        fail("persistence QEMU test runs in CI without the explicit "
             "run_persistence dispatch input the docs promise")

    packages = read(root, "packaging/distro/live-build/config/"
                          "package-lists/crabby.list.chroot", problems) or ""
    pkg_lines = {l.split("#", 1)[0].strip() for l in packages.splitlines()
                 if l.split("#", 1)[0].strip()}
    if "live-boot" not in pkg_lines:
        fail("package list lost live-boot (persistence mechanism)")
    for banned in ("xterm", "firefox", "firefox-esr"):
        if any(p == banned or p.startswith(banned + "/")
               or p.startswith(banned + ":") or p.startswith(banned + "=")
               for p in pkg_lines):
            fail(f"package list ships {banned} (docs say it does not)")

    build = code_only(
        read(root, "packaging/distro/build-iso.sh", problems) or "")
    bootappends = re.findall(r"--bootappend-live\s+\"([^\"]*)\"", build) + \
        re.findall(r"--bootappend-live\s+'([^']*)'", build)
    if any("persistence" in b or "crabby.smoke" in b for b in bootappends):
        fail("default bootappend carries persistence/smoke "
             "(docs promise opt-in only)")

    return list(dict.fromkeys(problems))


SELF_TEST_FILES = [
    "packaging/suite-apps.tsv",
    "docs/DISTRO.md",
    "docs/DISTRO_INSTALLER.md",
    "packaging/distro/README.md",
    "packaging/distro/PERSISTENCE.md",
    "packaging/distro/build-iso.sh",
    "packaging/distro/qemu-persistence-test.sh",
    "packaging/distro/qemu-install-test.sh",
    "packaging/distro/qemu-powerloss-test.sh",
    "packaging/distro/fixtures/README.md",
    "packaging/distro/live-build/config/includes.chroot"
    "/usr/local/bin/crabby-persistence-setup",
    "packaging/distro/check-persistence.py",
    "packaging/distro/fixtures/persistence/persistence.conf",
    "packaging/distro/fixtures/boot-menu/grub.cfg",
    "packaging/distro/fixtures/boot-menu/isolinux-live.cfg",
    "packaging/distro/live-build/config/hooks/normal/"
    "0910-crabby-boot-menu.hook.binary",
    "packaging/distro/live-build/config/includes.chroot"
    "/usr/local/bin/crabby-boot-smoke",
    "packaging/distro/live-build/config/package-lists/crabby.list.chroot",
    ".github/workflows/distro-iso.yml",
]


def self_test(root):
    with tempfile.TemporaryDirectory() as tmp:
        tree = pathlib.Path(tmp)
        # Bounded reads, never copyfile: a fifo/huge surface in
        # the checked tree hung or filled the temp tree before
        # check() ever got to refuse it.
        for rel in SELF_TEST_FILES:
            dest = tree / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            problems = []
            text = read(root, rel, problems)
            assert text is not None, \
                f"self-test surface unreadable: {problems or rel}"
            dest.write_text(text)
        src = tree / "crates/crabby-installer/src"
        src.mkdir(parents=True)
        rs_files = []
        for rs in (root / "crates/crabby-installer/src").rglob("*.rs"):
            rs_files.append(rs)
            assert len(rs_files) <= 10000, \
                "self-test installer src has too many .rs files"
        for rs in rs_files:
            rel = rs.relative_to(root).as_posix()
            dest = src / rs.relative_to(
                root / "crates/crabby-installer/src")
            dest.parent.mkdir(parents=True, exist_ok=True)
            problems = []
            text = read(root, rel, problems)
            assert text is not None, \
                f"self-test source unreadable: {problems or rel}"
            dest.write_text(text)

        clean = check(tree)
        assert not clean, f"self-test clean tree drifted: {clean}"

        readme = tree / "packaging/distro/README.md"
        original = readme.read_text()
        mutated = re.sub(r"\d+ binaries", "999 binaries", original, count=1)
        assert mutated != original, "self-test found no count to mutate"
        readme.write_text(mutated)
        caught = check(tree)
        assert any("999 binaries" in p for p in caught), \
            f"self-test missed a wrong binary count: {caught}"

        readme.write_text(original + "\nInstaller: not in prototype.\n")
        caught = check(tree)
        assert any("stale claim" in p for p in caught), \
            f"self-test missed a stale claim: {caught}"

        readme.write_bytes(b"\xff\xfe not utf-8\n")
        caught = check(tree)
        assert any("not valid UTF-8" in p for p in caught), \
            f"self-test missed non-UTF-8 surface: {caught}"

        readme.write_text(original)
        if hasattr(os, "mkfifo"):
            readme.unlink()
            os.mkfifo(readme)
            caught = check(tree)
            assert any("non-regular" in p for p in caught), \
                f"self-test missed fifo surface: {caught}"
            readme.unlink()
            readme.write_text(original)

        # Mechanism markers in comments prove nothing: commenting
        # out the LUKS derivation / probe emit lines (headers
        # still spell the markers) must be caught.
        hook = tree / ("packaging/distro/live-build/config/hooks/"
                       "normal/0910-crabby-boot-menu.hook.binary")
        hook_original = hook.read_text()
        hook.write_text("\n".join(
            "# " + line if "persistence persistence-encryption=luks"
            in line else line
            for line in hook_original.splitlines()) + "\n")
        caught = check(tree)
        assert any("LUKS" in p for p in caught), \
            f"self-test missed commented-out LUKS derivation: {caught}"
        hook.write_text(hook_original)

        probe = tree / ("packaging/distro/live-build/config/"
                        "includes.chroot/usr/local/bin/crabby-boot-smoke")
        probe_original = probe.read_text()
        probe.write_text("\n".join(
            "# " + line if "emit_and_poweroff" in line
            and "CRABBY_PERSIST" in line else line
            for line in probe_original.splitlines()) + "\n")
        caught = check(tree)
        assert any("guest probe does not emit" in p for p in caught), \
            f"self-test missed comment-only probe markers: {caught}"
        probe.write_text(probe_original)

        # A wrong count with doubled spacing / capitalised noun
        # is still a wrong current-state claim.
        readme.write_text(original + "\n999  Binaries shipped.\n")
        caught = check(tree)
        assert any("999" in p and "binaries" in p.lower()
                   for p in caught), \
            f"self-test missed respaced binary count: {caught}"
        readme.write_text(original)

        draft = tree / "packaging/distro/ci-distro-iso.yml.draft"
        draft.write_text("name: stale draft\n")
        caught = check(tree)
        assert any("stale workflow draft" in p for p in caught), \
            f"self-test missed a workflow draft: {caught}"
    print("doc-drift self-test: clean tree passes, wrong count, "
          "stale claim, non-UTF-8/fifo surface and workflow draft caught")
    return 0


def main():
    args = sys.argv[1:]
    root = pathlib.Path(__file__).resolve().parents[2]
    self_test_flag = False
    seen_root = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--root":
            if seen_root or i + 1 >= len(args) or not args[i + 1] \
                    or args[i + 1].startswith("--"):
                print("usage: check-doc-drift.py [--root DIR] "
                      "[--self-test]", file=sys.stderr)
                return 2
            seen_root = True
            root = pathlib.Path(args[i + 1])
            i += 2
        elif arg == "--self-test":
            if self_test_flag:
                print("usage: check-doc-drift.py [--root DIR] "
                      "[--self-test]", file=sys.stderr)
                return 2
            self_test_flag = True
            i += 1
        else:
            print(f"check-doc-drift.py: unknown argument {arg!r}",
                  file=sys.stderr)
            print("usage: check-doc-drift.py [--root DIR] "
                  "[--self-test]", file=sys.stderr)
            return 2
    if self_test_flag:
        # Clean failure, never a traceback: a drifted tree (e.g.
        # the installer test count, owned elsewhere) is a listed
        # FAIL with rc1, not an assert crash.
        try:
            return self_test(root)
        except (AssertionError, OSError) as exc:
            print(f"FAIL: doc-drift self-test: {exc}")
            return 1
    problems = check(root)
    for problem in problems:
        print(f"FAIL: doc drift: {problem}")
    if problems:
        return 1
    print("doc drift: current-state prose matches catalog, tests, "
          "hook, probe, harness, workflow and package list")
    return 0


if __name__ == "__main__":
    sys.exit(main())
