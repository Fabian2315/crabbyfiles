#!/usr/bin/env python3
"""Tests for validate-iss.py and the winget draft placeholders.

The real crabbyfiles.iss must pass static validation on Linux;
mutated fixture copies must fail for each drift class the
validator claims to catch (missing referenced file, unknown
component/task/type, duplicate component, bad AppId, missing
build output under --require-binaries, unknown sweep exe).
Also pins the winget draft as clearly-marked placeholders:
DO-NOT-SUBMIT + UNSIGNED + UNPUBLISHED headers, REPLACE_WITH
URL/hash (never a real-looking one), version == .iss AppVersion.

This proves nothing about ISCC or Windows; see
docs/INSTALLER_VERIFICATION.md. Stdlib unittest only.
Run: python3 packaging/windows/test_validate_iss.py
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "packaging/windows/validate-iss.py"
ISS = ROOT / "packaging/windows/crabbyfiles.iss"


def run_validator(root, *extra):
    return subprocess.run(
        [sys.executable, str(VALIDATOR), "--root", str(root), *extra],
        text=True, capture_output=True)


class RealIssTests(unittest.TestCase):
    def test_real_iss_passes_and_disclaims_iscc(self):
        proc = run_validator(ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ISCC compile and Windows install NOT proven",
                      proc.stdout)
        self.assertIn("build outputs match the catalog", proc.stdout)

    def test_require_binaries_fails_without_build_outputs(self):
        # A fresh checkout has no target/release suite exes; the
        # flag must name them instead of silently passing. (If a
        # developer machine happens to have them all, skip.)
        if (ROOT / "target/release/crabbyfiles.exe").is_file():
            self.skipTest("build outputs present on this machine")
        proc = run_validator(ROOT, "--require-binaries")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("crabbyfiles.exe", proc.stdout)


class FixtureTests(unittest.TestCase):
    """Mutated minimal repo: only what the validator reads."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(
            prefix="crabby-iss-fixture-")
        self.root = pathlib.Path(self.tmp.name)
        for rel in ("packaging/windows/crabbyfiles.iss",
                    "packaging/suite-apps.tsv",
                    "crates/app/Cargo.toml",
                    "LICENSE", "README.md",
                    "docs/USER_GUIDE.md", "docs/SHELL_INTEGRATION.md",
                    "assets/icons/crabbyfiles.ico"):
            dest = self.root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, dest)
        self.iss = self.root / "packaging/windows/crabbyfiles.iss"
        self.original = self.iss.read_text()

    def tearDown(self):
        self.tmp.cleanup()

    def mutate(self, old, new):
        self.assertIn(old, self.original)
        self.iss.write_text(self.original.replace(old, new, 1))

    def assert_fails(self, needle):
        proc = run_validator(self.root)
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        self.assertIn(needle, proc.stdout)

    def test_fixture_passes_unmutated(self):
        proc = run_validator(self.root)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_missing_referenced_repo_file(self):
        (self.root / "docs/USER_GUIDE.md").unlink()
        self.assert_fails("docs/USER_GUIDE.md")

    def test_unknown_component_reference(self):
        self.mutate("Components: apps\\terminal\nSource: \"{#RepoRoot}"
                    "\\target\\release\\crabby-text-editor.exe\"",
                    "Components: apps\\termnial\nSource: \"{#RepoRoot}"
                    "\\target\\release\\crabby-text-editor.exe\"")
        self.assert_fails("unknown Component")

    def test_unknown_task_and_type(self):
        self.mutate("Tasks: desktopicon", "Tasks: desktopicn")
        self.assert_fails("unknown Task")
        self.mutate("Types: full compact custom; Flags: fixed",
                    "Types: full compact custm; Flags: fixed")
        self.assert_fails("unknown Type")

    def test_duplicate_component(self):
        self.mutate('Name: "apps\\browser"',
                    'Name: "apps\\archive"')
        self.assert_fails("duplicate")

    def test_bad_app_id_and_version_drift(self):
        self.mutate("AppId={{8F3A2C41", "AppId={8F3A2C41")
        self.assert_fails("AppId")
        self.mutate('#define AppVersion "0.2.0"',
                    '#define AppVersion "0.2.1"')
        self.assert_fails("crates/app/Cargo.toml")

    def test_absolute_source_and_flag_typo(self):
        self.mutate('Source: "{#RepoRoot}\\LICENSE"',
                    'Source: "C:\\\\LICENSE"')
        self.assert_fails("absolute source")
        self.mutate("Flags: ignoreversion restartreplace",
                    "Flags: ignoreversion restartreplac")
        self.assert_fails("not in the allowed Files set")

    def test_sweep_names_unknown_exe(self):
        self.mutate("RemoveIfDeselected('apps\\terminal', "
                    "'crabby-terminal.exe'",
                    "RemoveIfDeselected('apps\\terminal', "
                    "'crabby-termnial.exe'")
        self.assert_fails("does not install")

    def test_icon_without_ico_magic(self):
        (self.root / "assets/icons/crabbyfiles.ico").write_bytes(
            b"not an icon")
        self.assert_fails("ICO magic")

    def test_require_binaries_passes_with_stub_outputs(self):
        release = self.root / "target/release"
        release.mkdir(parents=True)
        for line in (ROOT / "packaging/suite-apps.tsv") \
                .read_text().splitlines():
            if line and not line.startswith(("#", "id\t")):
                (release / (line.split("\t")[1] + ".exe")) \
                    .write_bytes(b"MZ stub")
        (release / "crabby_shell.dll").write_bytes(b"MZ stub")
        proc = run_validator(self.root, "--require-binaries")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_traversal_under_app_refused(self):
        # {app}\..\..\evil starts with {app} but installs,
        # launches, or recursively deletes outside the app dir.
        self.mutate('Source: "{#RepoRoot}\\LICENSE"; '
                    'DestDir: "{app}"',
                    'Source: "{#RepoRoot}\\LICENSE"; '
                    'DestDir: "{app}\\..\\..\\evil"')
        self.assert_fails("escapes {app}")
        self.mutate('Type: dirifempty; Name: "{app}\\docs"',
                    'Type: filesandordirs; '
                    'Name: "{app}\\..\\..\\*"')
        self.assert_fails("recursive delete must stay")
        self.mutate('Source: "{#RepoRoot}\\LICENSE"; '
                    'DestDir: "{app}"; Flags: ignoreversion',
                    'Source: "{#RepoRoot}\\LICENSE"; '
                    'DestDir: "{app}"; '
                    'DestName: "..\\..\\evil.exe"; '
                    'Flags: ignoreversion')
        self.assert_fails("DestName")

    def test_duplicate_param_and_case_variant_setup_key(self):
        self.mutate('Source: "{#RepoRoot}\\LICENSE"',
                    'Source: "{#RepoRoot}\\LICENSE"; '
                    'source: "{#RepoRoot}\\README.md"')
        self.assert_fails("duplicate parameter")
        self.iss.write_text(self.original.replace(
            "[Setup]\n", "[Setup]\nappversion=9.9.9\n", 1))
        self.assert_fails("duplicate key")

    def test_malformed_catalog_row_is_clean_failure(self):
        tsv = self.root / "packaging/suite-apps.tsv"
        tsv.write_text(tsv.read_text() + "row-without-tabs\n")
        proc = run_validator(self.root)
        self.assertEqual(proc.returncode, 1,
                         proc.stdout + proc.stderr)
        self.assertIn("malformed catalog row", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)


    def test_arch_substring_icon_traversal_case_duplicate(self):
        self.mutate("ArchitecturesAllowed=x64compatible",
                    "ArchitecturesAllowed=x64compatible arm64")
        self.assert_fails("exactly")
        self.mutate('Name: "{group}\\Crabby Archive"',
                    'Name: "{group}\\..\\..\\Startup\\Crabby Archive"')
        self.assert_fails("plain name under")
        # Inno names are case-insensitive: CORE duplicates core.
        self.iss.write_text(self.original.replace(
            'Name: "apps\\browser"', 'Name: "APPS\\ARCHIVE"', 1))
        self.assert_fails("duplicate")


    def test_backslash_escaped_and_unbalanced_quotes(self):
        # Inno doubles quotes inside a value; \" aborted ISCC
        # ("Mismatched or misplaced quotes") and broke the
        # Packaging workflow on main while validation passed.
        self.mutate('""Open with""', '\\"Open with\\"')
        self.assert_fails("backslash-escaped quote")
        self.mutate('GroupDescription: "Shell integration:"; '
                    'Flags: unchecked\n\n[Files]',
                    'GroupDescription: "Shell integration:; '
                    'Flags: unchecked\n\n[Files]')
        self.assert_fails("unbalanced double quotes")

    def test_conditional_entry_and_late_define(self):
        # A [Files] entry inside #ifexist is conditional in
        # ISCC; counting it as unconditional shipped an
        # installer missing that binary.
        self.iss.write_text(self.original.replace(
            'Source: "{#RepoRoot}\\target\\release\\'
            'crabby-terminal.exe"',
            '#ifexist "definitely-not-here-xyz"\n'
            'Source: "{#RepoRoot}\\target\\release\\'
            'crabby-terminal.exe"', 1) + "\n#endif\n")
        self.assert_fails("conditional")
        # Defines are sequential in ISCC: use before #define
        # must not resolve from a later definition.
        self.iss.write_text(self.original.replace(
            "[Setup]\n", "[Setup]\nAppPublisherURL={#LateUrl}\n",
            1) + '\n#define LateUrl "https://example.com"\n')
        self.assert_fails("LateUrl")


class WingetDraftTests(unittest.TestCase):
    def test_draft_is_clearly_unsigned_unpublished_placeholder(self):
        draft = ROOT / "packaging/windows/winget/draft-0.2.0"
        files = sorted(draft.glob("*.yaml"))
        self.assertEqual(len(files), 3)
        for path in files:
            text = path.read_text()
            for marker in ("DO NOT SUBMIT", "UNSIGNED",
                           "UNPUBLISHED", "PackageVersion: 0.2.0"):
                self.assertIn(marker, text, f"{path.name}: {marker}")
        installer = (draft /
                     "RoshanKumarSingh.CrabbyFiles.installer.yaml") \
            .read_text()
        self.assertIn("InstallerUrl: REPLACE_WITH_PUBLISHED_"
                      "HTTPS_URL_OF_crabbyfiles-0.2.0-setup.exe",
                      installer)
        self.assertIn("InstallerSha256: REPLACE_WITH_SHA256_OF_"
                      "PUBLISHED_SETUP_EXE", installer)
        self.assertNotIn("https://github.com/crabbyfiles/crabbyfiles/"
                         "releases/download", installer)


if __name__ == "__main__":
    unittest.main(verbosity=2)
