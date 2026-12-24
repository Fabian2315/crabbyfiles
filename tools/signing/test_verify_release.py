#!/usr/bin/env python3
"""Tests for verify-release.sh (stdlib unittest).

Run: python3 tools/signing/test_verify_release.py
The verifier must be at parity with generate-sha256sums.py: sums
files the generator refuses to write or --check (empty, duplicate,
malformed, path-like names) must not verify, while CRLF endings
and uppercase hashes from Windows tooling are normalized.
"""

import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "verify-release.sh"


class VerifyReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "a.zip").write_bytes(b"alpha")
        (self.dir / "b.exe").write_bytes(b"beta")
        self.hashes = {
            name: hashlib.sha256((self.dir / name).read_bytes()).hexdigest()
            for name in ("a.zip", "b.exe")
        }

    def tearDown(self):
        self.tmp.cleanup()

    def run_verify(self, sums_text):
        (self.dir / "SHA256SUMS.txt").write_bytes(sums_text.encode())
        return subprocess.run(
            ["sh", str(SCRIPT), str(self.dir)],
            capture_output=True, text=True)

    def good(self):
        return "".join(f"{h}  {n}\n" for n, h in sorted(self.hashes.items()))

    def test_good_sums_pass(self):
        self.assertEqual(self.run_verify(self.good()).returncode, 0)

    def test_crlf_and_uppercase_normalized(self):
        text = self.good().upper().replace("A.ZIP", "a.zip").replace(
            "B.EXE", "b.exe").replace("\n", "\r\n")
        self.assertEqual(self.run_verify(text).returncode, 0)

    def test_binary_marker_separator(self):
        text = self.good().replace("  a.zip", " *a.zip")
        self.assertEqual(self.run_verify(text).returncode, 0)

    def test_empty_sums_refused(self):
        proc = self.run_verify("")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("no assets", proc.stderr)

    def test_comment_only_sums_refused(self):
        self.assertEqual(self.run_verify("# nothing\n").returncode, 1)

    def test_duplicate_entry_refused(self):
        line = f"{self.hashes['a.zip']}  a.zip\n"
        proc = self.run_verify(self.good() + line)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("DUPLICATE", proc.stdout)

    def test_trailing_junk_field_refused(self):
        text = self.good().replace("  a.zip\n", "  a.zip extra\n")
        self.assertEqual(self.run_verify(text).returncode, 1)

    def test_path_like_name_refused(self):
        text = self.good() + f"{self.hashes['a.zip']}  ../a.zip\n"
        self.assertEqual(self.run_verify(text).returncode, 1)

    def test_short_hash_refused(self):
        text = self.good().replace(self.hashes["a.zip"], "abcd")
        self.assertEqual(self.run_verify(text).returncode, 1)

    def test_cr_inside_line_is_not_crlf_normalization(self):
        # Only a trailing CR (CRLF) is normalized: a CR inside the
        # hash/name must not be deleted into a valid-looking line.
        text = self.good().replace("  a.zip", "  a\r.zip")
        self.assertEqual(self.run_verify(text).returncode, 1)
        text = self.good().replace(self.hashes["a.zip"],
                                   self.hashes["a.zip"][:32] + "\r"
                                   + self.hashes["a.zip"][32:])
        self.assertEqual(self.run_verify(text).returncode, 1)

    def test_unlisted_trailing_newline_name_not_echoed_raw(self):
        # Command substitution strips trailing newlines, so a
        # planted "evil\n" filename used to slip the control-char
        # check and forge report lines.
        (self.dir / "evil\n").write_bytes(b"x")
        proc = self.run_verify(self.good())
        self.assertEqual(proc.returncode, 1)
        self.assertIn("control-char filename", proc.stdout)
        self.assertNotIn("UNLISTED evil", proc.stdout)

    def test_malformed_line_not_echoed_raw(self):
        proc = self.run_verify(self.good() + "\x1b[31mFORGED\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("MALFORMED", proc.stdout)
        self.assertNotIn("\x1b", proc.stdout)

    def test_sums_name_control_char_refused(self):
        proc = self.run_args(str(self.dir), "SHA256SUMS.txt\nOK forged")
        self.assertEqual(proc.returncode, 2)

    def test_mismatch_and_unlisted_still_fail(self):
        text = f"{'0' * 64}  a.zip\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("MISMATCH", proc.stdout)
        self.assertIn("UNLISTED b.exe", proc.stdout)


    def run_args(self, *args):
        (self.dir / "SHA256SUMS.txt").write_bytes(self.good().encode())
        return subprocess.run(
            ["sh", str(SCRIPT), *args], capture_output=True, text=True)

    def test_extra_argument_refused(self):
        proc = self.run_args(str(self.dir), "SHA256SUMS.txt", "extra")
        self.assertEqual(proc.returncode, 2)

    def test_sums_name_traversal_refused(self):
        for name in ("../SHA256SUMS.txt", "sub/SHA256SUMS.txt", "/etc/passwd", ".."):
            proc = self.run_args(str(self.dir), name)
            self.assertEqual(proc.returncode, 2, name)

    def test_symlinked_sums_refused(self):
        outside = Path(self.tmp.name).parent / "outside-sums.txt"
        # Place the real sums outside the release dir and link in.
        rel = self.dir / "rel"
        rel.mkdir()
        for name in ("a.zip", "b.exe"):
            (rel / name).write_bytes((self.dir / name).read_bytes())
        outside.write_bytes(self.good().encode())
        try:
            (rel / "SHA256SUMS.txt").symlink_to(outside)
            proc = subprocess.run(["sh", str(SCRIPT), str(rel)],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
        finally:
            outside.unlink(missing_ok=True)

    def test_symlinked_listed_asset_fails(self):
        (self.dir / "a.zip").unlink()
        (self.dir / "a.zip").symlink_to(self.dir / "b.exe")
        # Hash matches b.exe content via a sums entry for a.zip.
        text = f"{self.hashes['b.exe']}  a.zip\n{self.hashes['b.exe']}  b.exe\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("SYMLINK  a.zip", proc.stdout)

    def test_dangling_unlisted_symlink_fails(self):
        (self.dir / "stray.zip").symlink_to(self.dir / "nope.zip")
        proc = self.run_verify(self.good())
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UNLISTED stray.zip", proc.stdout)

    def test_explicit_bare_sums_name_passes(self):
        proc = self.run_args(str(self.dir), "SHA256SUMS.txt")
        self.assertEqual(proc.returncode, 0)

    def test_oversized_sums_refused_whole(self):
        # Past the generator's 1 MiB cap: refuse, never parse a
        # truncated prefix that could hide later entries.
        text = self.good() + "#" + "A" * (1024 * 1024) + "\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("larger than 1048576 bytes", proc.stderr)

    def test_huge_single_line_refused_without_stalling(self):
        text = "#" + "A" * (8 * 1024 * 1024) + "\n" + self.good()
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("larger than 1048576 bytes", proc.stderr)

    def test_too_many_entries_refused(self):
        lines = "".join(
            f"{self.hashes['a.zip']}  asset{i}.zip\n" for i in range(1025))
        proc = self.run_verify(lines)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("more than 1024 assets", proc.stderr)


    def test_unlisted_dotfile_and_dotfifo_fail(self):
        (self.dir / ".hidden").write_bytes(b"secret")
        proc = self.run_verify(self.good())
        self.assertEqual(proc.returncode, 1)
        self.assertIn("UNLISTED .hidden", proc.stdout)
        (self.dir / ".hidden").unlink()
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.dir / ".fifo")
            proc = self.run_verify(self.good())
            self.assertEqual(proc.returncode, 1)
            self.assertIn("UNLISTED .fifo", proc.stdout)

    def test_listed_dotfile_passes(self):
        (self.dir / ".hidden").write_bytes(b"secret")
        text = self.good() + (
            f"{hashlib.sha256(b'secret').hexdigest()}  .hidden\n")
        self.assertEqual(self.run_verify(text).returncode, 0)

    def test_symlinked_release_dir_refused(self):
        (self.dir / "SHA256SUMS.txt").write_bytes(self.good().encode())
        link = self.dir.parent / (self.dir.name + "-link")
        link.symlink_to(self.dir, target_is_directory=True)
        try:
            for arg in (str(link), str(link) + "/"):
                proc = subprocess.run(["sh", str(SCRIPT), arg],
                                      capture_output=True, text=True)
                self.assertEqual(proc.returncode, 2, arg)
                self.assertIn("symlink", proc.stderr)
        finally:
            link.unlink()


    def test_zero_byte_casefold_and_control_names_fail(self):
        # Zero-byte asset: empty digest verified cleanly before.
        (self.dir / "a.zip").write_bytes(b"")
        text = (f"{hashlib.sha256(b'').hexdigest()}  a.zip\n"
                f"{self.hashes['b.exe']}  b.exe\n")
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("EMPTY", proc.stdout)
        # Case-folded duplicate entries collide on extraction.
        (self.dir / "a.zip").write_bytes(b"alpha")
        (self.dir / "A.zip").write_bytes(b"alpha")
        text = self.good() + f"{self.hashes['a.zip']}  A.zip\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("differs only by case", proc.stdout)
        (self.dir / "A.zip").unlink()
        # Control-char listed name: malformed, never echoed raw.
        text = self.good() + f"{self.hashes['a.zip']}  \x1b[31mevil.zip\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("\x1b", proc.stdout)


    def test_glob_name_cannot_hide_unlisted_and_self_list_fails(self):
        # A wildcard entry must not pattern-match the unlisted
        # scan and pass a stray asset.
        (self.dir / "stray.zip").write_bytes(b"stray")
        text = self.good() + f"{self.hashes['a.zip']}  *.zip\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("MALFORMED", proc.stdout)
        (self.dir / "stray.zip").unlink()
        text = self.good() + f"{self.hashes['a.zip']}  SHA256SUMS.txt\n"
        proc = self.run_verify(text)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("lists itself", proc.stdout)


if __name__ == "__main__":
    unittest.main()
