#!/usr/bin/env python3
"""Offline regressions for check-doc-links.py. Run with plain python3."""
import importlib.util
import io
import random
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_doc_links", HERE / "check-doc-links.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class MarkdownLinks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.write("README.md", "# Root\n")
        self.write("CONTRIBUTING.md", "# Contribute\n")

    def write(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        return path

    def check(self):
        return checker.check(self.root)

    def test_relative_and_same_file_anchors(self):
        self.write("docs/guide.md", "# Getting Started!\n\n## Café & tea\n")
        self.write("README.md", "# Root\n[relative](docs/guide.md#getting-started)\n"
                   "[unicode](docs/guide.md#caf%C3%A9--tea)\n[local](#root)\n")
        self.assertEqual(self.check(), [])
        self.write("README.md", "# Root\n[broken](docs/guide.md#not-found)\n")
        self.assertEqual(self.check(), [
            ("README.md", 2, "docs/guide.md#not-found", "anchor #not-found does not exist")
        ])

    def test_duplicate_heading_suffixes_include_literal_collisions(self):
        source = "# Setup\n# Setup-1\n## Setup\n### Setup\n"
        self.assertEqual(checker.anchors(source), {"setup", "setup-1", "setup-2", "setup-3"})
        self.write("docs/guide.md", source)
        self.write("README.md", "[second duplicate](docs/guide.md#setup-2)\n"
                   "[missing duplicate](docs/guide.md#setup-4)\n")
        self.assertEqual(self.check(), [
            ("README.md", 2, "docs/guide.md#setup-4", "anchor #setup-4 does not exist")
        ])

    def test_setext_inline_formatting_and_explicit_anchor(self):
        self.write("docs/guide.md", "Getting **started**\n============\n"
                   "## Using `snake_case` & _emphasis_\n<a id=\"custom\"></a>\n")
        self.write("README.md", "[setext](docs/guide.md#getting-started)\n"
                   "[inline](docs/guide.md#using-snake_case--emphasis)\n"
                   "[explicit](docs/guide.md#custom)\n")
        self.assertEqual(self.check(), [])

    def test_fenced_code_and_inline_code_are_excluded(self):
        self.write("README.md", "# Real\n````md\n# Fake\n```\n"
                   "[not a link](fake1.md)\n````\n"
                   "~~~md\n[fake](fake2.md)\n~~~\n"
                   "`[inline](fake3.md)`\n<!-- [comment](fake4.md) -->\n"
                   "[valid target](#real)\n[actual failure](missing.md)\n")
        self.assertEqual(self.check(), [
            ("README.md", 13, "missing.md", "file or directory does not exist")
        ])
        self.assertEqual(checker.anchors((self.root / "README.md").read_text()), {"real"})

    def test_fences_in_blockquotes_and_literal_escaped_brackets(self):
        text = ("# Head\n> ```markdown\n> [example](not-a-real-file.md)\n"
                "> ```\n"
                r"\[literal](missing.md)" "\n"
                "[existing](#head) ordinary ](not-a-real-file.md)\n"
                "> [quoted broken link](really-missing.md)\n")
        self.write("README.md", text)
        self.assertEqual(self.check(), [
            ("README.md", 7, "really-missing.md", "file or directory does not exist")
        ])

    def test_inline_code_underscore_and_nested_linked_image(self):
        self.write("docs/pic.png", "")
        self.write("docs/guide.md", "## Use `_name_`\n")
        self.write("README.md", "[![picture](docs/pic.png)](docs/guide.md#use-_name_)\n")
        self.assertEqual(self.check(), [])
        self.assertEqual(list(checker.links("[![alt](image.png)](guide.md)")), [
            (1, "image.png"), (1, "guide.md")
        ])

    def test_inline_code_comment_marker_does_not_hide_links(self):
        self.write("README.md", "`<!--` [failure](missing.md)\n"
                   "<!-- [ignored](ignored.md) -->\n"
                   "[next](another.md)\n")
        self.assertEqual(self.check(), [
            ("README.md", 1, "missing.md", "file or directory does not exist"),
            ("README.md", 3, "another.md", "file or directory does not exist"),
        ])

    def test_images_relative_paths_escaped_parentheses_and_spaces(self):
        self.write("docs/img/a (b).svg", "<svg/>")
        self.write("docs/img/photo.png", "")
        self.write("docs/guide.md", "![img](img/photo.png)\n"
                   "![escaped](img/a%20%28b%29.svg)\n"
                   "![angle](<img/a (b).svg>)\n"
                   "![missing](img/not-there.png \"caption\")\n")
        self.assertEqual(self.check(), [
            ("docs/guide.md", 4, "img/not-there.png", "file or directory does not exist")
        ])

    def test_reference_links_and_nested_parentheses(self):
        self.write("docs/a(b).md", "# Content\n")
        self.write("README.md", "[read][ref]\n[ref]: docs/a(b).md#content \"title\"\n"
                   "[inline](docs/a(b).md#content \"title\")\n"
                   "[bad][unknown]\n[unknown]: docs/unknown.md\n")
        self.assertEqual(self.check(), [
            ("README.md", 5, "docs/unknown.md", "file or directory does not exist")
        ])

    def test_footnote_definitions_preserve_inline_links(self):
        self.write("docs/guide.md", "# Heading\n")
        self.write("README.md", "[^1]: See the guide.\n"
                   "[^2]: See [valid](docs/guide.md#heading).\n"
                   "[^3]: See [broken](missing.md).\n"
                   "[ref]: docs/guide.md#heading\n")
        self.assertEqual(self.check(), [
            ("README.md", 3, "missing.md", "file or directory does not exist")
        ])

    def test_external_urls_and_fragments_in_non_markdown_assets(self):
        self.write("docs/image.svg", "<svg/>")
        self.write("README.md", "[https](https://example.invalid/missing)\n"
                   "[http](http://example.invalid)\n[scheme-relative](//example.invalid/x)\n"
                   "[email](mailto:example@example.invalid)\n[asset](docs/image.svg#fragment)\n"
                   "[top](#)\n")
        self.assertEqual(self.check(), [])

    def test_repository_escape_is_never_followed(self):
        self.write("README.md", "[outside](../other.md)\n[encoded](%2e%2e/other.md)\n")
        failures = self.check()
        self.assertEqual(len(failures), 2)
        self.assertTrue(all("escapes repository" in error[3] for error in failures))

    def test_symlink_escape_does_not_read_target(self):
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        target = Path(elsewhere.name) / "secret.md"
        target.write_text("# Not for the checker", encoding="utf-8")
        try:
            (self.root / "other.md").symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        self.write("README.md", "[outside](other.md#not-for-the-checker)\n")
        self.assertEqual(self.check(), [
            ("README.md", 1, "other.md#not-for-the-checker", "path escapes repository or is invalid")
        ])

    def test_exit_status_and_deterministic_diagnostic(self):
        self.write("docs/a.md", "[broken](absent.svg)\n")
        out = io.StringIO()
        with patch.object(checker, "ROOT", self.root), redirect_stdout(out):
            self.assertEqual(checker.main(), 1)
        self.assertIn("docs/a.md:1 -> absent.svg", out.getvalue())
        self.write("docs/a.md", "# Valid\n")
        with patch.object(checker, "ROOT", self.root), redirect_stdout(io.StringIO()):
            self.assertEqual(checker.main(), 0)

    def test_malformed_and_truncated_markdown_does_not_raise(self):
        rng = random.Random(919)
        source = "# Head\n[link](<file%20name.md#head>)\n~~~\n![alt](abc)\n"
        alphabet = "()[]<>!\\`~# %\n"
        for length in range(len(source) + 1):
            list(checker.links(source[:length]))
            checker.anchors(source[:length])
        for _ in range(100):
            noisy = "".join(rng.choice(alphabet) for _ in range(100))
            list(checker.links(noisy))
            checker.anchors(noisy)
        # One very long unmatched run should not cause regex backtracking.
        self.assertEqual(list(checker.links("`" * 20000)), [])


if __name__ == "__main__":
    unittest.main()
