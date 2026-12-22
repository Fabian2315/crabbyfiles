#!/usr/bin/env python3
"""Seeded false-ready regressions for app_manifest.py (proof 15b+16).

Every case here passed (or crashed) on the pre-15b checker while the
website/listing facts were stale, wrong, or fabricated; each was
demonstrated against the old code before the fix. Offline, stdlib
only. Run: python3 tools/app-manifest/test_app_manifest.py
(or: python3 tools/app-manifest/app_manifest.py test). Proof round
16 cases: every one passed on the pre-16 checker -- an app could be
deleted, claim a signed release/live page/registered default
handler, ship an empty icon and 0-byte screenshots, or point at a
crate whose entry file builds nothing.
"""
import binascii
import copy
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "app_manifest", HERE / "app_manifest.py")
am = importlib.util.module_from_spec(spec)
spec.loader.exec_module(am)

REAL, LOAD_ERRORS = am.load_manifests()
README = (am.ROOT / "README.md").read_text(encoding="utf-8")
CATALOG = (am.ROOT / "packaging/suite-apps.tsv").read_text(encoding="utf-8")


def _png_1x1():
    ihdr = b"IHDR" + (1).to_bytes(4, "big") + (1).to_bytes(4, "big") \
        + bytes([8, 2, 0, 0, 0])
    return (b"\x89PNG\r\n\x1a\n" + (13).to_bytes(4, "big") + ihdr
            + (binascii.crc32(ihdr) & 0xFFFFFFFF).to_bytes(4, "big"))


PNG_1X1 = _png_1x1()


def mutated(slug, fn):
    manifests = copy.deepcopy(REAL)
    fn(manifests[slug][1], manifests)
    errors, _warnings = am.validate(manifests)
    return errors


class RealTree(unittest.TestCase):
    def test_real_tree_is_clean(self):
        self.assertEqual(LOAD_ERRORS, [])
        self.assertEqual(len(REAL), 19)
        errors, warnings = am.validate(copy.deepcopy(REAL))
        self.assertEqual((errors, warnings), ([], []))
        self.assertEqual(am.check_readme_table(REAL, README), [])
        self.assertEqual(am.check_suite_catalog(REAL, CATALOG), [])
        self.assertEqual(am.check_roster(REAL), [])
        self.assertEqual(am.check_entry_points(REAL), [])


class ScreenshotsAndIcon(unittest.TestCase):
    def test_screenshots_repo_root(self):
        errors = mutated("archive", lambda m, _a: m["website"].update(
            screenshots_dir="."))
        self.assertTrue(any("screenshots_dir" in e for e in errors), errors)

    def test_screenshots_other_apps_gallery(self):
        errors = mutated("archive", lambda m, a: m["website"].update(
            screenshots_dir=a["pdf"][1]["website"]["screenshots_dir"]))
        self.assertTrue(any("already claimed" in e for e in errors), errors)

    def test_screenshots_missing_is_error_not_warning(self):
        errors = mutated("archive", lambda m, _a: m["website"].update(
            screenshots_dir="screenshots/apps/no-such-app"))
        self.assertTrue(any("screenshots_dir" in e for e in errors), errors)

    def test_icon_other_apps_icon(self):
        errors = mutated("archive", lambda m, a: m["app"].update(
            icon_master=a["pdf"][1]["app"]["icon_master"]))
        self.assertTrue(any("already claimed" in e for e in errors), errors)

    def test_icon_noncanonical_alias_path(self):
        errors = mutated("archive", lambda m, _a: m["app"].update(
            icon_master="assets/icons/../icons/suite/crabby-archive.svg"))
        self.assertTrue(any("icon_master" in e for e in errors), errors)

    def test_crate_alias_path(self):
        errors = mutated("archive", lambda m, _a: m["binary"].update(
            crate_path="crates/./crabby-archive"))
        self.assertTrue(any("crate_path" in e for e in errors), errors)

    def test_nul_path_is_error_not_crash(self):
        errors = mutated("archive", lambda m, _a: m["website"].update(
            screenshots_dir="screenshots/apps/ar\x00chive"))
        self.assertTrue(any("screenshots_dir" in e for e in errors), errors)

    def test_accent_duplicate_and_lowercase(self):
        errors = mutated("archive", lambda m, a: m["app"].update(
            accent=a["pdf"][1]["app"]["accent"]))
        self.assertTrue(any("accent" in e for e in errors), errors)
        errors = mutated("archive", lambda m, _a: m["app"].update(
            accent=m["app"]["accent"].lower()))
        self.assertTrue(any("accent" in e for e in errors), errors)


class CopyMasking(unittest.TestCase):
    def test_pitch_bidi_and_padding(self):
        errors = mutated("archive", lambda m, _a: m["app"].update(
            pitch="  Fast\u202earchive tool for everyone!!  "))
        self.assertTrue(any("pitch" in e for e in errors), errors)

    def test_pitch_markdown_link_injection(self):
        errors = mutated("archive", lambda m, _a: m["app"].update(
            pitch="Fast archive tool [free](https://example.invalid) now"))
        self.assertTrue(any("pitch" in e for e in errors), errors)

    def test_blank_short_description(self):
        errors = mutated("archive", lambda m, _a: m["listing"].update(
            short_description=" "))
        self.assertTrue(any("short_description" in e for e in errors), errors)

    def test_keywords_case_blank_duplicates(self):
        errors = mutated("archive", lambda m, _a: m["listing"].update(
            keywords=["Zip", "zip", " ", ""]))
        self.assertTrue(any("keyword" in e for e in errors), errors)

    def test_name_trailing_space_spoof(self):
        errors = mutated("archive", lambda m, _a: m["app"].update(
            name="Crabby Archive "))
        self.assertTrue(any("name" in e for e in errors), errors)

    def test_padded_long_description(self):
        def fn(m, _a):
            m["listing"]["long_description_status"] = "hand-written"
            m["listing"]["long_description"] = "word " * 50
        errors = mutated("archive", fn)
        self.assertTrue(any("distinct words" in e for e in errors), errors)

    def test_placeholder_honest_limit(self):
        errors = mutated("archive", lambda m, _a: m["limits"].update(
            honest_limits=["Not released.", "not released. "]))
        self.assertTrue(any("honest_limits" in e for e in errors), errors)

    def test_platform_order_shuffle(self):
        errors = mutated("archive", lambda m, _a: m["platforms"].update(
            targets=["macos", "windows"]))
        self.assertTrue(any("canonical order" in e for e in errors), errors)


class ReadmeMasking(unittest.TestCase):
    ROW = next(line for line in README.splitlines(keepends=True)
               if "/apps/archive)" in line)

    def test_row_hidden_in_html_comment(self):
        masked = README.replace(self.ROW, "<!--\n" + self.ROW + "-->\n")
        errors = am.check_readme_table(REAL, masked)
        self.assertTrue(any("no app-table row" in e for e in errors), errors)

    def test_row_hidden_in_code_fence(self):
        masked = README.replace(self.ROW, "```\n" + self.ROW + "```\n")
        errors = am.check_readme_table(REAL, masked)
        self.assertTrue(any("no app-table row" in e for e in errors), errors)

    def test_row_alt_text_and_onerror_injection(self):
        masked = README.replace(
            'crabby-archive.svg" width="28" alt=""',
            'crabby-archive.svg" width="28" alt="Crabby PDF" onerror="x"')
        errors = am.check_readme_table(REAL, masked)
        self.assertTrue(errors)

    def test_extra_or_drifted_app_rows_are_rejected(self):
        drifted = self.ROW.replace("**Crabby Archive**", "**Crabby Archiver**")
        self.assertNotEqual(drifted, self.ROW)
        cases = (
            (README + '| <img src="x.svg"> | **Fake** | row |\n',
             "malformed app-table row"),
            (README + "\n" + self.ROW, "duplicate app-table row for archive"),
            (README.replace(self.ROW, drifted, 1), "archive name is"),
        )
        for readme, expected in cases:
            with self.subTest(expected=expected):
                errors = am.check_readme_table(REAL, readme)
                self.assertTrue(any(expected in error for error in errors),
                                errors)


class CatalogClaims(unittest.TestCase):
    def test_duplicate_binary_extra_row(self):
        extra = ("zzz\tcrabby-archive\tZ\tapps\tX\tc\tfalse\tG\t\tk\t\t"
                 "crabby-archive\tfalse\n")
        errors = am.check_suite_catalog(REAL, CATALOG + extra)
        self.assertTrue(any("claimed by both" in e for e in errors), errors)

    def test_blank_binary_extra_row(self):
        extra = "zzz\t\tZ\tapps\tX\tc\tfalse\tG\t\tk\t\t\tfalse\n"
        errors = am.check_suite_catalog(REAL, CATALOG + extra)
        self.assertTrue(any("whitespace-free" in e for e in errors), errors)


class TempTree(unittest.TestCase):
    """Fixtures needing a synthetic repo root (svg, entry point, links)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.old_root, self.old_apps = am.ROOT, am.APPS_DIR
        am.ROOT = self.root
        am.APPS_DIR = self.root / "apps"

    def tearDown(self):
        am.ROOT, am.APPS_DIR = self.old_root, self.old_apps
        self.tmp.cleanup()

    def manifest(self, icon_text, shots=("-light.png", "-dark.png",
                                         "-glass.png")):
        crate = self.root / "crates/crabby-x"
        (crate / "src").mkdir(parents=True, exist_ok=True)
        (crate / "src/main.rs").write_text("fn main() {}\n")
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "crabby-x"\nversion = "0.1.0"\n')
        icon = self.root / "assets/icons/crabby-x.svg"
        icon.parent.mkdir(parents=True, exist_ok=True)
        icon.write_text(icon_text)
        gallery = self.root / "screenshots/apps/x"
        gallery.mkdir(parents=True, exist_ok=True)
        for name in shots:
            (gallery / ("x" + name)).write_bytes(PNG_1X1)
        m = copy.deepcopy(REAL["archive"][1])
        m["app"].update(name="Crabby X", slug="x", accent="#112233",
                        icon_master="assets/icons/crabby-x.svg")
        m["binary"].update(package_id="crabby-x",
                           crate_path="crates/crabby-x",
                           crate_name="crabby-x", binary_name="crabby-x")
        m["website"].update(path="/apps/x",
                            screenshots_dir="screenshots/apps/x")
        m["listing"].update(page_url="https://crabbyfiles.com/apps/x")
        m["release"].update(tag_prefix="x-v", update_channel="x-stable",
                            current_version="0.1.0")
        return {"x": (self.root / "apps/x/app.toml", m)}

    GOOD_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
                '<rect x="2" y="2" width="60" height="60"/></svg>')

    def test_good_temp_manifest_passes(self):
        errors, _ = am.validate(self.manifest(self.GOOD_SVG))
        self.assertEqual(errors, [])

    def test_script_bearing_icon_refused(self):
        svg = self.GOOD_SVG.replace(
            "</svg>", "<script>alert(1)</script></svg>")
        errors, _ = am.validate(self.manifest(svg))
        self.assertTrue(any("script" in e for e in errors), errors)

    def test_non_svg_icon_refused(self):
        errors, _ = am.validate(self.manifest("<html>not an icon</html>"))
        self.assertTrue(any("icon_master" in e for e in errors), errors)

    def test_screenshots_missing_glass_trio(self):
        errors, _ = am.validate(self.manifest(
            self.GOOD_SVG, shots=("-light.png", "-dark.png")))
        self.assertTrue(any("trio" in e for e in errors), errors)

    def test_entry_point_required_features_not_default(self):
        manifests = self.manifest(self.GOOD_SVG)
        cargo = self.root / "crates/crabby-x/Cargo.toml"
        cargo.write_text(
            '[package]\nname = "crabby-x"\nversion = "0.1.0"\n'
            '[[bin]]\nname = "crabby-x"\npath = "src/main.rs"\n'
            'required-features = ["never-default"]\n'
            '[features]\nnever-default = []\n')
        errors = am.check_entry_points(manifests)
        self.assertTrue(any("required-features" in e for e in errors),
                        errors)

    def test_symlinked_manifest_refused(self):
        app = self.root / "apps/x"
        app.mkdir(parents=True)
        outside = self.root / "outside.toml"
        outside.write_text('schema_version = 1\n')
        os.symlink(outside, app / "app.toml")
        manifests, errors = am.load_manifests()
        self.assertEqual(manifests, {})
        self.assertTrue(any("symlinked" in e for e in errors), errors)

    def test_hardlinked_generated_refused(self):
        manifests = self.manifest(self.GOOD_SVG)
        out = self.root / "apps/x/generated"
        out.mkdir(parents=True)
        for name, content in am.generated_files(manifests["x"][1]).items():
            (out / name).write_text(content)
        self.assertEqual(am.check_generated(manifests), [])
        os.link(out / "website-page.json", self.root / "alias.json")
        errors = am.check_generated(manifests)
        self.assertTrue(any("hardlinked" in e for e in errors), errors)
        problem = am.check_generate_destination(
            "x", ["website-page.json", "listing-metadata.json"])
        self.assertTrue(problem and "hardlinked" in problem, problem)


class RosterAndClaims(unittest.TestCase):
    def test_deleted_app_fails_roster(self):
        subset = {k: v for k, v in REAL.items() if k != "archive"}
        errors = am.check_roster(subset)
        self.assertTrue(any("archive" in e and "missing" in e
                            for e in errors), errors)

    def test_tier_name_category_drift_fails_roster(self):
        manifests = copy.deepcopy(REAL)
        manifests["archive"][1]["app"].update(
            tier=3, name="Crabby Zebra", category="calculator")
        errors = am.check_roster(manifests)
        self.assertEqual(len(errors), 3, errors)

    def test_unreached_claims_refused(self):
        def fn(m, _a):
            m["platforms"]["status"] = "released-signed"
            m["website"]["page_status"] = "live"
            m["associations"]["status"] = "registered"
            m["associations"]["default_for"] = ["zip"]
        errors = mutated("archive", fn)
        for needle in ("platforms.status", "page_status",
                       "associations.status", "default_for"):
            self.assertTrue(any(needle in e for e in errors),
                            (needle, errors))

    def test_files_claims_pinned_both_ways(self):
        errors = mutated("files", lambda m, _a: (
            m["platforms"].update(
                status="not-yet-standalone-released"),
            m["website"].update(page_status="planned")))
        self.assertTrue(any("platforms.status" in e for e in errors),
                        errors)
        self.assertTrue(any("page_status" in e for e in errors),
                        errors)

    def test_empty_owner_todo_refused(self):
        errors = mutated("archive",
                         lambda m, _a: m["owner"].update(todo=[]))
        self.assertTrue(any("owner.todo" in e for e in errors), errors)

    def test_screenshots_container_and_overlap_refused(self):
        errors = mutated("archive", lambda m, _a: m["website"].update(
            screenshots_dir="screenshots/apps"))
        self.assertTrue(any("screenshots_dir" in e for e in errors),
                        errors)
        # Ancestor of pdf's gallery (screenshots/apps/pdf is under
        # screenshots/apps/archive only if nested; use a parent of
        # another app's dir that is not the container itself).
        errors = mutated("files", lambda m, _a: m["website"].update(
            screenshots_dir="screenshots/apps/archive/deeper"))
        self.assertTrue(any("overlaps" in e for e in errors), errors)

    def test_pitch_bold_emoji_nbsp_refused(self):
        for pitch in ("**Fast** archive tool for everyone now!!",
                      "Fast archive tool \U0001f980 for everyone now!!",
                      "Fast\u00a0archive tool for everyone now!!"):
            errors = mutated("archive", lambda m, _a, p=pitch:
                             m["app"].update(pitch=p))
            self.assertTrue(any("pitch" in e for e in errors),
                            (pitch, errors))

    def test_catalog_display_drift_refused(self):
        drifted = CATALOG.replace("\tCrabby Archive\t",
                                  "\tCrabby Archiver\t", 1)
        errors = am.check_suite_catalog(REAL, drifted)
        self.assertTrue(any("display" in e for e in errors), errors)

    def test_readme_tilde_fence_and_pre_masking(self):
        row = ReadmeMasking.ROW
        for masked in (README.replace(row, "~~~\n" + row + "~~~\n"),
                       README.replace(row, "<pre>\n" + row + "</pre>\n")):
            errors = am.check_readme_table(REAL, masked)
            self.assertTrue(any("no app-table row" in e
                                for e in errors), errors)

    def test_main_argv_exact_shapes(self):
        self.assertEqual(am.main(["app_manifest.py", "test", "extra"]), 2)
        self.assertEqual(am.main(["app_manifest.py", "--bogus"]), 2)


class TempTreeProof16(TempTree):
    def test_empty_svg_icon_refused(self):
        errors, _ = am.validate(self.manifest(
            '<svg xmlns="http://www.w3.org/2000/svg"></svg>'))
        self.assertTrue(any("icon_master" in e for e in errors),
                        errors)

    def test_style_and_stylesheet_pi_icon_refused(self):
        for svg in (
                self.GOOD_SVG.replace(
                    "</svg>",
                    '<style>@import "https://example.invalid/x.css";'
                    "</style></svg>"),
                '<?xml-stylesheet href="https://example.invalid/x.css"?>'
                + self.GOOD_SVG):
            errors, _ = am.validate(self.manifest(svg))
            self.assertTrue(any("icon_master" in e for e in errors),
                            errors)

    def test_zero_byte_and_text_png_trio_refused(self):
        manifests = self.manifest(self.GOOD_SVG)
        gallery = self.root / "screenshots/apps/x"
        (gallery / "x-light.png").write_bytes(b"")
        errors, _ = am.validate(manifests)
        self.assertTrue(any("not a PNG" in e for e in errors), errors)
        (gallery / "x-light.png").write_bytes(b"not a png at all.....")
        errors, _ = am.validate(manifests)
        self.assertTrue(any("not a PNG" in e for e in errors), errors)

    def test_entry_without_fn_main_refused(self):
        manifests = self.manifest(self.GOOD_SVG)
        (self.root / "crates/crabby-x/src/main.rs").write_text(
            "pub fn helper() {}\n")
        errors = am.check_entry_points(manifests)
        self.assertTrue(any("fn main" in e for e in errors), errors)

    def test_undefined_required_feature_refused(self):
        manifests = self.manifest(self.GOOD_SVG)
        (self.root / "crates/crabby-x/Cargo.toml").write_text(
            '[package]\nname = "crabby-x"\nversion = "0.1.0"\n'
            '[[bin]]\nname = "crabby-x"\npath = "src/main.rs"\n'
            'required-features = ["ghost"]\n'
            '[features]\ndefault = ["ghost"]\n')
        errors = am.check_entry_points(manifests)
        self.assertTrue(any("required-features" in e for e in errors),
                        errors)

    def test_duplicate_toml_key_is_load_error(self):
        app = self.root / "apps/x"
        app.mkdir(parents=True)
        (app / "app.toml").write_text(
            "schema_version = 1\nschema_version = 1\n")
        manifests, errors = am.load_manifests()
        self.assertEqual(manifests, {})
        self.assertTrue(any("cannot parse" in e for e in errors),
                        errors)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v"])
