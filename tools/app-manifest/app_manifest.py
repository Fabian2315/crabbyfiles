#!/usr/bin/env python3
"""Validate Crabby standalone-app manifests and generate per-app data.

Stdlib only (tomllib). Schema: docs/APP_MANIFEST.md

Usage (from repo root):
    python3 tools/app-manifest/app_manifest.py check
    python3 tools/app-manifest/app_manifest.py check-generated
    python3 tools/app-manifest/app_manifest.py generate files
    python3 tools/app-manifest/app_manifest.py summary
    python3 tools/app-manifest/app_manifest.py test

`check` validates every apps/<slug>/app.toml and exits non-zero on any
error; it also runs the generated-metadata drift gate, the suite-
catalog/entry-point claims audit, and the README-table pin below.
`check-generated` is that drift gate + claims audit on its own (the
integration gate runs full `check`, so both are wired): every app's
website-page.json + listing-metadata.json is regenerated in memory and
byte-diffed against the committed apps/<slug>/generated/ pair, and a
missing, stale, extra, symlinked, or non-regular generated entry
fails. `generate <slug>` writes apps/<slug>/generated/website-page.json
and listing-metadata.json. `summary` prints a one-line-per-app table.

Schema v1 is closed: unknown sections/keys, wrong types, paths escaping
the repo, and free-form status/URL values are errors, not warnings.
Manifest fields feed installer/listing/website generators later, so a
value that is merely plausible must not validate. Proof round 15b:
paths must be canonical (no ./ ../ // aliasing a duplicate past the
uniqueness checks), icon/screenshots/crate/accent are unique per app,
the icon is a script-free SVG, screenshots_dir must hold a real
Light/Dark/Glass PNG trio, human copy carries no control/bidi/
zero-width or markdown/HTML masking, and README rows hidden in HTML
comments or code fences do not count as published rows. Proof round
16: the documented 19-app roster (slug/tier/name/category) and the
current claims state (all 19 apps are released unsigned pre-releases
since v0.2.0, 2026-12-19, Windows+Linux; Files has a live-as-homepage
page; no app is signed, registered, live, or a default handler yet)
are pinned, so deleting an app or claiming a
state the project has not reached fails instead of passing on
vocabulary alone; icon/screenshot/entry-point contents are checked,
not just names. `test` runs the seeded test_app_manifest.py suite;
wiring that suite into the packaging workflow/test-packaging is owed
by the release lane (docs/APP_MANIFEST.md) -- `check` alone does not
run it.
"""
import binascii
import json
import os
import re
import stat
import sys
import tomllib
import unicodedata
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPS_DIR = ROOT / "apps"

# Manifests, crate Cargo.toml files, generated JSON, and the README
# table are all small text; anything larger is not a manifest.
MAX_READ_BYTES = 1024 * 1024


def read_bounded_bytes(path, limit=MAX_READ_BYTES):
    """Read a regular file, refusing fifos/devices and oversize.

    O_NONBLOCK so a fifo swapped in after any stat cannot block the
    open; the fstat re-check proves regular-file-ness on the opened
    descriptor, and reading limit+1 bytes proves oversize without
    trusting metadata. Symlinks to regular files still follow, as
    before. Raises OSError/ValueError with a clean message.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path}: not a regular file")
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise ValueError(f"{path}: exceeds {limit} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_bounded_text(path, limit=MAX_READ_BYTES):
    return read_bounded_bytes(path, limit).decode("utf-8")

# SVG elements/attributes that turn an icon master into active or
# externally-referencing content when a website inlines it.
SVG_FORBIDDEN_TAGS = {"script", "style", "foreignobject", "image", "use", "a",
                      "animate", "animatetransform", "set", "iframe",
                      "object", "embed", "link", "meta", "base"}


SVG_DRAWING_TAGS = {"path", "rect", "circle", "ellipse", "line",
                    "polyline", "polygon"}


def _positive_number(value):
    try:
        return float(value) > 0
    except (TypeError, ValueError):
        return False


def check_icon_svg(icon, icon_path):
    """Icon master must be a committed, script-free SVG file.

    Existence + .svg suffix alone let an empty file, an HTML page, or
    a script-bearing SVG ship as the website/listing icon.
    """
    if icon_path.suffix != ".svg":
        return f"icon_master must be an existing SVG master: {icon}"
    try:
        st = icon_path.lstat()
    except OSError as exc:
        return f"icon_master cannot stat {icon}: {exc}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) \
            or st.st_nlink > 1:
        return (f"icon_master {icon} is symlinked, non-regular, or "
                "hardlinked; the master must be a committed file")
    try:
        text = read_bounded_text(icon_path, 256 * 1024)
    except (OSError, ValueError) as exc:
        return f"icon_master cannot read {icon}: {exc}"
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return f"icon_master {icon} carries a DOCTYPE/ENTITY (refused)"
    # Processing instructions (xml-stylesheet above all) pull external
    # CSS into an inlined icon; only the XML declaration may appear.
    for pi in re.findall(r"<\?[^>]*", text):
        if not pi.startswith("<?xml "):
            return (f"icon_master {icon} carries a processing "
                    f"instruction {pi[:40]!r} (refused)")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return f"icon_master {icon} is not well-formed SVG/XML: {exc}"
    if root.tag.rsplit("}", 1)[-1].lower() != "svg":
        return f"icon_master {icon} root element is not <svg>"
    # An empty <svg/> or one with no viewport renders as nothing on
    # the page/listing while passing every name/existence check.
    view_box = root.get("viewBox", "").replace(",", " ").split()
    dims_ok = len(view_box) == 4 and all(
        _positive_number(v) for v in view_box[2:])
    if not dims_ok:
        dims_ok = _positive_number(root.get("width", "")) and \
            _positive_number(root.get("height", ""))
    if not dims_ok:
        return (f"icon_master {icon} has no positive viewBox or "
                "width/height; it would render at no size")
    if not any(elem.tag.rsplit("}", 1)[-1].lower() in SVG_DRAWING_TAGS
               for elem in root.iter()):
        return f"icon_master {icon} contains no drawing element"
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower()
        if tag in SVG_FORBIDDEN_TAGS:
            return f"icon_master {icon} contains forbidden <{tag}> element"
        for attr, value in elem.attrib.items():
            name = attr.rsplit("}", 1)[-1].lower()
            if name.startswith("on") or name in ("href", "src", "style"):
                return (f"icon_master {icon} carries forbidden "
                        f"attribute {name!r} on <{tag}>")
            if "javascript:" in value.casefold() or "url(" in value.casefold():
                return (f"icon_master {icon} carries an active/external "
                        f"reference in {name!r} on <{tag}>")
    return None


def check_screenshots_dir(shots, shots_path):
    """Screenshots dir must hold a real Light/Dark/Glass PNG trio.

    A missing dir was only a warning (check still exited 0) and any
    existing directory -- the repo root, another app's gallery, an
    empty folder -- passed, so website-page.json could point at
    screenshots that do not exist or are not this app's.
    """
    try:
        st = shots_path.lstat()
    except OSError as exc:
        return f"screenshots_dir {shots} cannot stat: {exc}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return f"screenshots_dir {shots} is symlinked or not a directory"
    found = {"-light.png": False, "-dark.png": False, "-glass.png": False}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(shots_path):
        dirnames.sort()
        for name in dirnames:
            if os.path.islink(os.path.join(dirpath, name)):
                return (f"screenshots_dir {shots} contains symlinked "
                        f"directory {name!r}")
        for name in filenames:
            seen += 1
            if seen > 10000:
                return f"screenshots_dir {shots} has over 10000 entries"
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                return (f"screenshots_dir {shots} contains symlinked "
                        f"file {name!r}")
            for suffix in found:
                if name.endswith(suffix):
                    found[suffix] = True
                    png_err = check_png_header(full)
                    if png_err:
                        return (f"screenshots_dir {shots} trio file "
                                f"{name!r} {png_err}")
    missing = [suffix for suffix, ok in found.items() if not ok]
    if missing:
        return (f"screenshots_dir {shots} lacks a Light/Dark/Glass PNG "
                f"trio (missing *{', *'.join(missing)}); website "
                "screenshots must exist before the page claims them")
    return None


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def check_png_header(path):
    """A trio file must be a real PNG, not a 0-byte/text placeholder.

    Header only (magic + IHDR dimensions + IHDR CRC): pixel data is
    the gallery checkers' job, but a file that is not even a PNG must
    not satisfy the Light/Dark/Glass trio by suffix alone.
    """
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            return "is non-regular or hardlinked"
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            head = os.read(fd, 33)
        finally:
            os.close(fd)
    except OSError as exc:
        return f"cannot read: {exc}"
    if len(head) < 33 or not head.startswith(PNG_MAGIC) \
            or head[12:16] != b"IHDR":
        return "is not a PNG (bad magic/IHDR header)"
    width = int.from_bytes(head[16:20], "big")
    height = int.from_bytes(head[20:24], "big")
    if width == 0 or height == 0:
        return "is a PNG with zero dimensions"
    if binascii.crc32(head[12:29]) & 0xFFFFFFFF != \
            int.from_bytes(head[29:33], "big"):
        return "is a PNG with a corrupt IHDR CRC"
    return None


CATEGORIES = {
    "file-manager", "web-browser", "email", "document-viewer", "archiver",
    "terminal", "graphics", "notes", "media-player", "office-suite",
    "calendar", "image-viewer", "text-editor", "system-monitor", "backup",
    "app-store", "calculator", "clock", "clipboard",
}
PLATFORMS = {"windows", "linux", "macos"}
# Status vocabularies: a manifest must not be able to claim a release,
# registration, or page state the project has not actually reached.
ASSOCIATION_STATUSES = {"proposed-owner-confirm", "registered"}
PLATFORM_STATUSES = {
    "not-yet-standalone-released",
    "released-prerelease-unsigned",
    "released-signed",
}
PAGE_STATUSES = {"planned", "live", "live-as-homepage"}
LONG_DESCRIPTION_STATUSES = {"owner-fill-in", "hand-written"}

SLUG_RE = re.compile(r"^[a-z]([a-z0-9-]*[a-z0-9])?$")
NAME_RE = re.compile(r"^Crabby (?:[A-Z][a-z]*|[A-Z]{2,})"
                     r"(?: (?:[A-Z][a-z]*|[A-Z]{2,}))*$")
ACCENT_RE = re.compile(r"^#[0-9A-F]{6}$")  # canonical uppercase
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
EXTENSION_RE = re.compile(r"^[a-z0-9][a-z0-9+_-]*$")
MIME_RE = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$")
KEYWORD_RE = re.compile(r"^[a-z0-9]+(?:[ .-][a-z0-9]+)*$")
PLATFORM_ORDER = ["windows", "linux", "macos"]

# The documented roster (docs/APP_MANIFEST.md tiers table): slug ->
# (tier, display name, category). Without this pin, deleting an app
# directory entirely, swapping tiers, or renaming an app to an
# unrelated "Crabby X" all passed check-generated -- every remaining
# manifest was self-consistent, so nothing noticed the suite had
# shrunk or drifted from the documented 19. Adding/removing an app or
# changing a tier/name/category is a roster change here and in the
# doc together.
EXPECTED_APPS = {
    "archive": (1, "Crabby Archive", "archiver"),
    "backup": (2, "Crabby Backup", "backup"),
    "browser": (1, "Crabby Browser", "web-browser"),
    "calculator": (3, "Crabby Calculator", "calculator"),
    "calendar": (2, "Crabby Calendar", "calendar"),
    "clipboard": (3, "Crabby Clipboard", "clipboard"),
    "clock": (3, "Crabby Clock", "clock"),
    "editor": (2, "Crabby Editor", "text-editor"),
    "files": (1, "Crabby Files", "file-manager"),
    "mail": (1, "Crabby Mail", "email"),
    "media": (1, "Crabby Media", "media-player"),
    "notes": (1, "Crabby Notes", "notes"),
    "office": (1, "Crabby Office", "office-suite"),
    "paint": (1, "Crabby Paint", "graphics"),
    "pdf": (1, "Crabby PDF", "document-viewer"),
    "store": (2, "Crabby Store", "app-store"),
    "tasks": (2, "Crabby Tasks", "system-monitor"),
    "terminal": (1, "Crabby Terminal", "terminal"),
    "viewer": (2, "Crabby Viewer", "image-viewer"),
}


def check_roster(manifests):
    """Manifest set must be exactly the documented 19-app roster."""
    errors = []
    for slug in sorted(set(EXPECTED_APPS) - set(manifests)):
        errors.append(f"apps/{slug}/app.toml: documented app missing "
                      "(roster is 19 apps; docs/APP_MANIFEST.md)")
    for slug in sorted(set(manifests) - set(EXPECTED_APPS)):
        errors.append(f"apps/{slug}/app.toml: app not in the "
                      "documented roster (add it to EXPECTED_APPS and "
                      "docs/APP_MANIFEST.md together)")
    for slug in sorted(set(manifests) & set(EXPECTED_APPS)):
        tier, name, category = EXPECTED_APPS[slug]
        app = manifests[slug][1].get("app", {})
        if not isinstance(app, dict):
            continue  # validate() reports the non-table section
        for field, want in (("tier", tier), ("name", name),
                            ("category", category)):
            if app.get(field) != want:
                errors.append(
                    f"apps/{slug}/app.toml: app.{field} is "
                    f"{app.get(field)!r}, documented roster says "
                    f"{want!r}")
    return errors


# section -> required keys (the complete key set for schema v1)
REQUIRED = {
    "app": ["name", "slug", "tier", "pitch", "category", "accent", "icon_master"],
    "binary": ["package_id", "crate_path", "crate_name", "binary_name"],
    "associations": ["status", "extensions", "mime_types", "default_for"],
    "platforms": ["targets", "status"],
    "listing": ["short_description", "long_description_status", "keywords",
                "license", "homepage", "page_url", "support_url"],
    "website": ["path", "screenshots_dir", "page_status"],
    "release": ["version_source", "current_version", "update_channel", "tag_prefix"],
    "limits": ["honest_limits"],
    "owner": ["todo"],
}
TOP_LEVEL_KEYS = {"schema_version"} | set(REQUIRED)
# Optional schema-v1 keys: allowed, validated when present.
# listing.long_description is the hand-written long copy; it is
# required exactly when long_description_status is hand-written,
# and forbidden while owner-fill-in (silence is not a value, and
# neither is copy nobody has approved as final).
OPTIONAL = {"listing": ["long_description"]}


def load_manifests():
    """Return (manifests, errors). Parse failures are errors, not crashes."""
    manifests, errors = {}, []
    for path in sorted(APPS_DIR.glob("*/app.toml")):
        # A symlinked (or hardlinked) app.toml lets the facts live
        # outside the reviewed tree while generated_from claims
        # apps/<slug>/app.toml; refuse it as a listed error.
        try:
            st = path.lstat()
        except OSError as exc:
            errors.append(f"apps/{path.parent.name}/app.toml: cannot stat: {exc}")
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) \
                or st.st_nlink > 1:
            errors.append(f"apps/{path.parent.name}/app.toml: not a "
                          "regular file (symlinked, non-regular, or "
                          "hardlinked manifest); facts must be a "
                          "committed regular file")
            continue
        try:
            manifests[path.parent.name] = (
                path, tomllib.loads(read_bounded_text(path)))
        except (OSError, ValueError) as exc:
            errors.append(f"apps/{path.parent.name}/app.toml: cannot parse: {exc}")
    return manifests, errors


def crate_field(crate_path, field):
    """Read name/version from a crate's [package] table (simple, no deps)."""
    cargo = ROOT / crate_path / "Cargo.toml"
    if not cargo.is_file():
        return None
    try:
        return tomllib.loads(
            read_bounded_text(cargo)).get("package", {}).get(field)
    except (OSError, ValueError):
        return None


def contained_path(value):
    """Resolve a manifest path; return it only if canonical and inside ROOT.

    Canonical means exactly the repo-relative POSIX spelling that
    will be emitted into generated JSON: no absolute path, backslash,
    control character, empty/./.. segment, duplicate slash, or
    trailing slash. Aliased spellings (crates/./x, a/../a) previously
    passed and defeated the per-app uniqueness checks, which keyed on
    the raw string. The resolved path must also spell the same
    relative path, so a symlinked component redirecting elsewhere in
    (or out of) the repo is refused. Hostile values (NUL, symlink
    loops) return None instead of crashing the checker.
    """
    if not isinstance(value, str) or not value or "\\" in value:
        return None
    if any(unicodedata.category(c) in ("Cc", "Cf") for c in value):
        return None
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    try:
        resolved = (ROOT / value).resolve()
        rel = resolved.relative_to(ROOT.resolve())
    except (OSError, ValueError, RuntimeError):
        return None
    if rel.as_posix() != value:
        return None
    return resolved


def clean_copy(value, allow_newline=False, metachars=True):
    """Human-facing copy: no masking characters or padding.

    Control/format characters (bidi overrides, zero-width, BOM),
    line/paragraph separators, leading/trailing whitespace, and
    doubled spaces let copy render as something other than the
    reviewed string on the website/README; markdown/HTML metachars
    let a pitch inject a link or tag into the README table cell.
    """
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    if "  " in value or (metachars and any(c in value for c in "|<>`[]\\*~")):
        return False
    for c in value:
        if allow_newline and c == "\n":
            continue
        # So/Sk: emoji and symbol glyphs (no emojis in product copy);
        # Zs other than the plain space: NBSP-style masking spaces.
        if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "So", "Sk") \
                or (unicodedata.category(c) == "Zs" and c != " "):
            return False
    return True


def _path_key(value):
    """Uniqueness key immune to case/Unicode-normalization aliasing.

    Two paths differing only by case or NFC/NFD spelling are distinct
    files on Linux but the same file on a default macOS/Windows
    checkout, so exact-string uniqueness let one app claim another's
    icon/gallery/crate there.
    """
    return unicodedata.normalize("NFC", value).casefold()


def _overlap_error(kind, value, seen):
    """Ancestor/descendant claim overlap (exact-duplicate is separate)."""
    for other, tag in seen.items():
        if value.startswith(other + "/") or other.startswith(value + "/"):
            return (f"{kind} {value!r} overlaps {other!r} already "
                    f"claimed by {tag} (a container directory claims "
                    "every app under it)")
    return None


def validate(manifests):
    errors, warnings = [], []
    seen_slugs, seen_names, seen_crates, seen_defaults = {}, {}, {}, {}
    seen_icons, seen_shots, seen_crate_names, seen_accents = {}, {}, {}, {}
    seen_shot_paths, seen_crate_paths = {}, {}  # originals, for overlap
    for dirname, (path, m) in manifests.items():
        tag = f"apps/{dirname}/app.toml"

        def err(msg):
            errors.append(f"{tag}: {msg}")

        if type(m.get("schema_version")) is not int or m.get("schema_version") != 1:
            err(f"schema_version must be 1, got {m.get('schema_version')!r}")
        for key in sorted(set(m) - TOP_LEVEL_KEYS):
            err(f"unknown top-level key/section {key!r} (schema v1 is closed)")
        sections = {}
        for section, keys in REQUIRED.items():
            value = m.get(section)
            if value is None:
                err(f"missing [{section}]")
                sections[section] = {}
                continue
            if not isinstance(value, dict):
                err(f"[{section}] must be a table, got {type(value).__name__}")
                sections[section] = {}
                continue
            sections[section] = value
            for key in keys:
                if key not in value:
                    err(f"missing {section}.{key}")
            allowed = set(keys) | set(OPTIONAL.get(section, []))
            for key in sorted(set(value) - allowed):
                err(f"unknown key {section}.{key} (schema v1 is closed)")

        def text(section, key):
            value = sections[section].get(key)
            if value is not None and not isinstance(value, str):
                err(f"{section}.{key} must be a string, got {type(value).__name__}")
                return ""
            return value or ""

        def text_list(section, key, allow_empty=True):
            value = sections[section].get(key)
            if value is None:
                return []
            if not isinstance(value, list) or not all(
                    isinstance(v, str) for v in value):
                err(f"{section}.{key} must be a list of strings")
                return []
            if not allow_empty and not value:
                err(f"{section}.{key} must be non-empty")
            if len(set(value)) != len(value):
                err(f"{section}.{key} has duplicate entries")
            folded = [" ".join(v.casefold().split()) for v in value]
            if len(set(folded)) != len(folded):
                err(f"{section}.{key} has entries that duplicate after "
                    "case/whitespace folding")
            return value

        app = sections["app"]
        slug = text("app", "slug")
        if not SLUG_RE.match(slug):
            err(f"slug {slug!r} must match {SLUG_RE.pattern}")
        if slug != dirname:
            err(f"slug {slug!r} != directory {dirname!r}")
        if slug in seen_slugs:
            err(f"duplicate slug {slug!r} (also {seen_slugs[slug]})")
        seen_slugs[slug] = tag
        tier = app.get("tier")
        if type(tier) is not int or tier not in (1, 2, 3):
            err(f"tier must be 1, 2 or 3, got {tier!r}")
        name = text("app", "name")
        if not NAME_RE.match(name):
            err(f"name must follow 'Crabby X', got {name!r}")
        if _path_key(name) in seen_names:
            err(f"duplicate app name {name!r} (also {seen_names[_path_key(name)]})")
        seen_names[_path_key(name)] = tag
        pitch = text("app", "pitch")
        if not (20 <= len(pitch) <= 160):
            err(f"pitch length {len(pitch)} outside 20..160")
        if pitch and not clean_copy(pitch):
            err("pitch must be clean single-line copy (no control/bidi/"
                "zero-width, padding, or markdown/HTML metacharacters)")
        if text("app", "category") not in CATEGORIES:
            err(f"unknown category {app.get('category')!r}")
        accent = text("app", "accent")
        if not ACCENT_RE.match(accent):
            err(f"accent must be canonical uppercase #RRGGBB, got {accent!r}")
        elif accent in seen_accents:
            err(f"accent {accent} already claimed by {seen_accents[accent]} "
                "(brand colour must identify one app)")
        else:
            seen_accents[accent] = tag
        icon = text("app", "icon_master")
        icon_path = contained_path(icon)
        if icon_path is None:
            err(f"icon_master must be a canonical repo-relative path "
                f"inside the repo: {icon!r}")
        elif _path_key(icon) in seen_icons:
            err(f"icon_master {icon!r} already claimed by "
                f"{seen_icons[_path_key(icon)]} (one app's page must not ship "
                "another app's icon; case/normalization aliases count)")
        else:
            seen_icons[_path_key(icon)] = tag
            icon_err = check_icon_svg(icon, icon_path)
            if icon_err:
                err(icon_err)

        binary = sections["binary"]
        if text("binary", "package_id") != f"crabby-{slug}":
            err(f"package_id must be crabby-{slug}, got {binary.get('package_id')!r}")
        if text("binary", "binary_name") != text("binary", "package_id"):
            err("binary_name must equal package_id")
        crate_path = text("binary", "crate_path")
        crate_dir = contained_path(crate_path)
        if crate_dir is None or not crate_dir.is_dir():
            err(f"crate_path must be an existing repo-relative directory: {crate_path!r}")
        else:
            if _path_key(crate_path) in seen_crates:
                err(f"crate_path {crate_path!r} already claimed by {seen_crates[_path_key(crate_path)]}")
            overlap = _overlap_error("crate_path", crate_path,
                                     seen_crate_paths)
            if overlap:
                err(overlap)
            seen_crates[_path_key(crate_path)] = tag
            seen_crate_paths[crate_path] = tag
            cargo_toml = crate_dir / "Cargo.toml"
            cargo_mode = _lstat_mode(cargo_toml)
            if cargo_mode is None or stat.S_ISLNK(cargo_mode) \
                    or not stat.S_ISREG(cargo_mode):
                err(f"{crate_path}/Cargo.toml missing, symlinked, or "
                    "non-regular; crate identity must be committed")
            crate_name = text("binary", "crate_name")
            if _path_key(crate_name) in seen_crate_names:
                err(f"crate_name {crate_name!r} already claimed by "
                    f"{seen_crate_names[_path_key(crate_name)]}")
            seen_crate_names[_path_key(crate_name)] = tag
            actual_name = crate_field(crate_path, "name")
            if actual_name != text("binary", "crate_name"):
                err(f"crate_name {binary.get('crate_name')!r} "
                    f"!= {crate_path}/Cargo.toml name {actual_name!r}")
            actual_version = crate_field(crate_path, "version")
            declared = text("release", "current_version")
            if actual_version != declared:
                err(f"release.current_version {declared!r} "
                    f"!= crate version {actual_version!r}")

        assoc_status = text("associations", "status")
        if assoc_status not in ASSOCIATION_STATUSES:
            err(f"associations.status must be one of {sorted(ASSOCIATION_STATUSES)}, "
                f"got {assoc_status!r}")
        elif assoc_status != "proposed-owner-confirm":
            # Claims pin (docs/APP_MANIFEST.md): no association is
            # registered with any OS yet. Vocabulary alone let a
            # manifest claim registration that never happened; when
            # registration is real, update this pin and the doc.
            err("associations.status claims registration no OS has "
                "granted yet (pinned: proposed-owner-confirm)")
        extensions = text_list("associations", "extensions")
        for ext in extensions:
            if not EXTENSION_RE.match(ext):
                err(f"extension {ext!r} must be lowercase, no dot, "
                    f"matching {EXTENSION_RE.pattern}")
        for mime in text_list("associations", "mime_types"):
            if not MIME_RE.match(mime):
                err(f"mime_type {mime!r} is not a well-formed type/subtype")
        default_for = text_list("associations", "default_for")
        if default_for:
            err("default_for claims default-handler status that is an "
                "unmade owner decision (pinned empty; "
                "docs/APP_MANIFEST.md)")
        for ext in default_for:
            if ext not in extensions:
                err(f"default_for {ext!r} is not in associations.extensions")
            if ext in seen_defaults:
                err(f"default_for {ext!r} already claimed by {seen_defaults[ext]}")
            seen_defaults[ext] = tag

        targets = text_list("platforms", "targets", allow_empty=False)
        if not set(targets) <= PLATFORMS:
            err(f"platforms.targets must be a subset of {sorted(PLATFORMS)}")
        elif targets != [t for t in PLATFORM_ORDER if t in targets]:
            err(f"platforms.targets must be in canonical order "
                f"{PLATFORM_ORDER}, got {targets} (generated page "
                "bytes must not depend on manifest list shuffling)")
        platform_status = text("platforms", "status")
        if platform_status not in PLATFORM_STATUSES:
            err(f"platforms.status must be one of {sorted(PLATFORM_STATUSES)}, "
                f"got {platform_status!r}")
        else:
            # Claims pin: all 19 apps shipped as unsigned
            # pre-releases in v0.2.0 (2026-12-19, Windows+Linux);
            # nothing is signed. A manifest edit alone must not
            # mint a release -- update this pin and
            # docs/APP_MANIFEST.md when a release actually happens.
            want_status = "released-prerelease-unsigned"
            if platform_status != want_status:
                err(f"platforms.status {platform_status!r} claims a "
                    f"release state not reached (pinned: {want_status})")

        short = text("listing", "short_description")
        if not (20 <= len(short) <= 160):
            err(f"listing.short_description length {len(short)} outside 20..160")
        if short and not clean_copy(short):
            err("listing.short_description must be clean single-line copy")
        long_status = text("listing", "long_description_status")
        if long_status not in LONG_DESCRIPTION_STATUSES:
            err(f"listing.long_description_status must be one of "
                f"{sorted(LONG_DESCRIPTION_STATUSES)}, got {long_status!r}")
        long_desc = text("listing", "long_description")
        if long_status == "hand-written":
            if not (200 <= len(long_desc.strip()) <= 4000):
                err(f"listing.long_description length {len(long_desc)} "
                    f"outside 200..4000 (required when hand-written)")
            if long_desc and not clean_copy(long_desc, allow_newline=True):
                err("listing.long_description must be clean copy (no "
                    "control/bidi/zero-width, padding, or HTML/markdown "
                    "metacharacters)")
            distinct = {w.casefold() for w in
                        re.findall(r"[A-Za-z][A-Za-z'-]*", long_desc)}
            if len(distinct) < 30:
                err(f"listing.long_description has only {len(distinct)} "
                    "distinct words; padded/repeated copy is not "
                    "hand-written listing text")
        elif long_desc:
            err("listing.long_description present but status is not "
                "hand-written; set the status or remove the copy")
        keywords = text_list("listing", "keywords", allow_empty=False)
        if len(keywords) > 12:
            err(f"listing.keywords has {len(keywords)} entries (max 12; "
                "keyword stuffing is not listing metadata)")
        for kw in keywords:
            if not KEYWORD_RE.match(kw) or len(kw) > 40:
                err(f"keyword {kw!r} must be canonical lowercase "
                    f"matching {KEYWORD_RE.pattern}, max 40 chars")
        if text("listing", "license") != "MIT":
            err(f"listing.license must be MIT (repo license), "
                f"got {sections['listing'].get('license')!r}")
        if text("listing", "homepage") != "https://crabbyfiles.com":
            err("listing.homepage must be https://crabbyfiles.com (suite hub)")
        if text("listing", "page_url") != f"https://crabbyfiles.com/apps/{slug}":
            err(f"listing.page_url must be https://crabbyfiles.com/apps/{slug}")
        if text("listing", "support_url") != \
                "https://github.com/crabbyfiles/crabbyfiles/issues":
            err("listing.support_url must be the one repo issue tracker")

        if text("website", "path") != f"/apps/{slug}":
            err(f"website.path must be /apps/{slug}")
        shots = text("website", "screenshots_dir")
        shots_path = contained_path(shots)
        if shots_path is None or not shots.startswith("screenshots/") \
                or shots == "screenshots/apps":
            err(f"screenshots_dir must be one app's canonical gallery "
                f"under screenshots/ (not the screenshots/apps "
                f"container): {shots!r}")
        elif _path_key(shots) in seen_shots:
            err(f"screenshots_dir {shots!r} already claimed by "
                f"{seen_shots[_path_key(shots)]} (one app's page must not ship "
                "another app's screenshots; case/normalization "
                "aliases count)")
        elif _overlap_error("screenshots_dir", shots, seen_shot_paths):
            err(_overlap_error("screenshots_dir", shots,
                               seen_shot_paths))
        else:
            seen_shots[_path_key(shots)] = tag
            seen_shot_paths[shots] = tag
            shots_err = check_screenshots_dir(shots, shots_path)
            if shots_err:
                err(shots_err)
        page_status = text("website", "page_status")
        if page_status not in PAGE_STATUSES:
            err(f"website.page_status must be one of {sorted(PAGE_STATUSES)}, "
                f"got {page_status!r}")
        else:
            want_page = "live-as-homepage" if slug == "files" else "planned"
            if page_status != want_page:
                err(f"website.page_status {page_status!r} claims a "
                    f"page state not reached (pinned: {want_page}; "
                    "no /apps/<slug> page is live yet)")

        if text("release", "version_source") != "crate Cargo.toml":
            err("release.version_source must be 'crate Cargo.toml'")
        version = text("release", "current_version")
        if not SEMVER_RE.match(version):
            err(f"current_version must be semver X.Y.Z, got {version!r}")
        if text("release", "tag_prefix") != f"{slug}-v":
            err(f"tag_prefix must be {slug}-v")
        if text("release", "update_channel") != f"{slug}-stable":
            err(f"update_channel must be {slug}-stable")

        limits = text_list("limits", "honest_limits", allow_empty=False)
        for entry in limits:
            if len(entry) < 20 or not clean_copy(entry):
                err(f"limits.honest_limits entry {entry!r} must be clean "
                    "copy of at least 20 chars (every app states its "
                    "limits in words, not a placeholder)")
        for entry in text_list("owner", "todo", allow_empty=False):
            if not clean_copy(entry, metachars=False):
                err(f"owner.todo entry {entry!r} must be clean "
                    "single-line copy")
    return errors, warnings


def website_page_data(m):
    app, binary = m["app"], m["binary"]
    data = {
        "generated_from": f"apps/{app['slug']}/app.toml",
        "name": app["name"],
        "slug": app["slug"],
        "tier": app["tier"],
        "pitch": app["pitch"],
        "category": app["category"],
        "accent": app["accent"],
        "icon_master": app["icon_master"],
        "path": m["website"]["path"],
        "page_status": m["website"]["page_status"],
        "screenshots_dir": m["website"]["screenshots_dir"],
        "platforms": m["platforms"]["targets"],
        "platform_status": m["platforms"]["status"],
        "version": m["release"]["current_version"],
        "package_id": binary["package_id"],
        "honest_limits": m["limits"]["honest_limits"],
        "long_description_status": m["listing"]["long_description_status"],
    }
    if m["listing"].get("long_description"):
        data["long_description"] = m["listing"]["long_description"]
    return data


def listing_metadata(m):
    app, binary = m["app"], m["binary"]
    data = {
        "generated_from": f"apps/{app['slug']}/app.toml",
        "name": app["name"],
        "package_id": binary["package_id"],
        "crate_name": binary["crate_name"],
        "version": m["release"]["current_version"],
        "tag_prefix": m["release"]["tag_prefix"],
        "update_channel": m["release"]["update_channel"],
        "short_description": m["listing"]["short_description"],
        "long_description_status": m["listing"]["long_description_status"],
        "keywords": m["listing"]["keywords"],
        "category": app["category"],
        "license": m["listing"]["license"],
        "homepage": m["listing"]["homepage"],
        "page_url": m["listing"]["page_url"],
        "support_url": m["listing"]["support_url"],
        "platforms": m["platforms"]["targets"],
        "file_associations": {
            "status": m["associations"]["status"],
            "extensions": m["associations"]["extensions"],
            "mime_types": m["associations"]["mime_types"],
            "default_for": m["associations"]["default_for"],
        },
        "icon_master": app["icon_master"],
        "honest_limits": m["limits"]["honest_limits"],
        "owner_todo": m["owner"]["todo"],
    }
    if m["listing"].get("long_description"):
        data["long_description"] = m["listing"]["long_description"]
    return data


def generated_files(m):
    return {
        "website-page.json": json.dumps(website_page_data(m), indent=2) + "\n",
        "listing-metadata.json": json.dumps(listing_metadata(m), indent=2) + "\n",
    }


def check_generate_destination(slug, filenames):
    """Refuse a generate destination that would write through a link.

    `generate` writes into apps/<slug>/generated/ inside the repo;
    a symlinked apps/, app, or generated/ component (or a symlinked
    generated file) would silently overwrite files outside that
    directory, the same class guarded in the winget/make-icon/
    sha256sums generators. Returns an error string, or None when
    every existing component is a real directory and every existing
    destination is a regular file. Checked before any mkdir/write,
    so a refusal writes no partial pair.
    """
    out = APPS_DIR / slug / "generated"
    for component in (APPS_DIR, APPS_DIR / slug, out):
        try:
            mode = component.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            return f"{component}: cannot stat: {exc}"
        if stat.S_ISLNK(mode):
            return f"{component}: symlinked path component; refusing to generate through it"
        if not stat.S_ISDIR(mode):
            return f"{component}: not a directory; refusing to generate into it"
    for filename in filenames:
        dest = out / filename
        try:
            mode = dest.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            return f"{dest}: cannot stat: {exc}"
        if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
            return f"{dest}: symlinked or non-regular destination; refusing to overwrite it"
        try:
            if dest.lstat().st_nlink > 1:
                return f"{dest}: hardlinked destination; refusing to write through it"
        except OSError as exc:
            return f"{dest}: cannot stat: {exc}"
    return None


def _lstat_mode(path):
    """lstat mode, or None when the path does not exist."""
    try:
        return path.lstat().st_mode
    except FileNotFoundError:
        return None


def check_generated(manifests):
    """Committed generated JSON must match the generator byte for byte.

    Every manifest must have exactly its generated pair committed
    under apps/<slug>/generated/: a missing pair is drift (media
    shipped without one while the other 18 apps had theirs, and the
    old skip hid it), and so is an extra, symlinked, or non-regular
    entry -- an extra file is metadata no manifest generated, and a
    symlinked pair would let the committed bytes live outside the
    repo while still diffing clean. Regeneration is in memory only;
    this gate never writes.
    """
    errors = []
    # A generated pair (or any app directory) with no manifest is
    # unclaimed metadata: nothing regenerates or audits it.
    apps_mode = _lstat_mode(APPS_DIR)
    if apps_mode is None or stat.S_ISLNK(apps_mode) \
            or not stat.S_ISDIR(apps_mode):
        return [f"{APPS_DIR}: apps directory missing, symlinked, "
                "or not a directory"]
    try:
        with os.scandir(APPS_DIR) as entries:
            app_entries = sorted(entries, key=lambda e: e.name)
    except OSError as exc:
        return [f"{APPS_DIR}: cannot list: {exc}"]
    for entry in app_entries:
        if entry.name in manifests:
            continue
        try:
            mode = entry.stat(follow_symlinks=False).st_mode
        except OSError as exc:
            errors.append(f"apps/{entry.name}: cannot stat: {exc}")
            continue
        if stat.S_ISDIR(mode) or stat.S_ISLNK(mode):
            errors.append(f"apps/{entry.name}: app directory with no "
                          "app.toml manifest (generated output under it "
                          "would be unclaimed)")
    for slug, (_, m) in sorted(manifests.items()):
        expected_files = generated_files(m)
        app_mode = _lstat_mode(APPS_DIR / slug)
        if app_mode is None or stat.S_ISLNK(app_mode) \
                or not stat.S_ISDIR(app_mode):
            errors.append(f"apps/{slug}: app directory missing, "
                          "symlinked, or not a directory")
            continue
        out = APPS_DIR / slug / "generated"
        out_mode = _lstat_mode(out)
        if out_mode is not None and (stat.S_ISLNK(out_mode)
                                     or not stat.S_ISDIR(out_mode)):
            errors.append(f"apps/{slug}/generated: symlinked or not a "
                          "directory; generated output must be committed "
                          "in the repo, never linked in")
            continue
        if out_mode is not None:
            try:
                with os.scandir(out) as entries:
                    present = sorted(entries, key=lambda e: e.name)
            except OSError as exc:
                errors.append(f"apps/{slug}/generated: cannot list: {exc}")
                continue
            for entry in present:
                if entry.name not in expected_files:
                    errors.append(
                        f"apps/{slug}/generated/{entry.name}: extra file "
                        "the generator does not write; remove it or "
                        "extend the generator, never hand-add metadata")
        for filename, expected in expected_files.items():
            committed = out / filename
            mode = _lstat_mode(committed)
            if mode is None:
                errors.append(f"apps/{slug}/generated/{filename}: missing "
                              "(generated pair must be committed together; "
                              f"run: app_manifest.py generate {slug})")
                continue
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                errors.append(f"apps/{slug}/generated/{filename}: "
                              "symlinked or non-regular; generated output "
                              "must be a committed regular file")
                continue
            try:
                if committed.lstat().st_nlink > 1:
                    errors.append(f"apps/{slug}/generated/{filename}: "
                                  "hardlinked; generated output must be "
                                  "its own committed file, never an "
                                  "alias of a file outside the pair")
                    continue
            except OSError as exc:
                errors.append(f"apps/{slug}/generated/{filename}: "
                              f"cannot stat: {exc}")
                continue
            try:
                actual = read_bounded_text(committed)
            except (OSError, ValueError) as exc:
                errors.append(f"apps/{slug}/generated/{filename}: "
                              f"cannot read: {exc}")
                continue
            if actual != expected:
                errors.append(f"apps/{slug}/generated/{filename}: drifted from "
                              f"apps/{slug}/app.toml; regenerate, never hand-edit")
    return errors


# Documented naming drift (docs/APP_MANIFEST.md): these four apps'
# shipped crate/binary names predate the crabby-<slug> package-id
# form. slug -> suite-catalog id. The catalog binary/package columns
# must still equal the manifest crate_name (the binary that actually
# ships); only the package_id/binary_name target form and the
# catalog id differ. Any other crate_name != package_id, or an
# exception whose crate has been renamed to match, is an error so
# this table cannot silently go stale.
KNOWN_SUITE_ID_DRIFT = {
    "files": "files",        # crate/binary crabbyfiles, id crabby-files
    "viewer": "image-viewer",  # crate/binary crabby-image-viewer
    "editor": "text-editor",   # crate/binary crabby-text-editor
    "tasks": "task-manager",   # crate/binary crabby-task-manager
}
# Catalog display names for the same four drift apps; every other
# app's catalog display must equal its manifest name, so the name
# installers show cannot drift from the name listings/website show.
KNOWN_SUITE_DISPLAY = {
    "files": "CrabbyFiles",
    "viewer": "Crabby Image Viewer",
    "editor": "Crabby Text Editor",
    "tasks": "Crabby Task Manager",
}
SUITE_CATALOG = ROOT / "packaging" / "suite-apps.tsv"


def check_suite_catalog(manifests, catalog_text=None):
    """Manifest identity claims must match the shipped suite catalog.

    packaging/suite-apps.tsv is the single list every installer
    reads, so it is the offline truth for what binary ships under
    what id: each manifest's crate_name must be that row's binary
    and package, and the row id is the slug except for the four
    documented naming-drift apps above. This audits identity and
    entry points only; it cannot prove a capability claim (pitch,
    associations) against a running binary offline -- see
    docs/APP_MANIFEST.md.
    """
    if catalog_text is None:
        try:
            catalog_text = read_bounded_text(SUITE_CATALOG)
        except (OSError, ValueError) as exc:
            return [f"packaging/suite-apps.tsv: cannot read: {exc}"]
    rows, errors = {}, []
    header = None
    for lineno, line in enumerate(catalog_text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if header is None:
            header = fields
            if len(set(header)) != len(header) or any(
                    not column or column != column.strip()
                    for column in header):
                errors.append("packaging/suite-apps.tsv: header has "
                              "duplicate or whitespace-padded columns")
                return errors
            for column in ("id", "binary", "package", "display"):
                if column not in header:
                    errors.append("packaging/suite-apps.tsv: header lacks "
                                  f"{column!r} column")
            if errors:
                return errors
            continue
        if len(fields) != len(header):
            errors.append(f"packaging/suite-apps.tsv:{lineno}: "
                          f"{len(fields)} fields, header has {len(header)}")
            continue
        row = dict(zip(header, fields))
        if row["id"] in rows:
            errors.append(f"packaging/suite-apps.tsv: duplicate id "
                          f"{row['id']!r}")
        if not row["id"] or not row["binary"] or not row["package"] or any(
                row[k] != row[k].strip() or any(c.isspace() for c in row[k])
                for k in ("id", "binary", "package")):
            errors.append(f"packaging/suite-apps.tsv:{lineno}: id/binary/"
                          "package must be non-empty, whitespace-free "
                          "identifiers")
        # One shipped binary, one catalog row: a second row naming
        # the same binary (under any id) makes installer identity
        # ambiguous even when no manifest claims the extra row.
        for other in rows.values():
            if other["binary"] == row["binary"] and row["binary"]:
                errors.append(f"packaging/suite-apps.tsv: binary "
                              f"{row['binary']!r} claimed by both "
                              f"{other['id']!r} and {row['id']!r}")
        rows[row["id"]] = row
    if header is None:
        return ["packaging/suite-apps.tsv: no header row"]
    for slug, (_, m) in sorted(manifests.items()):
        tag = f"apps/{slug}/app.toml"
        binary = m["binary"]
        crate_name, package_id = binary["crate_name"], binary["package_id"]
        suite_id = KNOWN_SUITE_ID_DRIFT.get(slug, slug)
        if crate_name != package_id and slug not in KNOWN_SUITE_ID_DRIFT:
            errors.append(
                f"{tag}: crate_name {crate_name!r} != package_id "
                f"{package_id!r} with no documented naming-drift "
                "exception (docs/APP_MANIFEST.md)")
        if slug in KNOWN_SUITE_ID_DRIFT and crate_name == package_id:
            errors.append(
                f"{tag}: crate_name now matches package_id "
                f"{package_id!r}; remove the stale naming-drift "
                "exception for this app")
        row = rows.get(suite_id)
        if row is None:
            errors.append(f"{tag}: no suite catalog row id {suite_id!r} "
                          "in packaging/suite-apps.tsv (manifest claims "
                          "an app no installer ships)")
            continue
        if row["binary"] != crate_name:
            errors.append(
                f"{tag}: crate_name {crate_name!r} != suite catalog "
                f"binary {row['binary']!r} for id {suite_id!r}")
        if row["package"] != crate_name:
            errors.append(
                f"{tag}: crate_name {crate_name!r} != suite catalog "
                f"package {row['package']!r} for id {suite_id!r}")
        want_display = KNOWN_SUITE_DISPLAY.get(
            slug, m.get("app", {}).get("name"))
        if row["display"] != want_display:
            errors.append(
                f"{tag}: suite catalog display {row['display']!r} != "
                f"manifest name {want_display!r} for id {suite_id!r} "
                "(installer name must not drift from listing name)")
    return errors


def check_entry_points(manifests):
    """Each manifest's crate must actually build the claimed binary.

    An explicit [[bin]] must name the manifest crate_name (the
    shipped binary the suite catalog lists) with a path that exists
    inside the crate; with no [[bin]], Cargo's implicit binary is
    src/main.rs named after the package, so that file must exist
    and autobins must not be off. A manifest pointing at a library
    crate with no entry point claims an app that does not ship. The
    entry file must also contain a `fn main` (lexical check, not
    rustc: an empty or library-only main.rs builds no binary), and
    every required-feature must be a defined feature (or optional
    dependency), not just a string repeated in `default`.
    """
    errors = []
    for slug, (_, m) in sorted(manifests.items()):
        tag = f"apps/{slug}/app.toml"
        crate_path = m["binary"]["crate_path"]
        crate_dir = contained_path(crate_path)
        if crate_dir is None or not crate_dir.is_dir():
            continue  # validate() already reports the bad crate_path
        try:
            cargo = tomllib.loads(
                read_bounded_text(crate_dir / "Cargo.toml"))
        except (OSError, ValueError) as exc:
            errors.append(f"{tag}: cannot parse {crate_path}/Cargo.toml: "
                          f"{exc}")
            continue
        bins = cargo.get("bin", [])
        if not isinstance(bins, list) or not all(
                isinstance(b, dict) for b in bins):
            errors.append(f"{tag}: {crate_path}/Cargo.toml [[bin]] "
                          "entries must be tables")
            continue
        crate_name = m["binary"]["crate_name"]
        if bins:
            names = [b.get("name") for b in bins]
            if len(set(names)) != len(names):
                errors.append(f"{tag}: duplicate [[bin]] names {names!r} "
                              f"in {crate_path}/Cargo.toml")
            if crate_name not in names:
                errors.append(
                    f"{tag}: no [[bin]] named {crate_name!r} in "
                    f"{crate_path}/Cargo.toml (found {names!r}); the "
                    "manifest claims a binary the crate does not build")
                continue
            features = cargo.get("features", {})
            if not isinstance(features, dict):
                features = {}
            default_features = features.get("default", [])
            if not isinstance(default_features, list):
                default_features = []
            defined = set(features)
            for deps_key in ("dependencies", "dev-dependencies",
                             "build-dependencies"):
                deps = cargo.get(deps_key, {})
                if isinstance(deps, dict):
                    defined |= {k for k, v in deps.items()
                                if isinstance(v, dict)
                                and v.get("optional") is True}
            for b in bins:
                if b.get("name") != crate_name:
                    continue
                required = b.get("required-features", [])
                if not isinstance(required, list) or not all(
                        isinstance(f, str) for f in required) or not \
                        set(required) <= set(default_features) or not \
                        set(required) <= defined:
                    errors.append(
                        f"{tag}: [[bin]] {crate_name!r} required-features "
                        f"{required!r} are not all in [features] default "
                        f"{default_features!r} / defined features "
                        f"{sorted(defined)!r}; a default build would "
                        "not produce the claimed binary")
                rel = b.get("path", "src/main.rs")
                entry = contained_path(f"{crate_path}/{rel}") \
                    if isinstance(rel, str) else None
                if entry is None or crate_dir not in entry.parents \
                        or not entry.is_file():
                    errors.append(
                        f"{tag}: [[bin]] {crate_name!r} path {rel!r} "
                        f"does not exist inside {crate_path}")
                else:
                    main_err = _entry_main_error(tag, entry, rel)
                    if main_err:
                        errors.append(main_err)
        else:
            if cargo.get("package", {}).get("autobins") is False:
                errors.append(
                    f"{tag}: {crate_path}/Cargo.toml sets autobins = "
                    "false with no [[bin]]; no binary is built")
            elif not (crate_dir / "src" / "main.rs").is_file() or \
                    (crate_dir / "src" / "main.rs").is_symlink():
                errors.append(
                    f"{tag}: {crate_path} has no [[bin]] and no "
                    "committed src/main.rs implicit entry point")
            else:
                main_err = _entry_main_error(
                    tag, crate_dir / "src" / "main.rs", "src/main.rs")
                if main_err:
                    errors.append(main_err)
    return errors


MAIN_FN_RE = re.compile(
    r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?"
    r"(?:async[ \t]+)?fn[ \t]+main[ \t]*\(")


def _entry_main_error(tag, entry, rel):
    try:
        if entry.lstat().st_nlink > 1:
            return f"{tag}: entry point {rel!r} is hardlinked"
        text = read_bounded_text(entry, 4 * 1024 * 1024)
    except (OSError, ValueError) as exc:
        return f"{tag}: cannot read entry point {rel!r}: {exc}"
    if not MAIN_FN_RE.search(text):
        return (f"{tag}: entry point {rel!r} contains no fn main; "
                "the crate builds no binary for the claimed app")
    return None


TIER_LABELS = {1: "Flagship", 2: "Utility", 3: "Companion"}
STATUS_LABELS = {
    "not-yet-standalone-released": "Merged in suite · Standalone pending",
    "released-prerelease-unsigned": "Released pre-release (unsigned)",
    "released-signed": "Released (signed)",
}
README_ROW_RE = re.compile(
    r'^\| <img src="(?P<icon>[^"]+)" width="28" alt=""> '
    r'\| \*\*(?P<name>[^*]+)\*\* '
    r'\| (?P<pitch>[^|]+) \| (?P<tier>[^|]+) \| (?P<status>[^|]+) '
    r'\| \[crabbyfiles\.com/apps/(?P<slug>[a-z-]+)\]'
    r'\(https://crabbyfiles\.com/apps/(?P=slug)\) \|$')


def check_readme_table(manifests, readme_text=None):
    """README app table must agree with the manifests it summarizes.

    The table is the public face of the 19 standalone apps; name,
    pitch, tier, release status, icon, and page slug are all manifest
    fields, so a manifest edit that skips the README (archive pitch,
    2026-12-18) is drift, not a copy choice.
    """
    if readme_text is None:
        try:
            readme_text = read_bounded_text(ROOT / "README.md")
        except (OSError, ValueError) as exc:
            return [f"README.md: cannot read: {exc}"]
    rows = {}
    errors = []
    # Rows hidden in HTML comments or fenced code blocks are not
    # published rows; the old line scan counted them, so commenting
    # out an app's row still passed. Strip both before scanning.
    visible = re.sub(r"<!--.*?-->", "", readme_text, flags=re.S)
    visible = re.sub(r"<pre\b.*?</pre>", "", visible,
                     flags=re.S | re.I)
    fence = None  # "`" or "~": both fence forms hide rows equally
    for line in visible.splitlines():
        stripped = line.lstrip()
        marker = None
        for char in ("`", "~"):
            if stripped.startswith(char * 3):
                marker = char
        if marker and fence is None:
            fence = marker
            continue
        if marker and marker == fence:
            fence = None
            continue
        if fence:
            continue
        match = README_ROW_RE.match(line)
        if not match and line.startswith("| <img"):
            errors.append(f"README.md: malformed app-table row the "
                          f"checker cannot audit: {line[:80]!r}")
        if match:
            slug = match.group("slug")
            if slug in rows:
                errors.append(f"README.md: duplicate app-table row for {slug}")
            rows[slug] = {k: v.strip() for k, v in match.groupdict().items()}
    for slug in sorted(set(manifests) - set(rows)):
        errors.append(f"README.md: no app-table row for apps/{slug}")
    for slug in sorted(set(rows) - set(manifests)):
        errors.append(f"README.md: app-table row {slug} has no manifest")
    for slug in sorted(set(rows) & set(manifests)):
        row, m = rows[slug], manifests[slug][1]
        expected = {
            "name": m["app"]["name"],
            "pitch": m["app"]["pitch"],
            "tier": TIER_LABELS.get(m["app"]["tier"]),
            "status": STATUS_LABELS.get(m["platforms"]["status"]),
            "icon": m["app"]["icon_master"],
        }
        for field, want in expected.items():
            if row[field] != want:
                errors.append(
                    f"README.md: {slug} {field} is {row[field]!r}, "
                    f"manifest says {want!r}")
    return errors


# Floor for the seeded suite, pinned at its proof19 size: an
# emptied/truncated test_app_manifest.py runs 0 tests and unittest
# still reports success (rc0, reproduced proof19), so "the suite
# passed" must also prove the suite was there. Raise this in the
# same commit that adds tests; never lower it to make a deletion
# pass. packaging/test-packaging.py pins the same floor on the
# direct `python3 tools/app-manifest/test_app_manifest.py` run.
MIN_SELF_TESTS = 53


def run_self_tests():
    """Run the seeded test_app_manifest.py suite beside this tool.

    Wired into .github/workflows/packaging.yml and
    packaging/test-packaging.py (proof19); this is the same suite
    via the tool's own entry. `check` does not run these tests.
    A suite that shrank below MIN_SELF_TESTS, or that skipped /
    expected-failed its way to green, is a failure, not a pass.
    """
    import importlib.util
    import unittest
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location(
        "test_app_manifest", here / "test_app_manifest.py")
    if spec is None or spec.loader is None:
        print("cannot load test_app_manifest.py", file=sys.stderr)
        return 2
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    count = suite.countTestCases()
    if count < MIN_SELF_TESTS:
        print(f"test_app_manifest.py holds {count} tests, below "
              f"the pinned floor of {MIN_SELF_TESTS} (suite "
              "emptied or truncated?)", file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.skipped or result.expectedFailures \
            or result.unexpectedSuccesses:
        print("seeded suite must not skip or expected-fail its "
              f"way to green (skipped={len(result.skipped)}, "
              f"expectedFailures={len(result.expectedFailures)}, "
              "unexpectedSuccesses="
              f"{len(result.unexpectedSuccesses)})",
              file=sys.stderr)
        return 1
    return 0 if result.wasSuccessful() else 1


def main(argv):
    # Exact argv shapes only: a typoed or extra argument must not run
    # the default check, and `generate <slug> extra` must not write
    # generated files while silently ignoring part of the command.
    args = argv[1:]
    if not args:
        cmd = "check"
    elif args in (["check"], ["check-generated"], ["summary"], ["test"]):
        cmd = args[0]
    elif len(args) == 2 and args[0] == "generate":
        cmd = "generate"
    else:
        print("usage: app_manifest.py "
              "[check | check-generated | summary | test | "
              "generate <slug>]",
              file=sys.stderr)
        return 2
    if cmd == "test":
        return run_self_tests()
    manifests, errors = load_manifests()
    if not manifests and not errors:
        print("no manifests found under apps/*/app.toml", file=sys.stderr)
        return 1
    validation_errors, warnings = validate(manifests)
    errors += validation_errors
    # Roster pin at the CLI level (not in validate/check_generated,
    # whose subset fixtures are legitimate): every real command
    # operates on the documented 19, never a silently shrunk suite.
    errors += check_roster(manifests)
    for w in warnings:
        print(f"WARN  {w}")
    if cmd in ("check", "check-generated"):
        # The drift gate + claims audit run only on schema-valid
        # manifests: generated_files()/the audit index fields the
        # validator has already proven present and well-typed.
        if not errors:
            errors += check_generated(manifests)
            errors += check_suite_catalog(manifests)
            errors += check_entry_points(manifests)
            if cmd == "check":
                errors += check_readme_table(manifests)
        for e in errors:
            print(f"ERROR {e}")
        tiers = {t: sum(1 for _, m in manifests.values()
                        if isinstance(m.get("app"), dict)
                        and m["app"].get("tier") == t)
                 for t in (1, 2, 3)}
        print(f"checked {len(manifests)} manifests "
              f"(tier1={tiers[1]} tier2={tiers[2]} tier3={tiers[3]}): "
              f"{len(errors)} errors, {len(warnings)} warnings")
        return 1 if errors else 0
    if errors:
        for e in errors:
            print(f"ERROR {e}")
        print("refusing to generate from invalid manifests", file=sys.stderr)
        return 1
    if cmd == "summary":
        for slug, (_, m) in sorted(manifests.items(),
                                   key=lambda kv: (kv[1][1]["app"]["tier"], kv[0])):
            app = m["app"]
            print(f"tier{app['tier']}  {slug:<12} {app['name']:<18} "
                  f"{m['binary']['package_id']:<18} crate={m['binary']['crate_path']}")
        return 0
    if cmd == "generate":
        if len(argv) < 3 or argv[2] not in manifests:
            print(f"usage: generate <slug>  (known: {', '.join(sorted(manifests))})",
                  file=sys.stderr)
            return 2
        slug = argv[2]
        files = generated_files(manifests[slug][1])
        problem = check_generate_destination(slug, files)
        if problem:
            print(f"error: {problem}", file=sys.stderr)
            return 2
        out = APPS_DIR / slug / "generated"
        out.mkdir(exist_ok=True)
        for filename, content in files.items():
            # O_NOFOLLOW closes the race between the preflight above
            # and the write: a destination swapped for a symlink in
            # between fails instead of writing through it.
            fd = os.open(out / filename,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                         | getattr(os, "O_NOFOLLOW", 0), 0o644)
            with os.fdopen(fd, "w") as fh:
                fh.write(content)
            print(f"wrote apps/{slug}/generated/{filename}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
