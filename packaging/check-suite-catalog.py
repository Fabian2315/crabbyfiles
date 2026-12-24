#!/usr/bin/env python3
"""Check every installer agrees with packaging/suite-apps.tsv.

The catalog is the single source of truth: the Linux installer,
the macOS bundle builder and the distro ISO build read the TSV
at packaging time, so they cannot drift. The Inno Setup script
cannot (ISCC has no TSV reader), so this checker verifies that
crabbyfiles.iss carries, for every catalog row, a component (or
the shared unchecked "shell" component for the shell layer), a
[Files] entry bound to it, a Start Menu [Icons] entry unless
the row is nodisplay, a deselect-on-upgrade sweep entry, and (for rows claiming
MimeTypes) the opt-in fileassoc OpenWithProgids/Capabilities
associations derived from the catalog; make-app.sh must carry
the same MIME->UTI translation for macOS bundles.

It also checks the reverse direction, which is how the shell
surfaces (launcher/notifications/quicksettings/search/widgets/
wm/lock/login) once drifted out of every installer except the
distro: every workspace binary target must have a catalog row
or an explicit exclusion below, the checked-in Linux suite
.desktop files must match the visible apps/tools rows
(nodisplay headless tools excluded), no
second distro manifest may reappear, and the version strings
packaging repeats (.iss AppVersion, AUR pkgver/.SRCINFO, Nix
version) must equal crates/app/Cargo.toml.

Round-26 depth: Inno comment lines cannot stand in for
components/files/icons/sweeps/associations; the component
set and the association ext/scheme set are exact (an extra
apps\\evil component or a .exe OpenWithProgids passed);
make-app.sh UTI mappings are parsed per claim (a pdf/png
UTI swap passed on substring presence); src/bin/<name>/main.rs
binaries are discovered; catalog Categories must be known
freedesktop categories; and checked-in suite desktops pin
Type/Terminal/NoDisplay/Icon, not just Categories/Exec/
MimeType (a Type=Link desktop with a URL passed).

Stdlib only. Exit 1 with one line per problem.
Usage: check-suite-catalog.py [--root DIR]  (--root exists so
packaging/test-packaging.py can run negative tests against a
mutated fixture tree.)
"""
import os
import stat
import argparse
import pathlib
import re
import sys


MAX_READ_BYTES = 8 * 1024 * 1024


def _read_bounded(path, limit, head=False):
    """Read at most limit bytes from a regular file, refusing
    non-regular files (a fifo in the checked tree must not hang the
    checker) and files over the limit (proven by reading limit+1
    bytes, not by trusting metadata)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"refusing to read non-regular file: {path}")
        chunks, total = [], 0
        while total < limit + (0 if head else 1):
            chunk = os.read(fd, min(65536, limit + (0 if head else 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if not head and total > limit:
            raise OSError(f"file exceeds {limit} bytes: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_text_bounded(path, errors="strict"):
    return _read_bounded(path, MAX_READ_BYTES).decode("utf-8", errors)


def read_bytes_bounded(path):
    return _read_bounded(path, MAX_READ_BYTES)


def read_head_bounded(path, count):
    return _read_bounded(path, count, head=True)

GROUPS = {"core", "apps", "tools", "shell"}

# Freedesktop registered categories (main + the additional
# ones this catalog uses). An invented token lands verbatim
# in generated .desktop files and menu placement silently
# breaks; shape alone used to accept any [A-Za-z]+ token.
KNOWN_CATEGORIES = {
    "AudioVideo", "Audio", "Video", "Development", "Education",
    "Game", "Graphics", "Network", "Office", "Science",
    "Settings", "System", "Utility",
    "Archiving", "Calculator", "Calendar", "Clock",
    "Compression", "Email", "FileManager", "FileTools",
    "Filesystem", "HardwareSettings", "Monitor",
    "PackageManager", "Photography", "Player", "Presentation",
    "RasterGraphics", "Security", "Spreadsheet",
    "TerminalEmulator", "TextEditor", "Viewer", "WebBrowser",
    "WordProcessor",
}

# Catalog MimeType -> (macOS UTI, file extensions). The catalog
# row is the claim; Linux reads it directly (.desktop MimeType),
# macOS translates it in make-app.sh (mime_uti_exts, same table),
# and Windows cannot read the TSV, so the .iss OpenWithProgids /
# Capabilities entries are verified against this derivation. A
# catalog MIME type with no entry here fails: associations must
# never silently exist on one platform and vanish on another.
MIME_HANDLERS = {
    'application/zip': ('public.zip-archive', ['zip']),
    'application/x-tar': ('public.tar-archive', ['tar']),
    'application/gzip': ('org.gnu.gnu-zip-archive', ['gz', 'tgz']),
    'application/x-xz': ('org.tukaani.xz-archive', ['xz']),
    'application/x-bzip2': ('org.bzip.bzip2-archive', ['bz2']),
    'application/zstd': ('com.github.facebook.zstd', ['zst']),
    'application/x-7z-compressed': ('org.7-zip.7-zip-archive', ['7z']),
    'application/vnd.rar': ('com.rarlab.rar-archive', ['rar']),
    'text/html': ('public.html', ['html', 'htm']),
    'text/calendar': ('com.apple.ical.ics', ['ics']),
    'image/png': ('public.png', ['png']),
    'image/jpeg': ('public.jpeg', ['jpg', 'jpeg']),
    'image/gif': ('com.compuserve.gif', ['gif']),
    'image/webp': ('org.webmproject.webp', ['webp']),
    'image/bmp': ('com.microsoft.bmp', ['bmp']),
    'image/svg+xml': ('public.svg-image', ['svg']),
    'audio/mpeg': ('public.mp3', ['mp3']),
    'audio/flac': ('org.xiph.flac', ['flac']),
    'audio/ogg': ('org.xiph.ogg-audio', ['ogg', 'oga']),
    'audio/wav': ('com.microsoft.waveform-audio', ['wav']),
    'video/mp4': ('public.mpeg-4', ['mp4', 'm4v']),
    'video/webm': ('org.webmproject.webm', ['webm']),
    'video/x-matroska': ('org.matroska.mkv', ['mkv']),
    'application/pdf': ('com.adobe.pdf', ['pdf']),
    'text/plain': ('public.plain-text', ['txt', 'text', 'log']),
    'text/markdown': ('net.daringfireball.markdown', ['md', 'markdown']),
    'text/x-rust': ('org.rust-lang.rust', ['rs']),
    'text/x-python': ('public.python-script', ['py']),
    'text/x-csrc': ('public.c-source', ['c', 'h']),
    'text/x-shellscript': ('public.shell-script', ['sh']),
    'application/json': ('public.json', ['json']),
}

def _progid(app_id):
    return "CrabbyFiles." + "".join(
        w.capitalize() for w in app_id.split("-"))



# Workspace binary targets deliberately NOT in the catalog.
# Adding a binary crate without a catalog row fails this check
# until it is catalogued or excluded here with a reason. (The
# headless crabby-agent CLI + crabby-agent-mcp MCP server ARE
# catalogued: tools/nodisplay/terminal rows, so every installer
# and the distro ISO ship them with no menu presence.)
EXCLUDED_BINARIES = {
    # Explorer thumbnail COM server DLL; installed by the Inno
    # core component beside crabbyfiles.exe, not an app.
    "crabby_shell": "thumbnail COM DLL, core component file",
    # Quarantined rustls prototype (excluded from the workspace,
    # ADR 0002 step 2); never shipped.
    "probe": "tls-rustls prototype, excluded from workspace",
    # Compat guest-side agent: runs inside a VM guest over the
    # virtio-serial channel, never as a host suite app.
    "crabby-guest-agent": "VM guest agent, not a host suite app",
    # Privileged installer helper: invoked via polkit by the
    # installer GUI on the live image, never a launchable app.
    "crabby-installer-helper": "polkit installer helper, not a suite app",
}

# Checked-in packaging/linux/suite/*.desktop files that are not
# catalog binaries: Settings is a view inside crabby-shell
# (Exec=crabby-shell --view=control), registered by the shell
# registry in crates/crabby-shell/src/suite.rs, not an installer
# component. Shell surfaces get generated NoDisplay entries from
# install.sh instead of checked-in files.
EXTRA_SUITE_DESKTOPS = {"crabby-settings"}


def _glob_capped(base, pattern, cap=10000):
    """Sorted glob with an entry cap: sorted(glob(...)) loaded
    every match before checking any, so a planted tree with
    millions of entries hung/OOMed the checker."""
    out = []
    for path in base.glob(pattern):
        out.append(path)
        if len(out) > cap:
            raise OSError(
                f"{base}/{pattern} matches more than {cap} "
                "entries; refusing an unbounded scan")
    return sorted(out)


def workspace_binaries(root):
    """Map binary target name -> crate dir, from Cargo.toml files.

    Covers explicit [[bin]] names, src/main.rs (binary named
    after the package) and src/bin/*.rs. Library-only crates
    (foundation, platform, crabby-suite-ui, ...) yield nothing.
    Values are (crate dir, cargo package name) so the catalog's
    package column can be checked (crabby-agent-mcp is built by
    the crabby-agent package).
    """
    binaries = {}
    for manifest in _glob_capped(root, "crates/*/Cargo.toml"):
        crate = manifest.parent
        text = read_text_bounded(manifest)
        pkg = re.search(r'\[package\][^\[]*?^name\s*=\s*"([^"]+)"',
                        text, re.M | re.S)
        names = re.findall(r'\[\[bin\]\][^\[]*?^name\s*=\s*"([^"]+)"',
                           text, re.M | re.S)
        if (crate / "src" / "main.rs").is_file() and pkg:
            names.append(pkg.group(1))
        names += [p.stem for p in _glob_capped(crate, "src/bin/*.rs")]
        # Cargo also discovers src/bin/<name>/main.rs; that
        # form shipped an uncatalogued binary unseen.
        names += [p.parent.name for p in _glob_capped(
            crate, "src/bin/*/main.rs")]
        for name in names:
            # Two crates producing the same binary name: the
            # catalog/installer can only ship one, so the second
            # must surface instead of setdefault hiding it.
            if name in binaries and binaries[name][0] != crate:
                binaries[name] = (binaries[name][0],
                                  binaries[name][1], crate)
            else:
                binaries.setdefault(
                    name, (crate, pkg.group(1) if pkg else None))
    return binaries

class _Once(argparse.Action):
    """Refuse a repeated flag instead of silently last-winning."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest + "_seen", False):
            parser.error(f"{option_string} given more than once")
        setattr(namespace, self.dest + "_seen", True)
        setattr(namespace, self.dest, values)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", action=_Once, type=str, default=None)
    args = parser.parse_args()
    if args.root == "":
        parser.error("--root must not be empty")
    root = pathlib.Path(args.root) if args.root is not None else \
        pathlib.Path(__file__).resolve().parent.parent
    problems = []
    err = problems.append

    rows = []
    tsv = root / "packaging" / "suite-apps.tsv"
    try:
        tsv_text = read_text_bounded(tsv)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"suite catalog check FAILED:\n  - cannot read {tsv}: {exc}")
        return 1
    # The header is the first data line and names every column
    # in order (install.sh parses positionally): a renamed,
    # duplicated or second header is not this catalog.
    header = ["id", "binary", "display", "group", "categories",
              "comment", "nodisplay", "generic", "mimetype",
              "keywords", "execargs", "package", "terminal"]
    seen_header = False
    for lineno, line in enumerate(tsv_text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if not seen_header:
            seen_header = True
            if fields != header:
                err(f"suite-apps.tsv:{lineno}: header {fields} "
                    f"!= expected {header}")
            continue
        if fields == header or fields[0] == "id":
            err(f"suite-apps.tsv:{lineno}: second header row")
            continue
        if len(fields) != 13:
            err(f"suite-apps.tsv:{lineno}: expected 13 fields, "
                f"got {len(fields)}")
            continue
        rows.append(fields)
    if not seen_header:
        err("suite-apps.tsv: missing header row")
    ids = [r[0] for r in rows]
    binaries = [r[1] for r in rows]
    groups = [r[3] for r in rows]
    for label, values in (("id", ids), ("binary", binaries),
                          ("display", [r[2].lower() for r in rows])):
        if len(values) != len(set(values)):
            err(f"suite-apps.tsv: duplicate {label}")
    if groups.count("core") != 1:
        err(f"suite-apps.tsv: expected 1 core row, "
            f"got {groups.count('core')}")
    for (app_id, _bin, display, group, categories, comment,
         nodisplay, generic, _mime, _kw, execargs, package,
         terminal) in rows:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", app_id):
            err(f"{app_id}: id must be a lowercase slug")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", _bin):
            err(f"{app_id}: binary {_bin!r} must be a lowercase "
                "slug (it becomes an installer/desktop file name)")
        if group not in GROUPS:
            err(f"{app_id}: unknown group {group!r}")
        # Fields land verbatim in generated .desktop entries:
        # closed token shapes, no control chars, no duplicate
        # list entries, display is a plain shortcut name.
        if not re.fullmatch(r"([A-Za-z]+;)+", categories) or \
                len(categories.split(";")) != \
                len(set(categories.split(";"))):
            err(f"{app_id}: Categories must be unique "
                "';'-terminated tokens")
        for category in filter(None, categories.split(";")):
            if category not in KNOWN_CATEGORIES:
                err(f"{app_id}: unknown freedesktop category "
                    f"{category!r}")
        if not display or not comment or not generic:
            err(f"{app_id}: display/comment/generic must be non-empty")
        if any(ord(c) < 32 or ord(c) == 127
               for c in display + comment + generic):
            err(f"{app_id}: display/comment/generic has "
                "control characters")
        if display != display.strip() or display.startswith(".") \
                or display.endswith(".") or any(
                    c in display for c in '/\\:*?"<>|'):
            err(f"{app_id}: display {display!r} is not a plain "
                "shortcut name")
        if nodisplay not in ("true", "false"):
            err(f"{app_id}: nodisplay must be true/false")
        if nodisplay == "true" and group not in ("shell", "tools"):
            err(f"{app_id}: only shell surfaces and headless "
                "tools may be nodisplay")
        if terminal not in ("true", "false"):
            err(f"{app_id}: terminal must be true/false")
        if terminal == "true" and nodisplay != "true":
            err(f"{app_id}: terminal rows are headless and "
                "must be nodisplay")
        if not re.fullmatch(r"[a-z0-9-]+", package):
            err(f"{app_id}: package must be a cargo package name")
        if execargs not in ("", "%F", "%U"):
            err(f"{app_id}: execargs must be '', %F or %U")
        if not re.fullmatch(r"([a-z0-9][a-z0-9 -]*;)*", _kw) or \
                len(_kw.split(";")) != len(set(_kw.split(";"))):
            err(f"{app_id}: keywords must be unique "
                "';'-terminated tokens")
        if _mime and (not _mime.endswith(";") or ";;" in _mime
                      or len(_mime.split(";")) !=
                      len(set(_mime.split(";")))):
            err(f"{app_id}: mimetype claims must be unique "
                "';'-terminated entries")

    # Catalog <-> workspace binary crates, both directions.
    ws_binaries = workspace_binaries(root)
    for binary, entry in sorted(ws_binaries.items()):
        if len(entry) > 2:
            err(f"{binary}: binary target produced by both "
                f"{entry[0].relative_to(root)} and "
                f"{entry[2].relative_to(root)}; catalog can "
                "only ship one")
    for row in rows:
        binary, package = row[1], row[11]
        if binary not in ws_binaries:
            err(f"{binary}: catalog row but no workspace binary target")
        elif ws_binaries[binary][1] != package:
            err(f"{binary}: catalog package {package} != workspace "
                f"package {ws_binaries[binary][1]}")
    for binary, (crate, _pkg) in sorted(ws_binaries.items()):
        if binary not in binaries and binary not in EXCLUDED_BINARIES:
            err(f"{binary} ({crate.relative_to(root)}): workspace "
                "binary with no suite-apps.tsv row and no exclusion "
                "in check-suite-catalog.py (installer drift)")

    # Inno script. Comment lines (; in sections, // in
    # [Code]) are not entries: commenting out a component,
    # its [Files] entry, icon and sweep used to pass every
    # substring check while the installer lost the app.
    iss_raw = read_text_bounded(
        (root / "packaging/windows/crabbyfiles.iss"))
    iss = "\n".join(
        line for line in iss_raw.splitlines()
        if not line.lstrip().startswith((";", "//")))
    for (app_id, binary, display, group, _cat, _comment,
         nodisplay, *_rest) in rows:
        if group == "core":
            # Core was skipped entirely: deleting its [Files]
            # entry (installer without the main exe) passed.
            if not re.search(
                    r'Source: "[^"\n]*\{#AppExeName\}"[^\n]*'
                    r"Components: core\b", iss):
                err("crabbyfiles.iss: core [Files] entry for "
                    "{#AppExeName} missing or not bound to core")
            if '{group}\\{#AppName}"' not in iss:
                err("crabbyfiles.iss: missing Start Menu icon "
                    "for core {#AppName}")
            continue
        # Shell layer = one unchecked top-level component bundling
        # crabby-shell plus its surfaces; apps/tools get one
        # component each under their group.
        # Inno component names allow only alphanumerics,
        # underscores and slashes: catalog ids use hyphens, so
        # the .iss component name maps them to underscores.
        component = "shell" if group == "shell" else \
            f"{group}\\{app_id.replace('-', '_')}"
        if not re.search(
                rf'Name:\s*"{re.escape(component)}"', iss):
            err(f"crabbyfiles.iss: missing component {component}")
        if not re.search(rf"{re.escape(binary)}\.exe\"[^\n]*"
                         rf"Components: {re.escape(component)}\b", iss):
            err(f"crabbyfiles.iss: {binary}.exe [Files] entry missing "
                f"or not bound to {component}")
        if nodisplay == "true":
            if f'{{group}}\\{display}"' in iss:
                err(f"crabbyfiles.iss: nodisplay {display} must not "
                    "get a Start Menu icon")
        elif f'{{group}}\\{display}"' not in iss:
            err(f"crabbyfiles.iss: missing Start Menu icon for {display}")
        if f"RemoveIfDeselected('{component}', '{binary}.exe'" not in iss:
            err(f"crabbyfiles.iss: missing deselect sweep for {binary}.exe")
        if group in ("apps", "tools") and not re.search(
                rf'Name: "{re.escape(component)}";[^\n]*Types: full\b',
                iss):
            err(f"crabbyfiles.iss: {component} must be Types: full")
    # Anchored to a section-header line: a comment mentioning
    # [Components] must not stand in for the section (and the
    # unanchored split crashed with IndexError when the
    # section was renamed away entirely).
    components_match = re.search(r"^\[Components\][ \t]*$",
                                 iss, re.M)
    if components_match is None:
        err("crabbyfiles.iss: missing [Components] section")
        components_section = ""
    else:
        components_section = iss[components_match.end():].split(
            "[", 1)[0]
    for name in re.findall(r'Name:\s*"([^"]+)"', components_section):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\\[A-Za-z_][A-Za-z0-9_]*)*", name):
            err(f"crabbyfiles.iss: component name {name!r} is not "
                "Inno-valid (alphanumerics/underscores/slashes only)")
    # Exact component set: an extra apps\evil component (with
    # a non-exe payload the exe scan cannot see) installed
    # unchecked beside the catalog components.
    expected_components = {"core", "shell", "apps", "tools"} | {
        f"{r[3]}\\{r[0].replace('-', '_')}"
        for r in rows if r[3] in ("apps", "tools")}
    actual_components = set(re.findall(
        r'Name:\s*"([^"]+)"', components_section))
    for name in sorted(actual_components - expected_components):
        err(f"crabbyfiles.iss: component {name} is not in "
            "suite-apps.tsv")
    for name in sorted(expected_components - actual_components):
        err(f"crabbyfiles.iss: missing component {name}")
    known = {f"{b}.exe" for b in binaries}
    # Every .exe named anywhere, not just crabby-*.exe: an
    # added evil.exe / CRABBY-EVIL.EXE [Files] entry shipped
    # unchecked. Non-catalog names the script legitimately
    # mentions (compiler, uninstaller, probes) are pinned.
    allowed_exes = known | {"iscc.exe", "setup.exe",
                            "unins000.exe", "where.exe"}
    for exe in sorted({e.lower() for e in re.findall(
            r"[A-Za-z0-9_.-]+\.exe", iss, re.I)} - allowed_exes):
        err(f"crabbyfiles.iss: {exe} is not in suite-apps.tsv")
    # Exactly one [Files] Source per catalog binary: a second
    # crabby-pdf.exe bound to shell shipped even when apps\pdf
    # was deselected (existence of the right binding was all
    # that was checked).
    files_match = re.search(r"^\[Files\][ \t]*$", iss, re.M)
    files_section = iss[files_match.end():].split("\n[", 1)[0] \
        if files_match else ""
    for binary in binaries:
        count = len(re.findall(
            rf'Source: "[^"\n]*{re.escape(binary)}\.exe"',
            files_section))
        if binary == "crabbyfiles":
            count += len(re.findall(
                r'Source: "[^"\n]*\{#AppExeName\}"',
                files_section))
        if count != 1:
            err(f"crabbyfiles.iss: {binary}.exe has {count} "
                "[Files] Source entries (want exactly 1)")
    if not re.search(r'Name: "core";[^\n]*Types: full compact custom;'
                     r'[^\n]*Flags: fixed', iss):
        err("crabbyfiles.iss: core must be fixed in full/compact/custom")
    # Opt-in shell: in no Type means unchecked by default.
    # ("unchecked" is a [Tasks] flag; ISCC rejects it here.)
    if re.search(r'Name: "shell";[^\n]*Flags:[^\n]*unchecked', iss):
        err("crabbyfiles.iss: shell component must not use the "
            "[Tasks]-only unchecked flag")
    if re.search(r'Name: "shell";[^\n]*Types:', iss):
        err("crabbyfiles.iss: shell must be in no install Type")
    # Header cargo build list: every catalog package (the
    # package column; crabby-agent builds both agent binaries)
    # plus the shell DLL.
    # The build list legitimately lives in the header comment.
    built = set(re.findall(r"-p\s+([a-z0-9-]+)",
                           iss_raw.split("[Setup]")[0]))
    for package in sorted({r[11] for r in rows}):
        if package not in built:
            err(f"crabbyfiles.iss header: build list misses -p {package}")
    if "crabby-shell-dll" not in built:
        err("crabbyfiles.iss header: build list misses -p crabby-shell-dll")


    # File/URL associations: catalog MimeType claims must land
    # on Windows (.iss, verified here) and macOS (make-app.sh
    # translation table covers every claimed MIME type). The
    # fileassoc task is opt-in/unchecked and OpenWithProgids +
    # Capabilities never seize an existing default.
    if not re.search(r'Name: "fileassoc";[^\n]*Flags: unchecked', iss):
        err("crabbyfiles.iss: fileassoc task must exist, unchecked")
    make_app = read_text_bounded(root / "packaging/macos/make-app.sh")
    claimed_exts, claimed_schemes = set(), set()
    for (app_id, binary, display, group, _cat, _comment,
         _nodisplay, _generic, mime, *_rest) in rows:
        exts, schemes = [], []
        for claim in filter(None, mime.split(";")):
            if claim.startswith("x-scheme-handler/"):
                scheme = claim.split("/", 1)[1]
                if not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
                    err(f"{app_id}: bad URL scheme {scheme!r}")
                schemes.append(scheme)
            elif claim == "inode/directory":
                if group != "core":
                    err(f"{app_id}: inode/directory is core-only")
            elif claim in MIME_HANDLERS:
                exts += MIME_HANDLERS[claim][1]
                uti, handler_exts = MIME_HANDLERS[claim]
                # The mapping line itself, not substring
                # presence: swapping the pdf/png UTIs left
                # both strings in make-app.sh and passed.
                mapping = re.search(
                    rf"^\s*{re.escape(claim)}\)\s*printf\s+"
                    rf"'%s %s\\n'\s+\"([^\"]+)\"\s+\"([^\"]+)\"",
                    make_app, re.M)
                if not mapping or mapping.group(1) != uti or \
                        mapping.group(2).split() != handler_exts:
                    err(f"make-app.sh: UTI mapping for {claim} "
                        f"must be {uti} {' '.join(handler_exts)} "
                        f"(claimed by {app_id})")
            else:
                err(f"{app_id}: catalog MIME type {claim} has no "
                    "handler mapping in check-suite-catalog.py "
                    "(add UTI/extensions + .iss associations)")
        claimed_exts.update(exts)
        claimed_schemes.update(schemes)
        if group == "core" or (not exts and not schemes):
            continue
        component = f"{group}\\{app_id.replace('-', '_')}"
        pid = _progid(app_id)
        want = [
            f'Software\\Classes\\{pid}\\shell\\open\\command',
            f'{binary}.exe"" ""%1"',
            f'Software\\RegisteredApplications"; ValueType: string; '
            f'ValueName: "{display}"',
        ]
        for ext in exts:
            want.append(
                f'Software\\Classes\\.{ext}\\OpenWithProgids"; '
                f'ValueType: string; ValueName: "{pid}"')
            want.append(
                f'{display}\\Capabilities\\FileAssociations"; '
                f'ValueType: string; ValueName: ".{ext}"; '
                f'ValueData: "{pid}"')
        for scheme in schemes:
            want.append(
                f'{display}\\Capabilities\\URLAssociations"; '
                f'ValueType: string; ValueName: "{scheme}"; '
                f'ValueData: "{pid}"')
        for needle in want:
            # Every matching line, not just the first: an
            # ungated duplicate after the correct gated line
            # broke the opt-in promise unchecked.
            lines = [ln for ln in iss.splitlines()
                     if needle in ln]
            if not lines:
                err(f"crabbyfiles.iss: {app_id} association missing: "
                    f"{needle}")
            elif any("Tasks: fileassoc" not in ln or
                     f"Components: {component}" not in ln
                     for ln in lines):
                err(f"crabbyfiles.iss: {app_id} association not "
                    f"gated on fileassoc+{component}: {needle}")
    # Reverse direction: every association in the .iss must
    # be claimed by the catalog. A gated .exe OpenWithProgids
    # (or an https URLAssociation) shipped unchecked because
    # only claimed associations were looked for.
    for ext in sorted(set(re.findall(
            r"Software\\Classes\\\.([A-Za-z0-9]+)\\OpenWithProgids",
            iss, re.I)) - claimed_exts):
        err(f"crabbyfiles.iss: .{ext} OpenWithProgids is not "
            "claimed by any catalog MimeType")
    for ext in sorted(set(re.findall(
            r"Capabilities\\FileAssociations\";[^\n]*"
            r"ValueName:\s*\"\.([A-Za-z0-9]+)\"", iss, re.I))
            - claimed_exts):
        err(f"crabbyfiles.iss: .{ext} FileAssociations is not "
            "claimed by any catalog MimeType")
    for scheme in sorted(set(re.findall(
            r"Capabilities\\URLAssociations\";[^\n]*"
            r"ValueName:\s*\"([^\"]+)\"", iss, re.I))
            - claimed_schemes):
        err(f"crabbyfiles.iss: {scheme} URLAssociations is not "
            "claimed by any catalog MimeType")
    # No association may write a default handler: the extension
    # key itself (Software\Classes\.<ext> default value) and
    # UserChoice are never ours to set from an installer.
    # Registry keys are case-insensitive (.PDF, userchoice).
    if re.search(r"userchoice", iss, re.I):
        err("crabbyfiles.iss: must not write UserChoice defaults")
    for ext in sorted({e for _u, es in MIME_HANDLERS.values()
                       for e in es}):
        if re.search(rf'Subkey: "Software\\Classes\\\.{ext}";',
                     iss, re.I):
            err(f"crabbyfiles.iss: .{ext} default handler must not "
                "be seized (OpenWithProgids only)")

    # Version strings packaging repeats.
    app_manifest = read_text_bounded((root / "crates/app/Cargo.toml"))
    match = re.search(r'^version\s*=\s*"([^"]+)"', app_manifest, re.M)
    version = match.group(1) if match else None
    if not version:
        err("crates/app/Cargo.toml: no version found")
    else:
        checks = [
            ("crabbyfiles.iss AppVersion",
             re.search(r'#define AppVersion "([^"]+)"', iss)),
            ("packaging/aur/PKGBUILD pkgver", re.search(
                r"^pkgver=(\S+)",
                read_text_bounded((root / "packaging/aur/PKGBUILD")), re.M)),
            ("packaging/aur/.SRCINFO pkgver", re.search(
                r"^\s*pkgver = (\S+)",
                read_text_bounded((root / "packaging/aur/.SRCINFO")), re.M)),
            ("packaging/nix/package.nix version", re.search(
                r'^\s*version = "([^"]+)";',
                read_text_bounded((root / "packaging/nix/package.nix")), re.M)),
        ]
        for label, found in checks:
            if not found:
                err(f"{label}: not found")
            elif found.group(1) != version:
                err(f"{label} is {found.group(1)}, crates/app is {version}")
        # Every crate manifest too: crabby-office sat at 0.1.3
        # while the rest of the suite was 0.2.0 (v0.2 visual /
        # release QA) because only packaging strings were checked.
        for manifest in _glob_capped(root / "crates", "*/Cargo.toml"):
            found = re.search(r'^version\s*=\s*"([^"]+)"',
                              read_text_bounded(manifest), re.M)
            if not found:
                err(f"{manifest.relative_to(root)}: no version found")
            elif found.group(1) != version:
                err(f"{manifest.relative_to(root)} is {found.group(1)}, "
                    f"crates/app is {version}")

    # No second catalog may reappear; every consumer reads the TSV.
    if (root / "packaging/distro/suite-apps.tsv").exists():
        err("packaging/distro/suite-apps.tsv exists: the distro must "
            "read packaging/suite-apps.tsv, not a second manifest")
    for rel in ("packaging/distro/build-iso.sh",
                "packaging/distro/stage-suite.sh",
                "packaging/distro/validate-distro.sh",
                "packaging/linux/install.sh",
                "packaging/macos/make-app.sh"):
        text = read_text_bounded((root / rel))
        if "suite-apps.tsv" not in text:
            err(f"{rel}: does not reference suite-apps.tsv")
        if "distro/suite-apps" in text:
            err(f"{rel}: references the removed distro manifest")

    # Checked-in Linux suite .desktop files == visible apps/tools.
    suite_dir = root / "packaging/linux/suite"
    on_disk = {p.stem for p in _glob_capped(suite_dir, "*.desktop")}
    expected = {r[1] for r in rows
                if r[3] in ("apps", "tools") and r[6] == "false"}
    expected |= EXTRA_SUITE_DESKTOPS
    for name in sorted(expected - on_disk):
        err(f"packaging/linux/suite/{name}.desktop missing")
    for name in sorted(on_disk - expected):
        err(f"packaging/linux/suite/{name}.desktop is not a visible "
            "apps/tools catalog row (stale or shell surface)")

    # Functional fields of the checked-in desktops must match the
    # catalog row install.sh generates from: a static entry that
    # drops MimeType/%F (or claims associations the catalog does
    # not) silently breaks Open With / default-app handling for
    # anyone shipping the checked-in files. Name/Comment/Keywords
    # may be richer in the static files and are not pinned.
    by_binary = {r[1]: r for r in rows}
    for name in sorted(on_disk & expected - EXTRA_SUITE_DESKTOPS):
        row = by_binary[name]
        entry = {}
        section = None
        # Bounded read: a line-split unbounded read evaded
        # the bounded-helper pin in test-packaging.py, so a fifo or
        # oversized .desktop hung/loaded whole here.
        for line in read_text_bounded(
                suite_dir / f"{name}.desktop").splitlines():
            if line.startswith("["):
                section = line
            elif section == "[Desktop Entry]" and "=" in line:
                key, value = line.split("=", 1)
                if key in entry:
                    err(f"packaging/linux/suite/{name}.desktop "
                        f"duplicate key {key} (first value "
                        "checked, parsers may take the last)")
                entry.setdefault(key, value)
        want = {"Categories": row[4],
                "Exec": (row[1] + " " + row[10]).strip(),
                "MimeType": row[8]}
        for key, value in want.items():
            if entry.get(key, "") != value:
                err(f"packaging/linux/suite/{name}.desktop {key}="
                    f"{entry.get(key, '')!r} != catalog {value!r}")
        # Functional identity too: Type=Link with a URL, a
        # hidden (NoDisplay) or terminal entry, or a foreign
        # icon all passed while the catalog row said visible
        # application. Absent NoDisplay/Terminal means false.
        if entry.get("Type") != "Application":
            err(f"packaging/linux/suite/{name}.desktop Type="
                f"{entry.get('Type')!r} != Application")
        if "URL" in entry:
            err(f"packaging/linux/suite/{name}.desktop must "
                "not carry a URL (Type=Link) entry")
        if entry.get("Terminal", "false") != row[12]:
            err(f"packaging/linux/suite/{name}.desktop "
                f"Terminal={entry.get('Terminal')!r} != "
                f"catalog {row[12]}")
        if entry.get("NoDisplay", "false") != row[6]:
            err(f"packaging/linux/suite/{name}.desktop "
                f"NoDisplay={entry.get('NoDisplay')!r} != "
                f"catalog {row[6]}")
        # Own icon, or the shared core icon for rows with no
        # per-app icon yet (crabby-agent-host) -- never a
        # foreign icon name.
        if entry.get("Icon") not in (row[1], "crabbyfiles"):
            err(f"packaging/linux/suite/{name}.desktop Icon="
                f"{entry.get('Icon')!r} != {row[1]}")

    if problems:
        print("suite catalog check FAILED:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    counts = {g: groups.count(g) for g in GROUPS}
    hidden = sum(1 for r in rows if r[6] == "true")
    print(f"suite catalog OK: {len(rows)} rows ({counts['core']} core + "
          f"{counts['apps']} apps + {counts['tools']} tools + "
          f"{counts['shell']} shell, {hidden} nodisplay) agree across "
          "suite-apps.tsv, crates/, crabbyfiles.iss, linux suite "
          "desktops, and packaging versions")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
