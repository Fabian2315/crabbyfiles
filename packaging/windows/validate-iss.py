#!/usr/bin/env python3
"""Static validation of packaging/windows/crabbyfiles.iss (Linux/CI).

This is compile *preparation*, not a compile. It catches, on any
OS and without Inno Setup, the classes of mistake that otherwise
only surface as a cryptic ISCC failure on Windows:

- section structure (known sections, no duplicates, [Code] last),
  #define expansion (unknown defines are errors), and entry
  parameter parsing (quoted strings, ``;`` separators, ``\\`` line
  continuations);
- [Setup] identity/version/scope values (AppId GUID shape,
  AppVersion == crates/app/Cargo.toml, per-user default, x64,
  output name) and that LicenseFile / SetupIconFile resolve to
  real repo files (the icon must carry ICO magic);
- every non-build [Files] Source: path exists in the repo;
  build-output sources (target/release/*.exe|dll) are checked
  against packaging/suite-apps.tsv and only required to exist
  with --require-binaries (a fresh checkout has none);
- cross-references: Types/Components/Tasks named by [Files],
  [Icons], [Registry], [Run]/[UninstallRun] entries exist,
  component parents exist, [Icons]/[Run] targets are files the
  installer actually installs, [Code] deselect-sweep entries name
  real components/exes, duplicate names/destinations rejected;
- flag spelling per section (a typo'd flag is an ISCC error),
  HKCU-only registry writes (per-user install policy), and the
  silent-install contract documented in the .iss header plus
  skipifsilent on the post-install launch.

What this cannot prove: that ISCC compiles the script, that the
Pascal [Code] is semantically correct, or that install/upgrade/
uninstall behave on Windows. That still needs the Windows CI job
(.github/workflows/packaging.yml windows-installer) observed
green and real-hardware smoke; see installer-notes.md and
docs/INSTALLER_VERIFICATION.md. Stdlib only, no network/telemetry.

Usage: validate-iss.py [--root DIR] [--iss FILE]
                       [--require-binaries]
Exit 1 with one line per problem.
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

KNOWN_SECTIONS = [
    "Setup", "Languages", "Messages", "Types", "Components",
    "Tasks", "Files", "Icons", "Registry", "UninstallRun",
    "UninstallDelete", "Run", "Code",
]
# Flags this script is allowed to use, per section. Deliberately
# the subset CrabbyFiles needs: a new flag is a reviewable diff
# here, and a typo fails on Linux instead of in ISCC.
ALLOWED_FLAGS = {
    "Types": {"iscustom"},
    "Components": {"fixed"},
    "Tasks": {"unchecked", "checkedonce"},
    "Files": {"ignoreversion", "restartreplace", "recursesubdirs",
               "createallsubdirs", "onlyifdoesntexist"},
    "Icons": {"createonlyiffileexists", "dontcloseonexit"},
    "Registry": {"uninsdeletekey", "uninsdeletevalue",
                 "createvalueifdoesntexist", "preservekey"},
    "Run": {"nowait", "postinstall", "skipifsilent", "runhidden",
            "shellexec", "waituntilterminated"},
    "UninstallRun": {"runhidden", "skipifdoesntexist", "nowait",
                     "shellexec", "waituntilterminated"},
}
KNOWN_CONSTANTS = {"app", "group", "autodesktop", "autopf", "cm",
                   "compiler", "win", "sys", "tmp", "commonappdata",
                   "userappdata", "localappdata", "uninstallexe"}
SILENT_CONTRACT = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
                   "/TYPE=compact", "/COMPONENTS=", "/TASKS=",
                   "/CURRENTUSER", "/ALLUSERS", "unins000.exe"]


def logical_lines(text):
    """Join Inno ``\\`` line continuations, keeping line numbers."""
    out, buf, start = [], "", 1
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            start = lineno
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf += line[:-1].rstrip() + " "
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def split_params(line):
    """Split an Inno entry on ';' outside double quotes."""
    parts, buf, in_quote = [], "", False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == '"':
            if in_quote and line[i + 1:i + 2] == '"':
                buf += '""'
                i += 2
                continue
            in_quote = not in_quote
            buf += ch
        elif ch == ";" and not in_quote:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
        i += 1
    parts.append(buf)
    return [p.strip() for p in parts if p.strip()]


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1].replace('""', '"')
    return value


def quote_problem(line):
    """Why an entry line's double quotes break ISCC, or None.

    Inno Setup has no backslash escape: a quote inside a quoted
    value is written doubled (""Open with""), and \\" aborts
    ISCC with "Mismatched or misplaced quotes" -- which broke
    the Packaging workflow on main while this validator, whose
    parser toggled on the stray quote and kept going, passed.
    A backslash before a closing quote is a legitimate path
    tail ("{app}\\"), so only \\" followed by value text is
    the escape attempt. Unbalanced quotes (doubled pairs
    excepted) are likewise an ISCC abort.
    """
    i = 0
    while i < len(line):
        if line[i:i + 2] == '\\"' and \
                line[i + 2:i + 3] not in ("", ";", " ", "\t"):
            return ('backslash-escaped quote; Inno doubles quotes '
                    'inside a value (""...""), it does not '
                    'backslash-escape them')
        i += 1
    in_quote, i = False, 0
    while i < len(line):
        if line[i] == '"':
            if in_quote and line[i + 1:i + 2] == '"':
                i += 2
                continue
            in_quote = not in_quote
        i += 1
    if in_quote:
        return "unbalanced double quotes"
    return None


def parse_entry(line):
    """'Name: \"x\"; Flags: fixed' -> {'name': 'x', 'flags': 'fixed'}

    A repeated parameter (any case) is malformed, never
    last-wins: Source: good; Source: evil must not validate
    whichever copy this parser happened to keep.
    """
    params = {}
    for part in split_params(line):
        if ":" not in part:
            return None, part
        key, value = part.split(":", 1)
        key = key.strip().lower()
        if key in params:
            return None, f"duplicate parameter {key!r}"
        params[key] = unquote(value)
    return params, None


def app_relative_problem(value):
    """Why an {app}-relative Inno path escapes {app}, or None.

    DestDir/Filename/Name values are checked to start with
    {app}, but {app}\\..\\..\\evil starts with {app} too and
    installs/deletes outside the app dir. Every component after
    {app} must be a plain name: no .., ., empty, drive, or
    rooted components.
    """
    if value == "{app}":
        return None
    if not value.startswith("{app}\\"):
        return "must be under {app}"
    rest = value[len("{app}\\"):]
    if not rest:
        return "must name a path under {app}"
    for part in rest.replace("/", "\\").split("\\"):
        if part in ("", ".", "..") or any(c in part for c in ":*?"):
            return f"component {part!r} escapes {{app}}"
    return None


class Validator:
    def __init__(self, root, iss_path, require_binaries):
        self.root = root.resolve()
        self.iss_path = iss_path.resolve()
        self.require_binaries = require_binaries
        self.problems = []
        self.defines = {}
        self.define_lines = {}
        self.sections = {}      # name -> [(lineno, line)]
        self.section_order = []
        self.build_outputs = []  # repo-relative target/release paths
        self.repo_files = []     # repo-relative checked-in paths
        self.installed = set()   # lower-case {app}-relative dest paths

    def err(self, msg):
        self.problems.append(msg)

    # -- parsing -------------------------------------------------
    def parse(self, text):
        current = None
        conditional_depth = 0
        for lineno, line in logical_lines(text):
            stripped = line.strip()
            if current == "Code":
                self.sections["Code"].append((lineno, line))
                continue
            if not stripped or stripped.startswith(";"):
                continue
            problem = quote_problem(stripped)
            if problem:
                self.err(f"line {lineno}: {problem}: {stripped!r}")
            if stripped.startswith(("#ifexist", "#ifndef",
                                     "#ifdef")):
                conditional_depth += 1
                continue
            if stripped.startswith("#endif"):
                conditional_depth -= 1
                if conditional_depth < 0:
                    self.err(f"line {lineno}: #endif without a "
                             "conditional")
                    conditional_depth = 0
                continue
            if stripped.startswith("#error"):
                # Inno preprocessor directives (stub-marker
                # guard); presence pinned in check_setup.
                continue
            if stripped.startswith("#") and \
                    not stripped.startswith("#define"):
                self.err(f"line {lineno}: unsupported preprocessor "
                         f"directive {stripped.split()[0]!r}")
                continue
            if conditional_depth:
                # An entry/section/#define inside #ifexist is
                # conditional in ISCC; counting it as
                # unconditional shipped an installer missing
                # the wrapped binary. Only the stub-marker
                # #error guard may live inside a conditional.
                self.err(f"line {lineno}: conditional entry "
                         f"inside a preprocessor conditional: "
                         f"{stripped!r}")
                continue
            if stripped.startswith("#define"):
                m = re.match(r'#define\s+([A-Za-z_]\w*)\s+(.+)$', stripped)
                if not m:
                    self.err(f"line {lineno}: malformed #define")
                    continue
                name, value = m.group(1), unquote(m.group(2))
                if name in self.defines:
                    self.err(f"line {lineno}: duplicate #define {name}")
                self.defines[name] = value
                self.define_lines[name] = lineno
                continue
            if stripped.startswith("[") and stripped.endswith("]"):
                current = stripped[1:-1]
                if current not in KNOWN_SECTIONS:
                    self.err(f"line {lineno}: unknown section [{current}]")
                if current in self.sections:
                    self.err(f"line {lineno}: duplicate section [{current}]")
                self.sections.setdefault(current, [])
                self.section_order.append(current)
                continue
            if current is None:
                self.err(f"line {lineno}: entry outside any section: "
                         f"{stripped!r}")
                continue
            self.sections[current].append((lineno, stripped))
        if conditional_depth:
            self.err("unclosed preprocessor conditional "
                     "(missing #endif)")
        for required in ("Setup", "Types", "Components", "Files"):
            if required not in self.sections:
                self.err(f"missing required section [{required}]")
        if "Code" in self.section_order and \
                self.section_order[-1] != "Code":
            self.err("[Code] must be the last section")

    def expand(self, value, lineno):
        for _ in range(10):
            m = re.search(r"\{#([A-Za-z_]\w*)\}", value)
            if not m:
                return value
            if m.group(1) not in self.defines:
                self.err(f"line {lineno}: unknown define "
                         f"{{#{m.group(1)}}}")
                return value
            if self.define_lines.get(m.group(1), 0) > lineno:
                # ISCC's preprocessor is sequential: collecting
                # every #define first let use-before-define
                # resolve from a later definition.
                self.err(f"line {lineno}: define "
                         f"{{#{m.group(1)}}} used before its "
                         f"#define on line "
                         f"{self.define_lines[m.group(1)]}")
                return value
            value = value[:m.start()] + self.defines[m.group(1)] + \
                value[m.end():]
        self.err(f"line {lineno}: #define expansion does not terminate")
        return value

    def entries(self, section):
        """Parsed param dicts for a section, defines expanded."""
        out = []
        for lineno, line in self.sections.get(section, []):
            params, bad = parse_entry(line)
            if params is None:
                self.err(f"[{section}] line {lineno}: parameter "
                         f"without ':' : {bad!r}")
                continue
            out.append((lineno, {k: self.expand(v, lineno)
                                 for k, v in params.items()}))
        return out

    def check_constants(self, section, lineno, params):
        for value in params.values():
            for name in re.findall(
                    r"\{([A-Za-z]+)(?::[^}]*)?\}", value):
                if name.lower() not in KNOWN_CONSTANTS:
                    self.err(f"[{section}] line {lineno}: unknown "
                             f"Inno constant {{{name}}}")

    def check_flags(self, section, lineno, params):
        for flag in params.get("flags", "").split():
            if flag not in ALLOWED_FLAGS.get(section, set()):
                self.err(f"[{section}] line {lineno}: flag {flag!r} "
                         f"not in the allowed {section} set "
                         f"{sorted(ALLOWED_FLAGS.get(section, ()))}")

    def resolve_repo_path(self, section, lineno, raw):
        """Inno source path -> repo-relative posix path or None."""
        if re.match(r"^[A-Za-z]:", raw) or raw.startswith("\\\\"):
            self.err(f"[{section}] line {lineno}: absolute source "
                     f"path {raw!r} (must be repo-relative)")
            return None
        if "*" in raw or "?" in raw:
            self.err(f"[{section}] line {lineno}: wildcard source "
                     f"{raw!r} cannot be statically verified")
            return None
        path = (self.iss_path.parent / raw.replace("\\", "/")).resolve()
        try:
            rel = path.relative_to(self.root)
        except ValueError:
            self.err(f"[{section}] line {lineno}: source {raw!r} "
                     f"escapes the repo root")
            return None
        return rel.as_posix()

    # -- checks --------------------------------------------------
    def check_setup(self, text):
        setup = {}
        for lineno, line in self.sections.get("Setup", []):
            if "=" not in line:
                self.err(f"[Setup] line {lineno}: not Key=Value: {line!r}")
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            # Inno keys are case-insensitive: AppVersion plus a
            # second appversion= is a duplicate, not a distinct
            # key this checker ignores while ISCC reads it.
            if key.lower() in {k.lower() for k in setup}:
                self.err(f"[Setup] line {lineno}: duplicate key {key}")
                continue
            setup[key] = (lineno, self.expand(value.strip(), lineno))
        setup = {next((c for c in ("AppId", "AppName", "AppVersion",
                                    "AppPublisher", "DefaultDirName",
                                    "LicenseFile", "OutputDir",
                                    "OutputBaseFilename",
                                    "PrivilegesRequired",
                                    "PrivilegesRequiredOverridesAllowed",
                                    "ArchitecturesAllowed",
                                    "ArchitecturesInstallIn64BitMode",
                                    "SetupIconFile",
                                    "UninstallDisplayIcon", "MinVersion")
                       if c.lower() == k.lower()), k): v
                 for k, v in setup.items()}
        for key in ("AppId", "AppName", "AppVersion", "AppPublisher",
                    "DefaultDirName", "LicenseFile", "OutputDir",
                    "OutputBaseFilename", "PrivilegesRequired",
                    "ArchitecturesAllowed", "SetupIconFile",
                    "UninstallDisplayIcon", "MinVersion"):
            if key not in setup:
                self.err(f"[Setup] missing required key {key}")
        if self.problems and "AppVersion" not in setup:
            return setup
        version = setup.get("AppVersion", (0, ""))[1]
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            self.err(f"[Setup] AppVersion {version!r} is not X.Y.Z")
        manifest = self.root / "crates/app/Cargo.toml"
        if manifest.is_file():
            m = re.search(r'^version\s*=\s*"([^"]+)"',
                          read_text_bounded(manifest), re.M)
            if m and m.group(1) != version:
                self.err(f"[Setup] AppVersion {version} != "
                         f"crates/app/Cargo.toml {m.group(1)}")
        app_id = setup.get("AppId", (0, ""))[1]
        if not re.fullmatch(
                r"\{\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}", app_id):
            self.err(f"[Setup] AppId {app_id!r} is not an Inno "
                     f"{{{{GUID}}}} identity")
        if setup.get("PrivilegesRequired", (0, ""))[1] != "lowest":
            self.err("[Setup] PrivilegesRequired must stay 'lowest' "
                     "(per-user default; overrides are opt-in)")
        # Exact token set: substring matching accepted
        # "notx64compatible" and "x64compatible arm64".
        if setup.get("ArchitecturesAllowed", (0, ""))[1].split() != \
                ["x64compatible"]:
            self.err("[Setup] ArchitecturesAllowed must be exactly "
                     "x64compatible")
        for key, want in (
                ("ArchitecturesInstallIn64BitMode", "x64compatible"),
                ("PrivilegesRequiredOverridesAllowed",
                 "dialog commandline"),
                ("DefaultDirName", "{autopf}\\CrabbyFiles"),
                ("UninstallDisplayIcon", "{app}\\crabbyfiles.exe")):
            if key in setup and setup[key][1] != want:
                self.err(f"[Setup] {key} must stay {want!r}, "
                         f"got {setup[key][1]!r}")
        expected_out = f"crabbyfiles-{version}-setup"
        if setup.get("OutputBaseFilename", (0, ""))[1] != expected_out:
            self.err(f"[Setup] OutputBaseFilename must be "
                     f"{expected_out!r} (winget/SHA256SUMS naming)")
        for key in ("LicenseFile", "SetupIconFile"):
            if key not in setup:
                continue
            lineno, raw = setup[key]
            rel = self.resolve_repo_path("Setup", lineno, raw)
            if rel is None:
                continue
            self.repo_files.append(rel)
            path = self.root / rel
            if not path.is_file():
                self.err(f"[Setup] {key}={raw!r} -> {rel} does not exist")
            elif key == "SetupIconFile" and \
                    read_head_bounded(path, 4) != b"\x00\x00\x01\x00":
                self.err(f"[Setup] SetupIconFile {rel} lacks ICO magic")
        if "OutputDir" in setup:
            lineno, raw = setup["OutputDir"]
            rel = self.resolve_repo_path("Setup", lineno, raw)
            if rel is not None and rel != "dist":
                self.err(f"[Setup] OutputDir resolves to {rel!r}, "
                         f"expected 'dist'")
        if setup.get("MinVersion", (0, ""))[1] != "10.0.17763":
            self.err("[Setup] MinVersion must stay 10.0.17763 "
                     "(Windows 10 1809 floor)")
        for needle in (".crabby-stub-binaries", "#ifexist",
                       "AllowStubBinaries"):
            if needle not in text:
                self.err(f".iss stub-marker preprocessor guard is "
                         f"missing {needle!r}")
        welcome = " ".join(
            line for _, line in self.sections.get("Messages", [])
            if line.startswith("WelcomeLabel2="))
        if "unsigned" not in welcome:
            self.err("[Messages] WelcomeLabel2 must state the "
                     "build is unsigned")
        for needle in SILENT_CONTRACT:
            if needle not in text:
                self.err(f".iss header silent-install contract is "
                         f"missing {needle!r} (see installer-notes.md)")
        return setup

    def named_entries(self, section):
        names = {}
        folded = set()
        for lineno, params in self.entries(section):
            self.check_constants(section, lineno, params)
            self.check_flags(section, lineno, params)
            name = params.get("name", "")
            if not name:
                self.err(f"[{section}] line {lineno}: entry without Name")
                continue
            if name.casefold() in folded:
                self.err(f"[{section}] line {lineno}: duplicate "
                         f"Name {name!r}")
            folded.add(name.casefold())
            if not params.get("description"):
                self.err(f"[{section}] line {lineno}: {name!r} has "
                         f"no Description")
            names[name] = (lineno, params)
        return names

    def check_refs(self, section, lineno, params, types, components,
                   tasks):
        for type_name in params.get("types", "").split():
            if type_name not in types:
                self.err(f"[{section}] line {lineno}: unknown Type "
                         f"{type_name!r}")
        for comp in re.split(r"[\s,]+", params.get("components", "")):
            if comp and comp not in components:
                self.err(f"[{section}] line {lineno}: unknown "
                         f"Component {comp!r}")
        for task in re.split(r"[\s,]+", params.get("tasks", "")):
            if task and task not in tasks:
                self.err(f"[{section}] line {lineno}: unknown Task "
                         f"{task!r}")

    def check_files(self, types, components, tasks):
        dests = {}
        for lineno, params in self.entries("Files"):
            self.check_constants("Files", lineno, params)
            self.check_flags("Files", lineno, params)
            self.check_refs("Files", lineno, params, types,
                            components, tasks)
            source, dest = params.get("source", ""), \
                params.get("destdir", "")
            if not source or not dest:
                self.err(f"[Files] line {lineno}: Source and DestDir "
                         f"are both required")
                continue
            problem = app_relative_problem(dest)
            if problem:
                self.err(f"[Files] line {lineno}: DestDir {dest!r} "
                         f"{problem}")
                continue
            dest_name = params.get("destname", "")
            if dest_name and (dest_name in (".", "..")
                              or any(c in dest_name
                                     for c in "\\/:*?\"<>|")):
                self.err(f"[Files] line {lineno}: DestName "
                         f"{dest_name!r} must be a plain file name "
                         "under DestDir")
                continue
            rel = self.resolve_repo_path("Files", lineno, source)
            if rel is None:
                continue
            dest_rel = (dest[len("{app}"):].strip("\\") + "\\" +
                        (dest_name or
                         pathlib.PurePosixPath(rel).name)).strip("\\")
            key = dest_rel.lower()
            if key in dests:
                self.err(f"[Files] line {lineno}: duplicate install "
                         f"destination {dest_rel!r} (line {dests[key]})")
            dests[key] = lineno
            self.installed.add(key)
            if rel.startswith("target/release/"):
                if pathlib.PurePosixPath(rel).suffix not in (".exe",
                                                             ".dll"):
                    self.err(f"[Files] line {lineno}: build output "
                             f"{rel} is not an .exe/.dll")
                self.build_outputs.append(rel)
                if self.require_binaries:
                    path = self.root / rel
                    if not path.is_file() or path.stat().st_size == 0:
                        self.err(f"[Files] line {lineno}: required "
                                 f"build output {rel} missing/empty "
                                 f"(--require-binaries)")
            else:
                self.repo_files.append(rel)
                if not (self.root / rel).is_file():
                    self.err(f"[Files] line {lineno}: Source {source!r} "
                             f"-> {rel} does not exist in the repo")
        # Build outputs must be exactly the catalog binaries + DLL:
        # an exe the catalog does not know would ship unlisted, and
        # a catalog binary missing here would not ship on Windows.
        tsv = self.root / "packaging/suite-apps.tsv"
        if tsv.is_file():
            catalog = set()
            for line in read_text_bounded(tsv).splitlines():
                if not line or line.startswith("#") \
                        or line.startswith("id\t"):
                    continue
                fields = line.split("\t")
                if len(fields) < 2 or not fields[1]:
                    self.err("suite-apps.tsv: malformed catalog "
                             f"row {line[:40]!r}")
                    continue
                catalog.add(fields[1] + ".exe")
            shipped = {pathlib.PurePosixPath(p).name
                       for p in self.build_outputs}
            for name in sorted(catalog - shipped):
                self.err(f"[Files] catalog binary {name} has no "
                         f"[Files] entry")
            for name in sorted(shipped - catalog - {"crabby_shell.dll"}):
                self.err(f"[Files] {name} is not in suite-apps.tsv")
            if "crabby_shell.dll" not in shipped:
                self.err("[Files] crabby_shell.dll (core) is missing")

    def check_installed_target(self, section, lineno, filename):
        problem = app_relative_problem(filename)
        if problem or filename == "{app}":
            self.err(f"[{section}] line {lineno}: Filename "
                     f"{filename!r} {problem or 'must name a file'}")
            return
        rel = filename[len("{app}\\"):].lower()
        if rel not in self.installed:
            self.err(f"[{section}] line {lineno}: Filename "
                     f"{filename!r} is not installed by [Files]")

    def check_rest(self, types, components, tasks):
        icon_names = set()
        for lineno, params in self.entries("Icons"):
            self.check_constants("Icons", lineno, params)
            self.check_flags("Icons", lineno, params)
            self.check_refs("Icons", lineno, params, types,
                            components, tasks)
            name = params.get("name", "")
            if name.casefold() in icon_names:
                self.err(f"[Icons] line {lineno}: duplicate Name {name!r}")
            icon_names.add(name.casefold())
            # Shortcut names stay in the Start Menu group or on
            # the desktop: {group}\..\..\Startup\evil would plant
            # a shortcut outside both.
            if not name.startswith(("{group}\\", "{autodesktop}\\")) \
                    or any(p in ("", ".", "..")
                           for p in name.split("\\")[1:]):
                self.err(f"[Icons] line {lineno}: Name {name!r} "
                         "must be a plain name under {group} or "
                         "{autodesktop}")
            self.check_installed_target("Icons", lineno,
                                        params.get("filename", ""))
        for lineno, params in self.entries("Registry"):
            self.check_constants("Registry", lineno, params)
            self.check_flags("Registry", lineno, params)
            self.check_refs("Registry", lineno, params, types,
                            components, tasks)
            if params.get("root") != "HKCU":
                self.err(f"[Registry] line {lineno}: Root must be "
                         f"HKCU (per-user install policy), got "
                         f"{params.get('root')!r}")
            if not params.get("subkey"):
                self.err(f"[Registry] line {lineno}: missing Subkey")
        for section in ("Run", "UninstallRun"):
            for lineno, params in self.entries(section):
                self.check_constants(section, lineno, params)
                self.check_flags(section, lineno, params)
                self.check_refs(section, lineno, params, types,
                                components, tasks)
                self.check_installed_target(
                    section, lineno, params.get("filename", ""))
                if section == "Run" and \
                        "skipifsilent" not in params.get("flags", ""):
                    self.err(f"[Run] line {lineno}: post-install "
                             f"launch must be skipifsilent (silent/"
                             f"winget installs never open the app)")
        for lineno, params in self.entries("UninstallDelete"):
            self.check_constants("UninstallDelete", lineno, params)
            if params.get("type") not in ("dirifempty", "files",
                                          "filesandordirs"):
                self.err(f"[UninstallDelete] line {lineno}: unknown "
                         f"Type {params.get('type')!r}")
            problem = app_relative_problem(params.get("name", ""))
            if params.get("name") == "{app}" and \
                    params.get("type") != "dirifempty":
                problem = "must not delete {app} itself"
            if problem:
                self.err(f"[UninstallDelete] line {lineno}: Name "
                         f"{params.get('name')!r} {problem} "
                         "(recursive delete must stay in {app})")
        for lineno, params in self.entries("Languages"):
            messages = params.get("messagesfile", "")
            if not messages.startswith("compiler:"):
                rel = self.resolve_repo_path("Languages", lineno,
                                             messages)
                if rel is not None and not (self.root / rel).is_file():
                    self.err(f"[Languages] line {lineno}: "
                             f"MessagesFile {messages!r} not found")

    def check_code(self, components):
        code = "\n".join(line for _n, line in
                         self.sections.get("Code", []))
        if not code:
            return
        begins = len(re.findall(r"\bbegin\b", code))
        ends = len(re.findall(r"\bend\b", code))
        if begins != ends:
            self.err(f"[Code] begin/end imbalance: {begins} begin, "
                     f"{ends} end (ISCC would reject this)")
        shipped = {pathlib.PurePosixPath(p).name
                   for p in self.build_outputs}
        for comp, exe in re.findall(
                r"RemoveIfDeselected\('([^']+)',\s*'([^']+)'", code):
            if comp not in components:
                self.err(f"[Code] sweep names unknown component "
                         f"{comp!r}")
            if exe not in shipped:
                self.err(f"[Code] sweep names {exe!r}, which [Files] "
                         f"does not install")

    def run(self):
        if not self.iss_path.is_file():
            self.err(f"{self.iss_path} does not exist")
            return 1
        text = read_text_bounded(self.iss_path)
        self.parse(text)
        self.check_setup(text)
        types = self.named_entries("Types")
        components = self.named_entries("Components")
        tasks = self.named_entries("Tasks")
        for name, (lineno, params) in components.items():
            if "\\" in name and name.rsplit("\\", 1)[0] not in components:
                self.err(f"[Components] line {lineno}: parent of "
                         f"{name!r} is not a component")
            for type_name in params.get("types", "").split():
                if type_name not in types:
                    self.err(f"[Components] line {lineno}: {name!r} "
                             f"names unknown Type {type_name!r}")
        self.check_files(types, components, tasks)
        self.check_rest(types, components, tasks)
        self.check_code(components)
        if self.problems:
            print("validate-iss: FAILED (static check only; ISCC "
                  "was not run)")
            for problem in self.problems:
                print(f"  - {problem}")
            return 1
        deferred = "" if self.require_binaries else \
            " (existence deferred: pass --require-binaries after " \
            "building the suite)"
        try:
            shown = self.iss_path.relative_to(self.root)
        except ValueError:
            shown = self.iss_path
        print(f"validate-iss: OK static validation of "
              f"{shown}: "
              f"{len(self.sections)} sections, "
              f"{len(components)} components, {len(types)} types, "
              f"{len(tasks)} tasks, {len(set(self.repo_files))} repo "
              f"files exist, {len(self.build_outputs)} build "
              f"outputs match the catalog{deferred}. "
              f"ISCC compile and Windows install NOT proven.")
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=str, default=None,
                        help="repo root (default: two levels above "
                             "this script)")
    parser.add_argument("--iss", type=str, default=None,
                        help="crabbyfiles.iss path (default under "
                             "--root)")
    parser.add_argument("--require-binaries", action="store_true",
                        help="also require every target/release "
                             "build output to exist and be non-empty")
    if sum(a == "--root" or a.startswith("--root=") for a in sys.argv[1:]) > 1:
        parser.error("--root given more than once")
    if sum(a == "--iss" or a.startswith("--iss=") for a in sys.argv[1:]) > 1:
        parser.error("--iss given more than once")
    if sys.argv[1:].count("--require-binaries") > 1:
        parser.error("--require-binaries given more than once")
    args = parser.parse_args()
    if args.root == "" or args.iss == "":
        parser.error("--root/--iss must not be empty")
    root = pathlib.Path(args.root) if args.root is not None else \
        pathlib.Path(__file__).resolve().parents[2]
    iss = pathlib.Path(args.iss) if args.iss is not None else \
        root / "packaging/windows/crabbyfiles.iss"
    return Validator(root, iss, args.require_binaries).run()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
