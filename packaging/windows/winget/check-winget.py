#!/usr/bin/env python3
"""Static winget manifest check -- NOT a winget validate/submission.

No winget tooling exists on the dev VM/CI and nothing here is
submitted (submission is Roshan-gated). This guards what can be
verified honestly without it, and fails on drift:

- each manifest set (the top-level set and every draft-*/ set) has
  exactly the three files winget expects (version, defaultLocale,
  installer), all agreeing on PackageIdentifier, PackageVersion and
  ManifestVersion, with DefaultLocale == PackageLocale;
- InstallerType/Scope agree across sets (inno, user), every
  installer entry declares Architecture: x64 and InstallModes
  covering silent + silentWithProgress, and no set forces the
  opt-in folderassoc task via InstallerSwitches.Custom;
- every file in every set carries a DO NOT SUBMIT header and
  REPLACE_WITH InstallerUrl/InstallerSha256 placeholders: no
  setup.exe release asset exists yet (the top-level set is a
  quarantined stale 0.1.3 draft, draft-*/ is the current
  shape), so a real-looking URL or hash would be a fake claim.
  Publishing a real asset means regenerating a set without the
  header and updating this checker in the same change;
- a draft-* set's version matches crates/app/Cargo.toml;
- no YAML file repeats a mapping key (a duplicate key silently
  shadows the first value in most parsers);
- suite counts in the draft locale description and README
  match packaging/suite-apps.tsv (apps/tools/extra), and
  neither claims every program gets a Start Menu entry (the
  headless nodisplay tools do not);
- identity is pinned, not just self-consistent: every file
  names RoshanKumarSingh.CrabbyFiles, the locale names the
  real publisher/package/license/URLs, and ReleaseNotesUrl
  (when present) tags the set's own version -- a consistent
  rename to another package/publisher used to pass;
- per-installer overrides are checked too: a nested
  InstallerType/Scope/InstallModes/UpgradeBehavior under an
  Installers entry overrides the top-level pin in winget,
  InstallerSwitches may carry only the pinned Inno silent
  switches (a Custom /TYPE=compact default or a gutted
  Silent switch changes what a silent install does), and
  no stray .yml manifest may sit beside the .yaml set.

Still owed before any winget submission: publish the release asset,
fill the real URL/SHA256, and run `winget validate` on Windows.
This script never claims that proof. Stdlib only; exit 1 on drift.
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

ROOT = pathlib.Path(__file__).resolve().parents[3]


def field(text, name):
    # Quoted keys/values and trailing comments are the same
    # YAML field; requiring the bare form let a quoted or
    # comment-suffixed duplicate hide from every count below.
    m = re.search(rf"^[\"']?{name}[\"']?:\s*[\"']?(\S+?)[\"']?"
                  rf"\s*(?:#.*)?$", text, re.M)
    return m.group(1) if m else None


def duplicate_keys(text):
    """Mapping keys repeated at the same indent. A list item
    (- Key:) starts a fresh mapping at its indent, so repeated
    keys across separate Installers entries stay legal."""
    seen = {}
    dupes = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        body = line.strip()
        if body.startswith("- "):
            # A sequence item starts a fresh nested mapping, but
            # the parent mapping (same indent in these manifests:
            # Installers: then "- Architecture:") stays open --
            # clearing it let a quoted duplicate of an earlier
            # top-level key after the list pass unseen.
            seen = {k: v for k, v in seen.items() if k <= indent}
            body = body[2:]
            indent += 2
        # Quoted keys are the same YAML key: "PackageVersion":
        # after PackageVersion: is a duplicate, not a new field.
        m = re.match(r"""["']?([A-Za-z][A-Za-z0-9]*)["']?:""", body)
        if not m:
            continue
        seen = {k: v for k, v in seen.items() if k <= indent}
        keys = seen.setdefault(indent, set())
        if m.group(1) in keys:
            dupes.append(m.group(1))
        keys.add(m.group(1))
    return dupes


def check_set(directory, problems):
    files = sorted(directory.glob("*.yaml"))
    if len(files) != 3:
        problems.append(f"{directory.name}: expected 3 yaml files, "
                        f"found {len(files)}")
        return None
    # A .yml sibling is a fourth manifest winget tooling may
    # pick up; the *.yaml glob alone never saw it.
    for stray in sorted(directory.glob("*.yml")):
        problems.append(f"{directory.name}/{stray.name}: stray "
                        ".yml manifest beside the .yaml set")
    parsed = {}
    for f in files:
        text = read_text_bounded(f)
        # The quarantine header must lead the file: the string
        # buried in a description is not a header.
        head = "\n".join(text.splitlines()[:8])
        if not head.startswith("#") or "DO NOT SUBMIT" not in head:
            problems.append(f"{directory.name}/{f.name}: missing "
                            "DO NOT SUBMIT quarantine header")
        if field(text, "PackageIdentifier") != \
                "RoshanKumarSingh.CrabbyFiles":
            problems.append(
                f"{directory.name}/{f.name}: PackageIdentifier "
                f"{field(text, 'PackageIdentifier')!r} != "
                "RoshanKumarSingh.CrabbyFiles")
        for key in duplicate_keys(text):
            problems.append(f"{directory.name}/{f.name}: duplicate "
                            f"YAML key {key}")
        mtype = field(text, "ManifestType")
        if mtype in parsed:
            problems.append(f"{directory.name}: duplicate ManifestType {mtype}")
        parsed[mtype] = (f.name, text)
    if set(parsed) != {"version", "defaultLocale", "installer"}:
        problems.append(f"{directory.name}: ManifestTypes "
                        f"{sorted(k for k in parsed if k)} != "
                        "version/defaultLocale/installer")
        return None
    for key in ("PackageIdentifier", "PackageVersion", "ManifestVersion"):
        values = {field(t, key) for _, t in parsed.values()}
        if len(values) != 1 or None in values:
            problems.append(f"{directory.name}: {key} desync {sorted(str(v) for v in values)}")
    if (field(parsed["version"][1], "DefaultLocale")
            != field(parsed["defaultLocale"][1], "PackageLocale")):
        problems.append(f"{directory.name}: DefaultLocale != PackageLocale")
    # Locale identity pinned to the real publisher/package:
    # self-consistency alone let a Proprietary license and an
    # unrelated PublisherUrl ship in a quarantined draft that
    # a later regeneration would have carried forward.
    locale = parsed["defaultLocale"][1]

    def locale_field(name):
        m = re.search(rf"^{name}:[ ]+(.+?)[ ]*(?:#.*)?$",
                      locale, re.M)
        return m.group(1).strip("\"'") if m else None

    for name, want in (
            ("Publisher", "Roshan Kumar Singh"),
            ("PackageName", "CrabbyFiles"),
            ("PublisherUrl", "https://crabbyfiles.com"),
            ("PackageUrl", "https://crabbyfiles.com"),
            ("License", "MIT"),
            ("LicenseUrl", "https://github.com/crabbyfiles/"
             "crabbyfiles/blob/main/LICENSE"),
            ("Moniker", "crabbyfiles")):
        if locale_field(name) != want:
            problems.append(f"{directory.name}: locale {name} "
                            f"{locale_field(name)!r} != {want!r}")
    notes_url = locale_field("ReleaseNotesUrl")
    version = field(parsed["version"][1], "PackageVersion")
    if notes_url is not None and not notes_url.endswith(
            f"/releases/tag/v{version}"):
        problems.append(f"{directory.name}: ReleaseNotesUrl "
                        f"{notes_url!r} does not tag v{version}")
    installer = parsed["installer"][1]
    # Every installer entry, not just the first: a second
    # arm64 entry with a real URL/hash after the placeholder
    # x64 entry used to pass, as did a commented-out
    # "# InstallerUrl: REPLACE_WITH..." line in front of a
    # real URL (the search was unanchored). Anchored,
    # non-comment occurrences only, and all of them checked.
    def entry_values(key):
        return re.findall(
            rf"^\s*-?\s*[\"']?{key}[\"']?:\s*[\"']?(\S+?)[\"']?"
            rf"\s*(?:#.*)?$", installer, re.M)

    archs = entry_values("Architecture")
    if not archs or any(a != "x64" for a in archs):
        problems.append(f"{directory.name}: every installer "
                        f"entry must be Architecture: x64 "
                        f"(got {archs})")
    urls = entry_values("InstallerUrl")
    shas = entry_values("InstallerSha256")
    if len(urls) != len(archs) or len(shas) != len(archs):
        problems.append(f"{directory.name}: {len(archs)} "
                        f"installer entries but {len(urls)} "
                        f"InstallerUrl / {len(shas)} "
                        "InstallerSha256 values")
    # Per-installer overrides: winget lets an Installers entry
    # restate InstallerType/Scope/UpgradeBehavior, overriding
    # the top-level values this checker used to pin alone. A
    # nested exe/machine entry passed behind inno/user.
    for key, want in (("InstallerType", "inno"),
                      ("Scope", "user"),
                      ("UpgradeBehavior", "install")):
        for value in entry_values(key):
            if value != want:
                problems.append(f"{directory.name}: {key} "
                                f"{value!r} != {want!r} "
                                "(per-installer override?)")
    # InstallerSwitches: only the pinned Inno silent switches.
    # A Custom switch silently changes the default install
    # type/tasks, and a gutted Silent value breaks the silent
    # install winget promises; neither was checked at all.
    switch_keys = []
    in_switches = False
    switch_indent = 0
    for line in installer.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if re.match(r"InstallerSwitches\s*:", body):
            in_switches, switch_indent = True, indent
            continue
        if in_switches and indent <= switch_indent:
            in_switches = False
        if in_switches:
            m = re.match(r"([A-Za-z]+):[ ]*(.*)$", body)
            if m:
                switch_keys.append((m.group(1), m.group(2)))
    for key, value in switch_keys:
        if key not in ("Silent", "SilentWithProgress"):
            problems.append(f"{directory.name}: unchecked "
                            f"InstallerSwitches.{key} {value!r}")
        elif key == "Silent" and "/VERYSILENT" not in value.upper():
            problems.append(f"{directory.name}: Silent switch "
                            f"{value!r} lacks /VERYSILENT")
        elif key == "SilentWithProgress" and (
                "/SILENT" not in value.upper()
                or "/VERYSILENT" in value.upper()):
            problems.append(f"{directory.name}: "
                            "SilentWithProgress switch "
                            f"{value!r} is not /SILENT")
    # Parse every InstallModes as YAML (flow or block list),
    # not as text: a comment naming silent/silentWithProgress
    # beside [interactive] used to satisfy the word search,
    # and a nested per-installer InstallModes: [interactive]
    # overrode the checked top-level list unseen.
    mode_lists = []
    for modes_match in re.finditer(
            r"^([ ]*)-?[ ]*InstallModes:[ ]*(.*)$",
            installer, re.M):
        rest = modes_match.group(2).strip()
        modes = None
        if rest.startswith("["):
            flow = re.fullmatch(r"\[([^\]]*)\][ ]*(#.*)?", rest)
            if flow:
                modes = [m.strip().strip("\"'")
                         for m in flow.group(1).split(",")
                         if m.strip()]
        elif not rest or rest.startswith("#"):
            modes = []
            for line in installer[modes_match.end():].splitlines()[1:]:
                item = re.fullmatch(r"[ ]*-[ ]*(\S+)[ ]*(#.*)?", line)
                if item:
                    modes.append(item.group(1))
                elif line.strip():
                    break
        mode_lists.append(modes)
    if not mode_lists:
        problems.append(f"{directory.name}: no InstallModes")
    for modes in mode_lists:
        if modes is None or len(modes) != len(set(modes)) or \
                any(m not in ("interactive", "silent",
                              "silentWithProgress") for m in modes):
            problems.append(f"{directory.name}: InstallModes "
                            f"unparseable or unknown modes {modes}")
            modes = modes or []
        for mode in ("silent", "silentWithProgress"):
            if mode not in modes:
                problems.append(f"{directory.name}: InstallModes "
                                f"missing {mode}")
    # No unchecked opt-in task may be forced via
    # InstallerSwitches.Custom (or anywhere else). YAML
    # double-quoted escapes decode before winget sees them
    # ("/TASKS=\x66olderassoc" is folderassoc), so decode
    # \xNN/\uNNNN/\UNNNNNNNN before the substring search.
    decoded = re.sub(
        r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})"
        r"|\\U([0-9a-fA-F]{8})",
        lambda m: chr(int(next(g for g in m.groups() if g), 16)),
        installer)
    for task in ("folderassoc", "fileassoc", "desktopicon"):
        if task in decoded.lower():
            problems.append(f"{directory.name}: installer forces "
                            f"the opt-in {task} task")
    # Elevation/dependency fields contradict the pinned
    # Scope: user, placeholder-quarantine shape.
    for key in ("ElevationRequirement", "Dependencies",
                "PackageDependencies", "WindowsFeatures",
                "WindowsLibraries", "AppsAndFeaturesEntries",
                "ProductCode"):
        if re.search(rf"^\s*-?\s*[\"']?{key}[\"']?:",
                     installer, re.M):
            problems.append(f"{directory.name}: installer "
                            f"declares unchecked {key}")
    return {
        "locale_text": parsed["defaultLocale"][1],
        "version": field(parsed["version"][1], "PackageVersion"),
        "type": field(installer, "InstallerType"),
        "scope": field(installer, "Scope"),
        "urls": urls,
        "shas": shas,
    }


def check(root):
    problems = []
    winget = root / "packaging/windows/winget"
    top = check_set(winget, problems)
    drafts = sorted(p for p in winget.glob("draft-*") if p.is_dir())
    if not drafts:
        problems.append("no draft-* manifest set found")
    cargo = read_text_bounded((root / "crates/app/Cargo.toml"))
    version_match = re.search(r'^version\s*=\s*"([^"]+)"',
                              cargo, re.M)
    if not version_match:
        problems.append("crates/app/Cargo.toml: no version found")
        return problems
    app_version = version_match.group(1)
    sets = [("top-level", top)]
    for draft in drafts:
        info = check_set(draft, problems)
        sets.append((draft.name, info))
        if info is not None and info["version"] != app_version:
            problems.append(f"{draft.name}: version {info['version']} != "
                            f"crates/app {app_version}")
    for name, info in sets:
        if info is None:
            continue
        for key in ("urls", "shas"):
            for value in info[key]:
                if not value.startswith("REPLACE_WITH"):
                    problems.append(
                        f"{name}: {key[:-1]} must stay a "
                        "REPLACE_WITH placeholder until a "
                        "setup.exe release asset exists")
    kinds = {(i["type"], i["scope"]) for _, i in sets if i}
    if kinds != {("inno", "user")}:
        problems.append(f"InstallerType/Scope desync: {sorted(str(k) for k in kinds)}")
    # Suite counts pinned to the catalog: the draft locale and
    # the README describe the Full default, so their numbers
    # must move with suite-apps.tsv, not by hand.
    catalog = read_text_bounded(root / "packaging/suite-apps.tsv")
    groups = {}
    for line in catalog.splitlines():
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) > 3 and cols[0] != "id":
            groups[cols[3]] = groups.get(cols[3], 0) + 1
    apps, tools = groups.get("apps", 0), groups.get("tools", 0)
    readme = read_text_bounded(winget / "README.md")
    texts = [("README.md", readme)]
    for name, info in sets:
        if info is not None and name != "top-level":
            texts.append((f"{name} locale", info["locale_text"]))
    for label, text in texts:
        flat = re.sub(r"\s+", " ", text)
        for needle in (f"{apps} suite apps",
                       f"{tools} system tools",
                       f"{apps + tools} extra"):
            # Word-boundary: "115 suite apps" contains the
            # substring "15 suite apps" and passed a wrong count.
            if not re.search(rf"(?<!\d){re.escape(needle)}(?!\d)",
                             flat):
                problems.append(f"{label}: missing catalog count "
                                f"{needle!r} (apps={apps} tools={tools})")
        if "each with its own Start Menu entry" in flat:
            problems.append(f"{label}: false claim that each "
                            "program has a Start Menu entry "
                            "(nodisplay tools do not)")
    return problems


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--root", type=str, default=None)
    if sum(a == "--root" or a.startswith("--root=") for a in sys.argv[1:]) > 1:
        ap.error("--root given more than once")
    args = ap.parse_args()
    if args.root == "":
        ap.error("--root must not be empty")
    problems = check(pathlib.Path(args.root)
                     if args.root is not None else ROOT)
    for p in problems:
        print(f"winget drift: {p}")
    if problems:
        return 1
    print("check-winget: manifest sets in sync, draft placeholders "
          "honest (static only; winget validate/submission still owed)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
