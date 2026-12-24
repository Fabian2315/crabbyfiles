#!/usr/bin/env python3
"""Static macOS packaging validator (no Mac required).

Pins the macOS bundle surface against drift:

- core Info.plist carries __VERSION__ tokens (substituted by
  make-app.sh from crates/app/Cargo.toml at bundle time), so a
  version bump cannot silently stale the core bundle the way a
  hardcoded copy did; bundle id / executable / icon / minimum
  system version / folder document type / crabby-share:// URL
  scheme / Bonjour service / local-network usage description
  stay as shipped;
- Info-suite.plist.in keeps its __DISPLAY__/__BINARY__/
  __BUNDLE_ID__/__VERSION__/__CATEGORY__/__HANDLER_TYPES__ tokens
  and agrees with the core plist on icon and minimum system
  version; make-app.sh generates Alternate-role document/URL
  handler types from the catalog MimeType (unmapped MIME types
  refuse) and the app category from catalog Categories;
- make-app.sh reads the version from crates/app/Cargo.toml
  and refuses (no hardcoded fallback) when it cannot parse
  one, substitutes __VERSION__ for the core bundle too with
  XML/sed escaping, gates bundled binaries on Mach-O
  magic/CPU (stub escape is explicit opt-in), derives suite
  bundle ids under com.crabbyfiles., and keeps the honest
  unsigned/unnotarized note (signing needs Roshan's Developer
  ID account);
- package-zip.sh only accepts arm64/x86_64, ships
  INSTALL-MACOS.md + LICENSE beside the .app bundles, and
  prints the SHA256SUMS.txt line;
- INSTALL-MACOS.md keeps the unsigned/Gatekeeper and checksum
  guidance users rely on.

Round-26 depth: suite template values are parsed, not just
token-searched (a hardcoded com.evil bundle id with the token
parked in an extra key passed); core/suite top-level key sets
are exact (extra usage-description/LSUIElement keys and a
second document type claiming public.data passed); shell
pins run on comment-stripped text (bundle_id/arch patterns
left in comments masked the drifted code); a quoted or
defaulted VERSION="0.2.0" fallback is refused, not just
VERSION=0...; package-zip's arch case is exact; and the
INSTALL minimum is macOS 11, not a substring of macOS 110.

What this cannot prove: Gatekeeper behaviour, notarization, or
that the app launches on a real Mac -- manual smoke owed
(packaging/macos-notes.md). Stdlib only; exit 1 on any drift.
"""
import os
import stat
import argparse
import pathlib
import plistlib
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

FAILURES = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILURES.append(msg)


def load_plist(path):
    """Parsed plist dict, or {} after a recorded failure.

    Bounded regular-file read (a fifo Info.plist hung the
    checker; open() bypassed read_bytes_bounded) and malformed
    or non-dict plists are a clean FAIL, not a plistlib
    traceback / .get AttributeError.
    """
    try:
        data = plistlib.loads(read_bytes_bounded(path))
    except Exception as exc:  # plistlib raises several types
        check(False, f"{path.name} does not parse as a plist "
                     f"({type(exc).__name__})")
        return {}
    if not isinstance(data, dict):
        check(False, f"{path.name} plist root is not a dict")
        return {}
    return data


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--root", default=None)
    if sum(a == "--root" or a.startswith("--root=") for a in sys.argv[1:]) > 1:
        parser.error("--root given more than once")
    args = parser.parse_args()
    if args.root == "":
        parser.error("--root must not be empty")
    root = (pathlib.Path(args.root) if args.root is not None
            else pathlib.Path(__file__).resolve().parent.parent.parent)
    macos = root / "packaging/macos"

    cargo = read_text_bounded((root / "crates/app/Cargo.toml"))
    match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
    check(match is not None, "crates/app/Cargo.toml declares a version")
    version = match.group(1) if match else ""
    check(re.fullmatch(r"\d+\.\d+\.\d+", version) is not None,
          "crates/app version is plain X.Y.Z")

    def strip_shell_comments(text):
        # Full-line comments only: inline # can sit inside a
        # quoted string, but a pinned pattern on its own
        # comment line must not mask drifted code.
        return "\n".join(
            line for line in text.splitlines()
            if not line.lstrip().startswith("#"))

    core = load_plist(macos / "Info.plist")
    check(set(core) == {
        "CFBundleName", "CFBundleDisplayName",
        "CFBundleIdentifier", "CFBundleVersion",
        "CFBundleShortVersionString",
        "CFBundleInfoDictionaryVersion",
        "LSApplicationCategoryType", "CFBundlePackageType",
        "CFBundleExecutable", "CFBundleIconFile",
        "LSMinimumSystemVersion", "NSPrincipalClass",
        "NSHighResolutionCapable", "CFBundleDocumentTypes",
        "CFBundleURLTypes", "NSLocalNetworkUsageDescription",
        "NSBonjourServices"},
        "core plist top-level keys are exactly the shipped set "
        f"(got {sorted(core)})")
    check(core.get("CFBundleVersion") == "__VERSION__"
          and core.get("CFBundleShortVersionString") == "__VERSION__",
          "core Info.plist version is the __VERSION__ token, "
          "not a hardcoded copy that can go stale")
    check(core.get("CFBundleIdentifier") == "com.crabbyfiles.app",
          "core bundle id is com.crabbyfiles.app")
    check(core.get("CFBundleExecutable") == "crabbyfiles"
          and core.get("CFBundleName") == "CrabbyFiles"
          and core.get("CFBundleDisplayName") == "CrabbyFiles"
          and core.get("CFBundlePackageType") == "APPL"
          and core.get("CFBundleIconFile") == "crabbyfiles",
          "core plist names executable/display/package/icon")
    check(core.get("LSMinimumSystemVersion") == "11.0",
          "core minimum system version is 11.0")
    doc_types = core.get("CFBundleDocumentTypes", [])
    if not isinstance(doc_types, list):
        doc_types = []
    check(doc_types == [{
              "CFBundleTypeName": "Folder",
              "CFBundleTypeRole": "Viewer",
              "LSItemContentTypes": ["public.folder"]}],
          "core plist declares exactly the folder document "
          f"type (got {doc_types})")
    url_types = core.get("CFBundleURLTypes", [])
    if not isinstance(url_types, list):
        url_types = []
    # Exact sets, not any(): adding https to the scheme array
    # (claiming every https link) or a second Bonjour service
    # passed the membership checks.
    schemes = [s for u in url_types if isinstance(u, dict)
               and isinstance(u.get("CFBundleURLSchemes"), list)
               for s in u["CFBundleURLSchemes"]]
    check(schemes == ["crabby-share"]
          and url_types == [{
              "CFBundleURLName": "CrabbyFiles pairing",
              "CFBundleURLSchemes": ["crabby-share"]}],
          "core plist declares exactly the crabby-share:// "
          f"URL scheme (got {url_types})")
    check(core.get("LSApplicationCategoryType")
          == "public.app-category.utilities",
          "core app category is utilities")
    check("NSAppTransportSecurity" not in core,
          "core plist declares no NSAppTransportSecurity "
          "exception (no arbitrary loads)")
    bonjour = core.get("NSBonjourServices", [])
    check(bonjour == ["_crabby-share._tcp"],
          "core plist declares exactly the _crabby-share._tcp "
          f"Bonjour service (got {bonjour})")
    check(isinstance(core.get("NSLocalNetworkUsageDescription"), str)
          and bool(core["NSLocalNetworkUsageDescription"].strip()),
          "core plist explains local-network use")

    suite_text = read_text_bounded((macos / "Info-suite.plist.in"))
    for token in ("__DISPLAY__", "__BINARY__", "__BUNDLE_ID__",
                  "__VERSION__", "__CATEGORY__",
                  "__HANDLER_TYPES__"):
        check(token in suite_text,
              f"suite plist template keeps the {token} token")
    suite = load_plist(macos / "Info-suite.plist.in")
    check(suite.get("CFBundleVersion") == "__VERSION__"
          and suite.get("CFBundleShortVersionString") == "__VERSION__",
          "suite plist version is the __VERSION__ token")
    # Parsed values, not token presence: parking the tokens
    # in an extra key while hardcoding a foreign bundle id /
    # executable used to pass every token search above.
    check(suite.get("CFBundleName") == "__DISPLAY__"
          and suite.get("CFBundleDisplayName") == "__DISPLAY__"
          and suite.get("CFBundleIdentifier") == "__BUNDLE_ID__"
          and suite.get("CFBundleExecutable") == "__BINARY__"
          and suite.get("LSApplicationCategoryType")
          == "__CATEGORY__"
          and suite.get("CFBundlePackageType") == "APPL",
          "suite plist name/id/executable/category are the "
          "substitution tokens")
    check(set(suite) == {
        "CFBundleName", "CFBundleDisplayName",
        "CFBundleIdentifier", "CFBundleVersion",
        "CFBundleShortVersionString",
        "CFBundleInfoDictionaryVersion",
        "LSApplicationCategoryType", "CFBundlePackageType",
        "CFBundleExecutable", "CFBundleIconFile",
        "LSMinimumSystemVersion", "NSPrincipalClass",
        "NSHighResolutionCapable"},
        "suite plist top-level keys are exactly the template "
        f"set (got {sorted(suite)})")
    check(re.search(r"^__HANDLER_TYPES__$", suite_text, re.M)
          is not None,
          "suite handler-types token is its own template line")
    check(suite.get("CFBundleIconFile") == core.get("CFBundleIconFile")
          and suite.get("LSMinimumSystemVersion")
          == core.get("LSMinimumSystemVersion"),
          "suite plist agrees with core on icon/minimum version")

    make_app = strip_shell_comments(
        read_text_bounded((macos / "make-app.sh")))
    check("crates/app/Cargo.toml" in make_app,
          "make-app.sh reads the version from crates/app/Cargo.toml")
    # Quoted/defaulted fallbacks too: VERSION="0.2.0" and
    # ${VERSION:-0.2.0} slipped past the VERSION=[0-9] pin.
    check(not re.search(
              r'VERSION=["\']?[0-9]'
              r'|VERSION:[-=]["\']?[0-9]'
              r'|VERSION=\$\{[^}]*[-=]["\']?[0-9]', make_app)
          and "refusing to guess" in make_app,
          "make-app.sh has no hardcoded version fallback; an "
          "unparseable Cargo version refuses")
    check(make_app.count('s/__VERSION__/$(plist_value "$VERSION")/g') >= 2,
          "make-app.sh substitutes __VERSION__ for core and suite")
    check("CRABBY_ALLOW_STUB_BINARIES" in make_app
          and "check_macho" in make_app,
          "make-app.sh gates binaries on Mach-O magic/CPU with "
          "an explicit stub escape")
    check("mime_uti_exts" in make_app
          and "handler_fragment" in make_app
          and "CFBundleDocumentTypes" in make_app
          and "CFBundleURLTypes" in make_app
          and "Alternate" in make_app
          and "no macOS UTI mapping" in make_app,
          "make-app.sh generates Alternate-role handler types "
          "from the catalog, refusing unmapped MIME types")
    check("app_category" in make_app
          and "public.app-category." in make_app,
          "make-app.sh derives LSApplicationCategoryType from "
          "catalog Categories")
    check('bundle_id="com.crabbyfiles.' in make_app,
          "suite bundle ids derive under com.crabbyfiles.")
    check("note: unsigned/unnotarized" in make_app,
          "make-app.sh prints the unsigned/unnotarized "
          "honesty note (not just a comment)")

    package_zip = strip_shell_comments(
        read_text_bounded((macos / "package-zip.sh")))
    check(re.search(r"(?m)^\s*arm64\|x86_64\)", package_zip)
          is not None
          and not re.search(r"arm64\|x86_64\|", package_zip),
          "package-zip.sh only accepts arm64/x86_64")
    check("INSTALL-MACOS.md" in package_zip
          and "LICENSE" in package_zip
          and "SHA256SUMS.txt" in package_zip,
          "package-zip.sh ships install notes + LICENSE and "
          "prints the SHA256SUMS.txt line")

    install = read_text_bounded((macos / "INSTALL-MACOS.md"))
    check("Not Developer ID signed and not notarized" in install
          and "Gatekeeper" in install
          and "SHA256SUMS.txt" in install,
          "INSTALL-MACOS.md keeps unsigned/Gatekeeper/checksum guidance")
    check(re.search(r"macOS 11(?![0-9])", install) is not None
          and not re.search(r"macOS (?:1[2-9]|[2-9][0-9])"
                            r"(?![0-9])", install),
          "INSTALL-MACOS.md minimum version matches the plist")

    if FAILURES:
        print(f"check-macos: {len(FAILURES)} failure(s)")
        return 1
    print(f"check-macos: OK (version {version} via __VERSION__ token)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
