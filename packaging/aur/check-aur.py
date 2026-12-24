#!/usr/bin/env python3
"""Static AUR packaging check (issue #7) -- NOT a makepkg/namcap run.

No Arch tooling exists on the dev VM/CI, so this guards what can be
verified honestly without it, and fails on drift:

- PKGBUILD and .SRCINFO agree field for field (the classic AUR
  desync: editing one and forgetting `makepkg --printsrcinfo`);
- pkgver matches crates/app/Cargo.toml and the git source tag;
  license matches the LICENSE file;
- every file package() installs exists in the tree (desktop file,
  scalable + sized icons, LICENSE), with 755 for the binary and
  644 for data, all destinations under /usr (namcap-style);
- depends covers the direct libX11 link (crates/platform x11.rs
  `#[link(name = "X11")]`) and hicolor-icon-theme for the icon
  dirs; Vulkan is dlopen'd, so it stays an optdepend;
  makedepends has cargo + git for the VCS source;
- build/check stay --locked --offline after `cargo fetch` in
  prepare(); options keep !debug and !lto (makepkg.conf LTO flags
  must not leak into the Rust link).

Still owed on real Arch before any AUR submission: `makepkg -si`
in a clean chroot and `namcap PKGBUILD` + `namcap *.pkg.tar.zst`.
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

SCALARS = ["pkgname", "pkgver", "pkgrel", "pkgdesc", "url"]
ARRAYS = ["arch", "license", "depends", "optdepends", "makedepends",
          "options", "source", "sha256sums"]


def parse_pkgbuild(text):
    fields = {}
    for name in SCALARS:
        m = re.search(rf'^{name}=("[^"]*"|\S+)\s*$', text, re.M)
        if m:
            fields[name] = [m.group(1).strip('"')]
    for name in ARRAYS:
        m = re.search(rf'^{name}=\((.*)\)\s*$', text, re.M) or \
            re.search(rf'^{name}=\((.*?)^\)', text, re.M | re.S)
        if m:
            fields[name] = re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)",
                                      m.group(1))
            fields[name] = [a or b or c for a, b, c in fields[name]]
    pkgname = fields.get("pkgname", [""])[0]
    pkgver = fields.get("pkgver", [""])[0]
    for values in fields.values():
        for i, v in enumerate(values):
            values[i] = v.replace("$pkgname", pkgname) \
                         .replace("$pkgver", pkgver)
    return fields


def parse_srcinfo(text):
    fields = {}
    for line in text.splitlines():
        m = re.match(r'\t?(\w+) = (.*)$', line)
        if m:
            fields.setdefault(m.group(1), []).append(m.group(2))
    return fields

class _Once(argparse.Action):
    """Refuse a repeated flag instead of silently last-winning."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest + "_seen", False):
            parser.error(f"{option_string} given more than once")
        setattr(namespace, self.dest + "_seen", True)
        setattr(namespace, self.dest, values)


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--root", action=_Once, default=str(
        pathlib.Path(__file__).resolve().parent.parent.parent))
    if sum(a == "--root" or a.startswith("--root=") for a in sys.argv[1:]) > 1:
        ap.error("--root given more than once")
    _root_arg = ap.parse_args().root
    if _root_arg == "":
        ap.error("--root must not be empty")
    root = pathlib.Path(_root_arg)
    errors = []

    def err(msg):
        errors.append(msg)

    try:
        pkgbuild = read_text_bounded((root / "packaging/aur/PKGBUILD"))
        srcinfo = read_text_bounded((root / "packaging/aur/.SRCINFO"))
        app_toml = read_text_bounded((root / "crates/app/Cargo.toml"))
        license_head = read_text_bounded((root / "LICENSE")).splitlines()[0]
    except (OSError, UnicodeDecodeError, IndexError) as exc:
        print(f"check-aur: cannot read packaging tree under {root}: {exc}")
        return 1
    pkg = parse_pkgbuild(pkgbuild)
    src = parse_srcinfo(srcinfo)
    # Bash assignment is last-wins but parse_pkgbuild takes the
    # first match: a second pkgver=/depends= appended to the
    # PKGBUILD would build something this checker never saw.
    for name in SCALARS + ARRAYS:
        if len(re.findall(rf"^{name}=", pkgbuild, re.M)) > 1:
            err(f"{name} assigned more than once in PKGBUILD "
                "(bash last-wins; checker reads the first)")
        # Append / indented / export / declare forms mutate the
        # same bash variable without a second ^name= line:
        # depends+=('vulkan...') built a package this checker
        # never saw while .SRCINFO stayed in sync.
        # Also: element assignment (sha256sums[0]=...), and
        # mutation after a command separator (true; depends+=)
        # or in a subshell -- none is a second ^name= line.
        # Conditional/indented forms too: `if true; then
        # depends=(...)` and a leading-space assignment execute
        # in bash but matched neither ^name= nor a separator.
        mutations = len(re.findall(
            rf"(?:^\s*|[;&|({{]\s*|\b(?:then|do|else)\s+)"
            rf"(?:export\s+|declare\s+(?:-\w+\s+)*|"
            rf"typeset\s+(?:-\w+\s+)*|local\s+|readonly\s+)?"
            rf"{name}(?:\[[^\]]*\])?\+?=",
            pkgbuild, re.M))
        if mutations != len(re.findall(rf"^{name}=", pkgbuild, re.M)):
            err(f"{name} mutated by an append/indented/export/"
                "element assignment in PKGBUILD (checker reads "
                "only the plain top-level assignment)")
    # Fields outside the checked set are still honoured by
    # makepkg: install= (scriptlet), epoch=, depends_x86_64=
    # and friends built a package this checker never saw.
    for m in re.finditer(
            r"(?:^\s*|[;&|({]\s*|\b(?:then|do|else)\s+)"
            r"(?:export\s+|declare\s+(?:-\w+\s+)*|"
            r"typeset\s+(?:-\w+\s+)*|local\s+|readonly\s+)?"
            r"([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=",
            pkgbuild, re.M):
        if m.group(1) not in SCALARS + ARRAYS:
            err(f"unchecked PKGBUILD field {m.group(1)}= "
                "(makepkg honours it; checker does not)")
    # Bash functions are last-definition-wins and makepkg calls
    # prepare/build/check/package (pkgver() would override the
    # pinned version): exactly those four, once each.
    functions = re.findall(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{",
                           pkgbuild, re.M)
    if sorted(functions) != ["build", "check", "package",
                             "prepare"]:
        err(f"PKGBUILD functions {sorted(functions)} != exactly "
            "prepare/build/check/package once each")

    for name in SCALARS + ARRAYS:
        if pkg.get(name) != src.get(name):
            err(f"{name} desync: PKGBUILD {pkg.get(name)} != "
                f".SRCINFO {src.get(name)} (rerun makepkg --printsrcinfo)")

    if src.get("pkgbase") != pkg.get("pkgname"):
        err(f"pkgbase desync: .SRCINFO {src.get('pkgbase')} != "
            f"PKGBUILD pkgname {pkg.get('pkgname')}")
    version_match = re.search(r'^version = "([^"]+)"', app_toml, re.M)
    if not version_match:
        print("check-aur: no version in crates/app/Cargo.toml")
        return 1
    version = version_match.group(1)
    if pkg.get("pkgver") != [version]:
        err(f"pkgver {pkg.get('pkgver')} != crates/app version {version}")
    if pkg.get("source") != [f"crabbyfiles-{version}::git+https://"
                              f"github.com/crabbyfiles/crabbyfiles.git"
                              f"#tag=v{version}"]:
        err(f"source does not pin the v{version} git tag: {pkg.get('source')}")
    if pkg.get("sha256sums") != ["SKIP"]:
        err("VCS source must keep sha256sums=('SKIP')")
    if pkg.get("license") != ["MIT"] or "MIT" not in license_head:
        err(f"license {pkg.get('license')} vs LICENSE head {license_head!r}")

    for dep in ("libx11", "hicolor-icon-theme"):
        if dep not in pkg.get("depends", []):
            err(f"depends missing {dep}")
    if any("vulkan" in d for d in pkg.get("depends", [])):
        err("vulkan is dlopen'd with CPU fallback; keep it optdepends")
    for dep in ("cargo", "git"):
        if dep not in pkg.get("makedepends", []):
            err(f"makedepends missing {dep}")
    for opt in ("!debug", "!lto"):
        if opt not in pkg.get("options", []):
            err(f"options missing {opt}")
    if not pkg.get("arch"):
        err("arch array is empty")

    for needle in ("cargo fetch --locked",
                   "cargo build --release --locked --offline",
                   "cargo test --locked --offline"):
        if needle not in pkgbuild:
            err(f"PKGBUILD lost `{needle}`")

    installs = re.findall(
        r'install -Dm(\d+)[ \t]+(\S+)(?:[ \t]+\\\n[ \t]*|[ \t]+)'
        r'"?([^"\s]+)"?', pkgbuild)
    if not installs:
        err("no install lines parsed from package()")
    for mode, _src, dest in installs:
        # Prefix alone is not containment:
        # $pkgdir/usr/share/../../../../etc/cron.d/x starts
        # with $pkgdir/usr/ and lands outside /usr. Resolve
        # dot components lexically and require usr/ after.
        rel = dest.strip('"')
        rel = rel[len("$pkgdir/"):] if rel.startswith("$pkgdir/") \
            else rel
        parts = []
        for part in rel.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
                else:
                    parts.append(part)
            else:
                parts.append(part)
        if not dest.startswith(("$pkgdir/usr/", '"$pkgdir/usr/')) \
                or not parts or parts[0] != "usr" \
                or ".." in parts:
            err(f"install destination outside /usr: {dest}")
        want = "755" if parts[:2] == ["usr", "bin"] else "644"
        if mode != want:
            err(f"install mode {mode} for {dest}, want {want}")
    for rel in ("packaging/linux/crabbyfiles.desktop", "assets/icon.svg",
                "LICENSE"):
        if rel not in pkgbuild:
            err(f"package() no longer installs {rel}")
        if not (root / rel).is_file():
            err(f"installed file missing from tree: {rel}")
    sizes = re.search(r'for size in ([\d ]+);', pkgbuild)
    if not sizes:
        err("icon size loop not found in package()")
    else:
        for size in sizes.group(1).split():
            rel = f"assets/icons/crabbyfiles-{size}.png"
            if not (root / rel).is_file():
                err(f"installed icon missing from tree: {rel}")

    if errors:
        for e in errors:
            print(f"check-aur: {e}")
        return 1
    print(f"check-aur: PKGBUILD/.SRCINFO in sync, pkgver {version}, "
          f"{len(installs)} install lines, deps/options OK "
          f"(static only; makepkg/namcap still owed on Arch)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
