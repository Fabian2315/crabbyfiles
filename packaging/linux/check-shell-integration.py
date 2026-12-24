#!/usr/bin/env python3
"""Pin packaged Linux shell-integration files to the templates the
app itself generates (crates/platform/src/shell.rs).

install.sh ships checked-in copies (Nautilus script, Dolphin/KIO
service menu, Nemo action, crabbyfiles.desktop) while
`crabbyfiles --register-shell` generates the same files in-app.
Nothing kept the two in sync: a CLI or template change in Rust
would silently stale the packaged copies. This checker extracts
the format! templates from shell.rs, substitutes the packaged
executable name, and compares.

Intentional differences for the packaged crabbyfiles.desktop:
- no X-CrabbyFiles-Generated marker (package-owned file; the
  in-app unregister path must not delete it), and
- no open-home action (the home path is only known at runtime).

Round-26 depth: the format! template must be the whole
generated string (a push_str append after it generated text
the packaged copy never saw), placeholders are checked in
every shape ({EXE}, {0}, {{...}}), marker constants are
defined exactly once, and install.sh uninstall must be a
real rm command naming the dest -- an echo with the dest in
an inline comment used to satisfy both directions.
"""
import os
import stat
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

ROOT = pathlib.Path(__file__).resolve().parents[2]
_args = sys.argv[1:]
if _args:
    if len(_args) == 2 and _args[0] == "--root" and _args[1] \
            and not _args[1].startswith("-"):
        ROOT = pathlib.Path(_args[1])
    else:
        print("usage: check-shell-integration.py [--root DIR]",
              file=sys.stderr)
        sys.exit(2)
SHELL_RS = ROOT / "crates/platform/src/shell.rs"
LINUX = ROOT / "packaging/linux"
INSTALL_SH = LINUX / "install.sh"

errors = []


def err(msg):
    errors.append(msg)


def rust_template(src, fn_name):
    """Extract and unescape the format! string of `pub fn fn_name`."""
    m = re.search(rf"pub fn {fn_name}\b", src)
    if not m:
        err(f"shell.rs: pub fn {fn_name} not found")
        return None
    # The template must be the whole generated string: a
    # push_str/concat append after format! generates text
    # this comparison never sees, so the packaged copy
    # silently drifts from what the app writes.
    body = src[m.end():]
    nxt = re.search(r"\npub fn ", body)
    if nxt:
        body = body[:nxt.start()]
    if body.count("format!(") != 1:
        err(f"shell.rs: {fn_name} must contain exactly one "
            f"format! template (found {body.count('format!(')})")
        return None
    for append in (".push_str(", ".push(", "concat!(",
                   "format_args!"):
        if append in body:
            err(f"shell.rs: {fn_name} appends via {append} "
                "outside its format! template")
            return None
    fmt = src.find("format!(", m.end())
    if fmt < 0:
        err(f"shell.rs: {fn_name} has no format! template")
        return None
    i = src.find('"', fmt)
    out = []
    i += 1
    while i < len(src):
        c = src[i]
        if c == '"':
            break
        if c == "\\":
            if i + 1 >= len(src):
                err(f"shell.rs: {fn_name} template ends in a "
                    "dangling escape")
                return None
            nxt = src[i + 1]
            if nxt == "\n":
                # Line continuation: skip following whitespace.
                i += 2
                while i < len(src) and src[i] in " \t":
                    i += 1
                continue
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "0":
                out.append("\0")
            elif nxt == "u":
                # \u{...}: the old extractor emitted literal
                # "u{41}", so a packaged file matching that
                # wrong text passed while the app generates "A".
                m = re.match(r"u\{([0-9a-fA-F]{1,6})\}",
                             src[i + 1:i + 12])
                if not m or int(m.group(1), 16) > 0x10FFFF or \
                        0xD800 <= int(m.group(1), 16) <= 0xDFFF:
                    err(f"shell.rs: {fn_name} template has a "
                        "malformed \\u escape")
                    return None
                out.append(chr(int(m.group(1), 16)))
                i += 1 + len(m.group(0))
                continue
            elif nxt == "x":
                digits = src[i + 2:i + 4]
                if len(digits) != 2 or any(
                        ch not in "0123456789abcdefABCDEF"
                        for ch in digits):
                    err(f"shell.rs: {fn_name} template has a "
                        "malformed \\x escape")
                    return None
                out.append(chr(int(digits, 16)))
                i += 2
            elif nxt in ('"', "\\", "'"):
                out.append(nxt)
            else:
                err(f"shell.rs: {fn_name} template has an "
                    f"unsupported escape \\{nxt}")
                return None
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def marker_value(src, const_name):
    values = re.findall(
        rf'const {const_name}: &str = "([^"]*)"', src)
    if len(values) != 1 or not values[0]:
        err(f"shell.rs: const {const_name} must be defined "
            f"exactly once, non-empty (found {values})")
        return values[0] if values else ""
    return values[0]


def check_file(label, packaged_path, expected):
    if expected is None:
        return
    if not packaged_path.is_file():
        err(f"{label}: packaged file missing: {packaged_path}")
        return
    actual = read_text_bounded(packaged_path)
    if actual != expected:
        err(f"{label}: {packaged_path.relative_to(ROOT)} drifted from "
            f"the shell.rs template\n--- expected ---\n{expected}"
            f"--- actual ---\n{actual}")


def main():
    src = read_text_bounded(SHELL_RS)
    generated = marker_value(src, "GENERATED_MARKER")
    script = marker_value(src, "SCRIPT_MARKER")

    def render(fn, **subs):
        tpl = rust_template(src, fn)
        if tpl is None:
            return None
        tpl = tpl.replace("{GENERATED_MARKER}", generated)
        tpl = tpl.replace("{SCRIPT_MARKER}", script)
        for key, val in subs.items():
            tpl = tpl.replace("{" + key + "}", val)
        # Every placeholder shape, not just {lowercase}:
        # {EXE}/{0}/{exe:?} and escaped {{...}} render
        # differently in Rust than this substitution does.
        leftover = re.findall(r"\{[A-Za-z0-9_:?#.\-]*\}", tpl)
        if leftover:
            err(f"shell.rs {fn}: unsubstituted placeholders {leftover}")
        return tpl

    check_file("nautilus", LINUX / "shell/Open in CrabbyFiles",
               render("nautilus_script", exe="crabbyfiles"))
    check_file("dolphin", LINUX / "shell/crabbyfiles-servicemenu.desktop",
               render("dolphin_service_menu", exe="crabbyfiles"))
    check_file("nemo", LINUX / "shell/crabbyfiles.nemo_action",
               render("nemo_action", exe="crabbyfiles"))

    desktop = render("desktop_entry", exe="crabbyfiles", home="__HOME__")
    if desktop is not None:
        # Packaged copy: no generated marker, no open-home action.
        desktop = desktop.replace(generated + "\n", "")
        desktop = desktop.replace("Actions=new-window;open-home;",
                                  "Actions=new-window;")
        desktop = re.sub(r"\n\[Desktop Action open-home\]\n"
                         r"Name=Open Home Folder\nExec=\S+ __HOME__\n",
                         "", desktop)
        if "__HOME__" in desktop:
            err("desktop_entry template changed shape; update checker")
        check_file("desktop", LINUX / "crabbyfiles.desktop", desktop)

    install = read_text_bounded(INSTALL_SH)
    # Real code only, inline comments stripped quote-aware:
    # `echo rm # share/...` satisfied both directions while
    # --uninstall silently left the file behind. Uninstall
    # must be an rm command naming the dest; install must
    # name it on a non-echo/printf code line.
    def strip_inline_comment(line):
        quote = None
        for i, c in enumerate(line):
            if quote:
                if c == quote:
                    quote = None
            elif c in "\"'":
                quote = c
            elif c == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i]
        return line

    code_lines = [strip_inline_comment(line)
                  for line in install.splitlines()
                  if not line.lstrip().startswith("#")]
    for dest in ("share/nautilus/scripts/Open in CrabbyFiles",
                 "share/kio/servicemenus/crabbyfiles.desktop",
                 "share/nemo/actions/crabbyfiles.nemo_action"):
        removed = any(
            dest in line
            and re.match(r"\s*(?:sudo\s+)?rm\s", line)
            for line in code_lines)
        installed = any(
            dest in line
            and not re.match(r"\s*(?:sudo\s+)?rm\s", line)
            and not re.match(r"\s*(?:echo|printf)\b", line)
            for line in code_lines)
        if not (removed and installed):
            err(f"install.sh: {dest} must appear in install and "
                f"uninstall (rm) paths")

    if errors:
        for e in errors:
            print(f"FAIL: {e}")
        return 1
    print("check-shell-integration: OK "
          "(nautilus/dolphin/nemo/desktop pinned to shell.rs)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
