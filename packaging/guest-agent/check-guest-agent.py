#!/usr/bin/env python3
"""Pin the guest-agent packaging surface.

The sync script, systemd user units, and README must agree:
seam paths, private runtime dir, fixed tool argv (no eval,
no executed apply-plan strings), dry-run default, and the
honest-limits prose. Static check only -- a live guest run
stays owed in docs/TESTING_BACKLOG.md.
"""
import os
import re
import pathlib
import stat
import sys

MAX_BYTES = 1 << 20


def check_text(path, text):
    # Control/format characters (ESC, CR, bidi overrides,
    # zero-width marks) can hide a different surface from a
    # reader than the one systemd/sh act on; the shipped
    # files are plain LF text with tabs only.
    for ch in text:
        code = ord(ch)
        if (code < 32 and ch not in "\n\t") or code == 127 \
                or 0x202a <= code <= 0x202e \
                or 0x2066 <= code <= 0x2069 \
                or 0x200b <= code <= 0x200f or code == 0xfeff:
            raise ValueError(
                f"{path} contains control/format U+{code:04X}")


def read_bounded(path):
    # A symlinked surface file with identical content today
    # points outside the pinned tree tomorrow; a
    # world-writable one is editable by accounts the unit
    # sandbox assumes cannot touch it. (Group-write is a
    # checkout-umask artifact and is not refused.) Refuse
    # both before following anything.
    lst = os.lstat(path)
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"{path} is a symlink")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"{path} is not a regular file")
    if lst.st_mode & 0o002:
        raise ValueError(f"{path} is world-writable")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        # Loop: one os.read may return short, which would
        # silently check a prefix of the file (and miss the
        # oversize proof) instead of the whole surface.
        chunks, total = [], 0
        while total < MAX_BYTES + 1:
            chunk = os.read(fd, min(65536, MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_BYTES:
            raise ValueError(f"{path} exceeds {MAX_BYTES} bytes")
        text = b"".join(chunks).decode("utf-8")
        check_text(path, text)
        return text
    finally:
        os.close(fd)


def strip_shell_comments(text):
    """Drop full-line and trailing shell comments.

    Quote-aware per line: a # inside quotes (the
    '#session ' seam header) is data, a # after whitespace
    outside quotes starts a comment even mid-line
    (``if #"$agent_bin" clipboard --from ...``).
    """
    out = []
    for line in text.splitlines():
        quote = None
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if quote == "'":
                if ch == "'":
                    quote = None
            elif quote == '"':
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "#" and (i == 0
                                or line[i - 1] in " \t;&|()"):
                cut = i
                break
            i += 1
        out.append(line[:cut])
    return "\n".join(out)


def problems(root):
    base = root / "packaging/guest-agent"
    out = []
    script_path = base / "crabby-guest-sync.sh"
    try:
        script = read_bounded(script_path)
    except (OSError, ValueError, UnicodeDecodeError) as e:
        return [f"crabby-guest-sync.sh unreadable: {e}"]
    if not os.access(script_path, os.X_OK):
        out.append("crabby-guest-sync.sh is not executable")
    if not script.startswith("#!/bin/sh\n"):
        out.append("crabby-guest-sync.sh must start #!/bin/sh")
    # Code needles must appear in code, not comments: a
    # commented-out producer line kept every needle green
    # while the seam silently stopped syncing. Two needles
    # are honest-limits prose and stay checked in full text.
    code = strip_shell_comments(script)
    prose_needles = {"No real file-manager", "folded 64-bit",
                     "received.names"}
    for needle in [
        "set -u", "umask 077", "windows.feed", "clipboard.seam",
        "clipboard.applied", "--once", "--loop", "--execute",
        "wmctrl", "swaymsg", "hyprctl", "xclip", "xsel",
        "wl-paste", "wl-copy", "chmod 700", "is a symlink; refusing",
        'clipboard --from "$clip_tool"',
        'clipboard --apply "$clip_tool"',
        "clip_tool=wayland", "clip_tool=x11", "x11|wayland",
        "--drag-drop watch|none", "drag_drop=watch",
        'drag-drop --dir "$drag_dir"',
        '--sync-drop "$drop_dir"',
        "drag-drop/drop", "received.names",
        "keeping last offer",
        "No real file-manager",
        "--window-control apply|none", "window_control=apply",
        "window-control.seam", "window-control.applied",
        '"$wmctrl_bin" -i -a', '"$wmctrl_bin" -i -c',
        'window-control --apply x11', '--request "$action:$wid"',
        'window-control --apply wayland', '--title "$title"',
        'window-control --apply hyprland',
        '--hyprctl-bin "$hyprctl_bin"',
        "title-matched", "connection-local", "folded 64-bit",
        "awk -F '\\t'", '($1 "") == (wid "")',
        "[con_id=$wid] focus", "[con_id=$wid] kill",
        "unapplied (feed", "refusing whole",
    ]:
        haystack = script if needle in prose_needles else code
        if needle not in haystack:
            out.append(f"sync script missing {needle!r}")
    # Whitespace/quote variants are the same shell command:
    # eval"$CMD" and sh  -c (two spaces) evaded the literal
    # banned substrings, and quote-splitting (e''val,
    # s''h -c) evaded the word match. Strip quote/backslash
    # characters before matching the command word + flag
    # shape, ignoring comment lines that merely mention
    # them. Sourcing another file is the same escape.
    normalized = re.sub(r"['\"\\]", "", code)
    for pattern, label in (
            (r"(?<![\w-])eval(?![\w-])", "eval"),
            (r"(?<![\w-])(?:sh|bash|dash|zsh)\s+-[a-z]*c(?![\w-])",
             "shell -c"),
            (r"(?m)(?:^|[;&|]\s*|command\s+|builtin\s+)"
             r"source(?=\s)", "source"),
            (r"(?m)^\s*\.\s+\S", "dot-source")):
        if re.search(pattern, normalized):
            out.append(f"sync script must not contain {label!r}")
    units = {
        "crabby-guest-agent.service": [
            "--windows-feed %t/crabby-guest/windows.feed",
            "--clipboard-file %t/crabby-guest/clipboard.seam",
            "--file-inbox %h/.local/share/crabby/guest-agent/files-inbox",
            "--file-outbox %h/.local/share/crabby/guest-agent/files-outbox",
            "--drag-drop-dir %t/crabby-guest/drag-drop",
            "--window-control-file %t/crabby-guest/window-control.seam",
            "window focus/close requests",
            "drag-drop names",
            "Real file-manager drag",
            "ReadWritePaths=%t/crabby-guest %h/.local/share/crabby/guest-agent",
            "--reconnect-secs 5", "--execute",
            "RuntimeDirectoryMode=0700",
            "WantedBy=graphical-session.target",
        ],
        "crabby-guest-sync.service": [
            "crabby-guest-sync.sh --loop",
            "windows feed + clipboard + drag-drop names + window control",
            "%t/crabby-guest/window-control.seam",
            "--window-control none",
            "%t/crabby-guest/drag-drop/drop",
            "received.names",
            "--state-dir %t/crabby-guest",
            "--agent-bin /usr/local/bin/crabby-guest-agent",
            "--execute", "RuntimeDirectoryMode=0700",
            "WantedBy=graphical-session.target",
        ],
    }
    # Exact unit surface: systemd last-wins duplicate keys,
    # list-valued keys accumulate, and an empty ExecStart=
    # resets the command -- so appended
    # NoNewPrivileges=false / RuntimeDirectoryMode=0777 /
    # ReadWritePaths=/ / ExecStart= + ExecStart=/bin/true
    # kept every needle green while weakening the unit.
    # Pin every section/key/value exactly, once each; any
    # other line shape (continuation, stray key, duplicate)
    # is a problem.
    common_service = {
        "Type": "simple",
        "RuntimeDirectory": "crabby-guest",
        "RuntimeDirectoryMode": "0700",
        "Restart": "on-failure",
        "RestartSec": "5",
        "NoNewPrivileges": "true",
        "PrivateTmp": "true",
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",
    }
    expected_units = {
        "crabby-guest-agent.service": {
            "Unit": {
                "Description": "CrabbyFiles guest agent "
                    "(seamless VM windows/clipboard/file "
                    "transfer, drag-drop names, window control)",
                "Documentation": "https://github.com/"
                    "crabbyfiles/crabbyfiles/blob/main/docs/"
                    "COMPATIBILITY.md",
                "After": "graphical-session.target",
                "PartOf": "graphical-session.target",
            },
            "Service": dict(common_service,
                ExecStartPre="/usr/bin/mkdir -p "
                    "%h/.local/share/crabby/guest-agent/"
                    "files-inbox "
                    "%h/.local/share/crabby/guest-agent/"
                    "files-outbox",
                ExecStart="/usr/local/bin/crabby-guest-agent "
                    "--windows-feed "
                    "%t/crabby-guest/windows.feed "
                    "--clipboard-file "
                    "%t/crabby-guest/clipboard.seam "
                    "--file-inbox %h/.local/share/crabby/"
                    "guest-agent/files-inbox "
                    "--file-outbox %h/.local/share/crabby/"
                    "guest-agent/files-outbox "
                    "--drag-drop-dir %t/crabby-guest/drag-drop "
                    "--window-control-file "
                    "%t/crabby-guest/window-control.seam "
                    "--reconnect-secs 5 --execute",
                ReadWritePaths="%t/crabby-guest "
                    "%h/.local/share/crabby/guest-agent"),
            "Install": {"WantedBy": "graphical-session.target"},
        },
        "crabby-guest-sync.service": {
            "Unit": {
                "Description": "CrabbyFiles guest seam sync "
                    "(windows feed + clipboard + drag-drop "
                    "names + window control)",
                "Documentation": "https://github.com/"
                    "crabbyfiles/crabbyfiles/blob/main/docs/"
                    "COMPATIBILITY.md",
                "After": "graphical-session.target",
                "PartOf": "graphical-session.target",
            },
            "Service": dict(common_service,
                ExecStart="/usr/local/lib/crabbyfiles/"
                    "crabby-guest-sync.sh --loop "
                    "--interval-ms 1000 "
                    "--state-dir %t/crabby-guest "
                    "--agent-bin "
                    "/usr/local/bin/crabby-guest-agent "
                    "--execute",
                ReadWritePaths="%t/crabby-guest"),
            "Install": {"WantedBy": "graphical-session.target"},
        },
    }
    for name, needles in units.items():
        try:
            text = read_bounded(base / "systemd" / name)
        except (OSError, ValueError, UnicodeDecodeError) as e:
            out.append(f"{name} unreadable: {e}")
            continue
        for needle in needles:
            if needle not in text:
                out.append(f"{name} missing {needle!r}")
        parsed = {}
        section = None
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            match = re.fullmatch(r"\[([A-Za-z]+)\]", line)
            if match:
                section = match.group(1)
                if section in parsed:
                    out.append(f"{name} repeats [{section}]")
                parsed.setdefault(section, {})
                continue
            match = re.fullmatch(r"([A-Za-z]+)=(.*)", line)
            if section is None or not match \
                    or line.endswith("\\"):
                out.append(f"{name} unpinned line {line!r}")
                continue
            key, value = match.groups()
            if key in parsed[section]:
                out.append(f"{name} repeats {key}= in "
                           f"[{section}]")
            parsed[section][key] = value
        if parsed != expected_units[name]:
            out.append(f"{name} unit surface != pinned "
                       "Unit/Service/Install keys and values")
    try:
        readme = read_bounded(base / "README.md")
    except (OSError, ValueError, UnicodeDecodeError) as e:
        out.append(f"README.md unreadable: {e}")
        readme = ""
    # Honest-limits needles inside an HTML comment render
    # nowhere; strip comments before checking prose.
    readme = re.sub(r"<!--.*?-->", "", readme, flags=re.S)
    for needle in ["systemctl --user", "never run these as root",
                   "no live QEMU", "crabby-guest-sync.sh --once",
                   "window-control --apply wayland",
                   "window-control --apply hyprland",
                   "title-matched"]:
        if needle not in readme:
            out.append(f"README.md missing {needle!r}")
    return out


def main(argv):
    root = pathlib.Path(__file__).resolve().parents[2]
    args = argv[1:]
    if args:
        if len(args) == 2 and args[0] == "--root" and args[1] \
                and not args[1].startswith("-"):
            root = pathlib.Path(args[1])
        else:
            print("usage: check-guest-agent.py [--root DIR]",
                  file=sys.stderr)
            return 2
    found = problems(root)
    for problem in found:
        print(f"guest-agent: {problem}", file=sys.stderr)
    if found:
        return 1
    print("guest-agent packaging OK: sync script, user units, README")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
