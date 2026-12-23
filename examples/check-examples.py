#!/usr/bin/env python3
"""Pin examples/hello-plugin to the real plugin host ABI.

The example is a public surface: users copy it as the starting point
for their own plugins. Nothing else validated it, so its manifest
permissions/commands, its host imports and command exports, and the
docs/PLUGINS.md host-function table could drift from the host
(crates/ui/src/plugin_wasm.rs imports, crates/ui/src/plugin.rs
capabilities) silently and the example would stop loading.

Pins include the ABI shape, not just names: host import arity /
return, the capability each host function checks, the docs table
arity+capability columns, Capability::parse as the exact inverse
of as_str (a swapped parse arm grants the wrong capability for a
manifest string), #[no_mangle] on command exports, and the
wasm_import_module of every extern block -- all on
comment-stripped source, so a correct string surviving only in a
comment cannot mask live drift.

Static only: no wasm32 target or host run is needed. Building the
example and loading it in the app remain manual/CI-owed.
"""

import os
import stat
import argparse
import re
import sys
import tomllib
from pathlib import Path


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



def strip_comments(src):
    """Blank // and /* */ comments (nested), preserving strings.

    Regex pins over raw source counted commented-out code as live:
    a drifted Noise prologue / wasm import module passed because
    the correct string survived in a doc comment. Strings (incl.
    Rust raw strings and Kotlin triple-quoted) and char literals
    are kept verbatim; comment bytes become spaces (newlines kept
    so line-anchored regexes still see the same layout)."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if two == "//":
            while i < n and src[i] != "\n":
                out[i] = " "; i += 1
        elif two == "/*":
            depth = 0
            while i < n:
                if src[i:i + 2] == "/*":
                    depth += 1; out[i] = out[i + 1] = " "; i += 2
                elif src[i:i + 2] == "*/":
                    depth -= 1; out[i] = out[i + 1] = " "; i += 2
                    if depth == 0:
                        break
                else:
                    if src[i] != "\n":
                        out[i] = " "
                    i += 1
        elif src.startswith('"""', i):
            end = src.find('"""', i + 3)
            i = n if end < 0 else end + 3
        elif src[i] == '"':
            i += 1
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
            i += 1
        elif src[i] == "r" and re.match(r'r(#+)"', src[i:]):
            hashes = re.match(r'r(#+)"', src[i:]).group(1)
            end = src.find('"' + hashes, i)
            i = n if end < 0 else end + 1 + len(hashes)
        elif src[i] == "'" and re.match(r"'(\\.|[^\\'])'", src[i:]):
            i += len(re.match(r"'(\\.|[^\\'])'", src[i:]).group(0))
        else:
            i += 1
    return "".join(out)


def host_abi(root: Path) -> dict[str, tuple[int, bool, str | None]]:
    """name -> (arity, returns_i32, capability variant or None).

    Arity from i32s(n) / FuncType::new(vec![...], vec![...]); the
    capability is the allows(Capability::X) check inside that
    add() block (segment up to the next add)."""
    src = strip_comments(read_text_bounded(root / "crates/ui/src/plugin_wasm.rs"))
    out = {}
    starts = list(re.finditer(r'\badd\(\s*"([a-z_]+)",\s*'
                              r'(?:i32s\((\d+)\)|FuncType::new\(vec!\[([^\]]*)\],'
                              r'\s*vec!\[([^\]]*)\]\))', src))
    for idx, m in enumerate(starts):
        if m.group(2) is not None:
            arity, returns = int(m.group(2)), True
        else:
            arity = m.group(3).count("ValType::")
            returns = "ValType::I32" in m.group(4)
        end = starts[idx + 1].start() if idx + 1 < len(starts) else len(src)
        # Last add: stop at host_imports' return, else the allows()
        # checks in later code/tests bleed into its segment.
        tail = src.find("\n    imports\n}", m.end())
        if 0 <= tail < end:
            end = tail
        cap = re.search(r"allows\(Capability::(\w+)\)", src[m.end():end])
        out[m.group(1)] = (arity, returns, cap.group(1) if cap else None)
    return out


def host_imports(root: Path) -> set[str]:
    return set(host_abi(root))


def capability_maps(root: Path):
    """(variant -> string from as_str, string -> variant from parse,
    variants listed by all())."""
    src = strip_comments(read_text_bounded(root / "crates/ui/src/plugin.rs"))
    as_str, parse, listed = {}, {}, set()
    block = re.search(r"pub fn as_str.*?\n    \}", src, re.S)
    if block:
        as_str = dict(re.findall(r'Capability::(\w+) => "([a-z.]+)"',
                                 block.group(0)))
    block = re.search(r"pub fn parse.*?\n    \}", src, re.S)
    if block:
        parse = dict(re.findall(r'"([a-z.]+)" => Capability::(\w+)',
                                block.group(0)))
    block = re.search(r"pub fn all\(\).*?\n    \}", src, re.S)
    if block:
        listed = set(re.findall(r"Capability::(\w+)", block.group(0)))
    return as_str, parse, listed


def capabilities(root: Path) -> set[str]:
    return set(capability_maps(root)[0].values())


def problems(root: Path) -> list[str]:
    out: list[str] = []
    host = host_imports(root)
    caps = capabilities(root)
    if len(host) < 5:
        out.append(f"host import extraction found only {sorted(host)}")
    if len(caps) < 5:
        out.append(f"capability extraction found only {sorted(caps)}")
    # parse must be as_str's exact inverse and all() must list
    # every variant: "fs.read" => FsWrite kept as_str (and this
    # checker) green while granting write for a read request.
    as_str, parse, listed = capability_maps(root)
    if parse != {v: k for k, v in as_str.items()}:
        out.append(f"Capability::parse {parse} is not the inverse of "
                   f"as_str {as_str}")
    if listed != set(as_str):
        out.append(f"Capability::all {sorted(listed)} != as_str "
                   f"variants {sorted(as_str)}")
    abi = host_abi(root)
    wasm_src = strip_comments(
        read_text_bounded(root / "crates/ui/src/plugin_wasm.rs"))
    mod = re.search(r'HOST_MODULE: &str = "([^"]+)"', wasm_src)
    host_module = mod.group(1) if mod else None
    if host_module != "crabby":
        out.append(f"host HOST_MODULE {host_module!r} != 'crabby'")

    ex = root / "examples/hello-plugin"
    manifest = tomllib.loads(read_text_bounded((ex / "plugin.toml")))
    plugin = manifest.get("plugin", {})
    for field in ("id", "name", "version", "entry"):
        if not plugin.get(field):
            out.append(f"plugin.toml missing plugin.{field}")
    if plugin.get("id") != ex.name:
        out.append(f"plugin.id {plugin.get('id')!r} != folder {ex.name!r}")
    if set(plugin) - {"id", "name", "version", "author",
                      "description", "entry", "permissions"}:
        out.append(f"plugin.toml unknown [plugin] keys "
                   f"{sorted(set(plugin) - {'id', 'name', 'version', 'author', 'description', 'entry', 'permissions'})} "
                   "(typo'd key is silently ignored by the host)")
    entry_val = plugin.get("entry", "")
    if entry_val and ("/" in entry_val or "\\" in entry_val
                      or not entry_val.endswith(".wasm")):
        out.append(f"plugin.entry {entry_val!r} must be a plain "
                   ".wasm filename in the plugin folder")
    perm_list = plugin.get("permissions", [])
    if not isinstance(perm_list, list) or len(perm_list) != len(set(perm_list)):
        out.append("plugin.permissions must be a list without duplicates")
        perm_list = list(perm_list) if isinstance(perm_list, list) else []
    perms = set(perm_list)
    unknown = perms - caps
    if unknown:
        out.append(f"plugin.toml permissions not real capabilities: {sorted(unknown)}")

    lib = strip_comments(read_text_bounded((ex / "src/lib.rs")))
    # Every extern block, each pinned to the host module: a second
    # block (or a drifted module masked by a comment) imported
    # from a module the host never provides.
    imports = {}
    blocks = list(re.finditer(r'extern "C" \{(.*?)\n\}', lib, re.S))
    if not blocks:
        out.append("no host imports found in example lib.rs extern block")
    for block in blocks:
        before = lib[max(0, block.start() - 120):block.start()]
        link = re.search(r'#\[link\(wasm_import_module = "([^"]+)"\)\]\s*$',
                         before)
        if not link or link.group(1) != host_module:
            out.append("example extern block must be preceded by "
                       f'#[link(wasm_import_module = "{host_module}")]')
        for name, params, ret in re.findall(
                r"fn ([a-z_]+)\(([^)]*)\)\s*(-> i32)?\s*;", block.group(1)):
            arity = 0 if not params.strip() else params.count(",") + 1
            if name in imports:
                out.append(f"example imports {name} twice")
            imports[name] = (arity, bool(ret))
    stray = set(imports) - host
    if stray:
        out.append(f"example imports host functions that do not exist: {sorted(stray)}")
    for name in sorted(set(imports) & host):
        want = abi[name][:2]
        if imports[name] != want:
            out.append(f"example import {name} arity/return "
                       f"{imports[name]} != host {want}")

    # #[no_mangle] is what makes the export exist in the wasm
    # module; name-only matching stayed green without it.
    export_list = re.findall(
        r'#\[no_mangle\]\s*pub extern "C" fn (command_[a-z_]+)\(\)'
        r"\s*(?:-> i32)?\s*\{", lib)
    exports = set(export_list)
    bare = set(re.findall(r'pub extern "C" fn (command_[a-z_]+)\(', lib))
    if bare != exports or len(export_list) != len(exports):
        out.append("command exports missing #[no_mangle] or "
                   f"duplicated: {sorted(bare - exports)}")
    commands = manifest.get("command", {})
    if not commands:
        out.append("plugin.toml declares no commands")
    for cid, cmd in commands.items():
        export = "command_" + cid.replace("-", "_").replace(".", "_")
        if export not in exports:
            out.append(f"command {cid!r} has no {export} export in lib.rs")
        if set(cmd) - {"title", "shortcut", "requires"}:
            out.append(f"command {cid!r} unknown keys "
                       f"{sorted(set(cmd) - {'title', 'shortcut', 'requires'})}")
        if not str(cmd.get("title", "")).strip():
            out.append(f"command {cid!r} missing title")
        requires = set(cmd.get("requires", []))
        if requires - caps:
            out.append(f"command {cid!r} requires unknown caps {sorted(requires - caps)}")
        if not requires <= perms:
            out.append(
                f"command {cid!r} requires {sorted(requires - perms)} "
                "not requested in plugin.permissions (host refuses to load)"
            )
    declared = {"command_" + c.replace("-", "_").replace(".", "_") for c in commands}
    if exports - declared:
        out.append(f"lib.rs exports undeclared commands: {sorted(exports - declared)}")

    readme = read_text_bounded((ex / "README.md"))
    entry = plugin.get("entry", "")
    if entry and f"-o {entry}" not in readme:
        out.append(f"README build command does not produce entry {entry!r}")
    if "docs/PLUGINS.md" not in readme:
        out.append("README does not point at docs/PLUGINS.md")

    doc = read_text_bounded((root / "docs/PLUGINS.md"))
    rows = re.findall(r"^\| `([a-z_]+)\(([^)]*)\)( -> i32)?` \| ([^|]+) \|",
                      doc, re.M)
    documented = {r[0] for r in rows}
    if documented != host or len(rows) != len(documented):
        out.append(
            "docs/PLUGINS.md host table != host imports: "
            f"undocumented={sorted(host - documented)} "
            f"documented-but-absent={sorted(documented - host)}"
        )
    for name, params, ret, cap_cell in rows:
        if name not in abi:
            continue
        arity = 0 if not params.strip() else params.count(",") + 1
        want_arity, want_ret, variant = abi[name]
        if (arity, bool(ret)) != (want_arity, want_ret):
            out.append(f"docs/PLUGINS.md {name} arity/return "
                       f"{(arity, bool(ret))} != host {(want_arity, want_ret)}")
        want_cap = as_str.get(variant) if variant else None
        cell = cap_cell.strip().strip("`")
        if (cell if cell != "—" else None) != want_cap:
            out.append(f"docs/PLUGINS.md {name} capability {cell!r} "
                       f"!= host check {want_cap!r}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    if sum(a == "--root" or a.startswith("--root=") for a in sys.argv[1:]) > 1:
        ap.error("--root given more than once")
    args = ap.parse_args()
    root = Path(args.root)
    bad = problems(root)
    for p in bad:
        print(f"check-examples: {p}", file=sys.stderr)
    if bad:
        return 1
    print(
        f"check-examples: OK ({len(host_imports(root))} host imports, "
        f"{len(capabilities(root))} capabilities, example in lockstep)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        raise SystemExit(1)
