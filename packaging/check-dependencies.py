#!/usr/bin/env python3
"""Local ADR 0002 dependency-allowlist parity check.

The named-crate allowlists live inside .github/workflows/ci.yml
(shipped tree + quarantined rustls prototype), so until now a
crate added/bumped/removed without the allowlist + audit-doc
update in the same commit surfaced only in CI. This pins, locally
and offline:

- each ci.yml ``allow = {...}`` block is set-equal to the external
  (registry-sourced) packages of its lockfile (Cargo.lock, then
  crates/tls-rustls/Cargo.lock), with no duplicate entries; every
  sourced package is the crates.io registry exactly once per
  name+version (a git copy of an audited crate must not collapse
  into its allowlist entry);
- the ci.yml ``allow`` name is never mutated after its literal
  block (allow.add/update/|= would widen the effective CI
  allowlist past the set this checker compares);
- docs/DEPENDENCY_AUDIT.md headline counts match the shipped
  lockfile (external crates, packages total, workspace crates)
  and the prototype lockfile (external crates).

Honest limit: parity only. Whether a crate *should* be allowed
(pure Rust, audited, justified) stays ADR 0002 review, and
advisory status stays with CI `cargo audit`.
"""
import os
import stat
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

LOCKS = ("Cargo.lock", "crates/tls-rustls/Cargo.lock")


def lock_sets(root, rel):
    path = root / rel
    if not path.is_file():
        return None, [f"{rel}: missing"]
    try:
        lock = tomllib.loads(read_text_bounded(path))
        packages = lock["package"]
    except Exception as exc:  # malformed lockfile is a problem, not a crash
        return None, [f"{rel}: unparseable ({exc})"]
    # Lock format version and non-emptiness are part of the
    # pin: version=999 or package=[] with matching zeroed
    # allowlists/audit counts reported parity on nothing.
    if lock.get("version") not in (3, 4):
        return None, [f"{rel}: lockfile version "
                      f"{lock.get('version')!r} is not 3 or 4"]
    if isinstance(packages, list) and not packages:
        return None, [f"{rel}: no [[package]] entries "
                      "(empty lockfile cannot be in parity)"]
    # Type confusion here (package = 123, name = ["x"]) used to
    # crash outside the try; a duplicated [[package]] entry
    # silently inflated the total/workspace counts the audit
    # doc is pinned against.
    if not isinstance(packages, list) or not all(
            isinstance(p, dict)
            and isinstance(p.get("name"), str)
            and isinstance(p.get("version"), str)
            # A list/dict source is unhashable and crashed the
            # duplicate scan below with a TypeError traceback.
            and isinstance(p.get("source", ""), str)
            for p in packages):
        return None, [f"{rel}: [[package]] entries must be tables "
                      "with string name/version/source"]
    seen = [(p["name"], p["version"], p.get("source"))
            for p in packages]
    if len(seen) != len(set(seen)):
        return None, [f"{rel}: duplicate [[package]] entries"]
    # The allowlist and audit counts key on (name, version)
    # only, so the same name+version sourced twice (registry +
    # git) collapsed into one audited entry and the git copy
    # rode in unaudited; a lone git/path-registry source was
    # likewise invisible. Every sourced package must be the
    # one crates.io registry the ADR 0002 audit covers, once.
    sourced = [(p["name"], p["version"]) for p in packages
               if "source" in p]
    if len(sourced) != len(set(sourced)):
        return None, [f"{rel}: same name+version sourced more "
                      "than once (allowlist cannot tell them apart)"]
    for p in packages:
        if "source" in p and p["source"] != \
                "registry+https://github.com/rust-lang/crates.io-index":
            return None, [f"{rel}: {p['name']} {p['version']} "
                          f"sourced from {p['source']!r}, not the "
                          "crates.io registry ADR 0002 audits"]
        # Integrity pin: a zeroed/deleted checksum left the
        # allowlist green while cargo's content check was
        # stripped from the lockfile.
        if "source" in p and not re.fullmatch(
                r"(?!0{64})[0-9a-f]{64}",
                p.get("checksum") if isinstance(
                    p.get("checksum"), str) else ""):
            return None, [f"{rel}: {p['name']} {p['version']} "
                          "has no valid registry checksum"]
    external = {(p["name"], p["version"]) for p in packages if "source" in p}
    return (len(packages), len(packages) - len(external), external), []


_ALLOW_ENTRY = re.compile(
    r"\(\s*(['\"])([A-Za-z0-9._+-]+)\1\s*,"
    r"\s*(['\"])([A-Za-z0-9._+-]+)\3\s*\)")


def allow_blocks(root):
    ci = root / ".github/workflows/ci.yml"
    if not ci.is_file():
        return [], [".github/workflows/ci.yml: missing"]
    text = read_text_bounded(ci)
    blocks = re.findall(r"allow = \{(.*?)\n\s*\}", text, re.S)
    parsed, problems = [], []
    for block in blocks:
        # The CI consumer is Python: a commented-out entry is
        # not in its set, and a junk token is a syntax error
        # there. Word-searching the block counted the comment
        # as allowlisted and ignored the junk, reporting parity
        # CI would reject. Strip comments (entry names/versions
        # carry no '#'), then require entries + commas only.
        code = "\n".join(line.split("#", 1)[0]
                          for line in block.splitlines())
        entries = [(m.group(2), m.group(4))
                   for m in _ALLOW_ENTRY.finditer(code)]
        residue = _ALLOW_ENTRY.sub("", code)
        if residue.strip(" \t\r\n,"):
            problems.append(
                "ci.yml allow block is malformed (only "
                "('name', 'version') entries and commas allowed; "
                f"found {residue.strip()[:80]!r})")
        parsed.append(entries)
    # Effective-allowlist pin: every remaining `allow` token must
    # be one of the two set-difference reads. allow.add(("evil",..))
    # after a block widened CI's allowlist while the literal block
    # this checker compares stayed in parity.
    residue = re.sub(r"allow = \{.*?\n\s*\}", "", text, flags=re.S)
    residue = residue.replace("found - allow", "").replace("allow - found", "")
    stray = re.findall(r"\ballow\b[^\n]*", residue)
    if stray:
        problems.append(
            "ci.yml mutates/reassigns the allow allowlist outside "
            f"its literal blocks: {stray[0].strip()[:80]!r}")
    return parsed, problems


def audit_counts(root):
    doc = root / "docs/DEPENDENCY_AUDIT.md"
    if not doc.is_file():
        return None, ["docs/DEPENDENCY_AUDIT.md: missing"]
    text = read_text_bounded(doc)
    shipped_all = re.findall(
        r"\*\*(\d{1,9}) external crates\*\* in `Cargo\.lock` "
        r"\((\d{1,9}) packages total, (\d{1,9})\s+workspace crates\)", text)
    proto_all = re.findall(
        r"Prototype lockfile: (\d{1,9}) external crates", text)
    # Exactly one headline each: a correct quoted example above
    # a wrong real headline (or vice versa) must not let the
    # first match mask the drift.
    if len(shipped_all) > 1 or len(proto_all) > 1:
        return None, ["docs/DEPENDENCY_AUDIT.md: duplicated headline "
                      "counts (expected one shipped + one prototype)"]
    shipped = shipped_all[0] if shipped_all else None
    proto = proto_all[0] if proto_all else None
    if not shipped or not proto:
        return None, ["docs/DEPENDENCY_AUDIT.md: headline counts not found "
                      "(external/total/workspace + prototype)"]
    return (tuple(int(n) for n in shipped), int(proto)), []


def problems(root):
    out = []
    locks = []
    for rel in LOCKS:
        data, errs = lock_sets(root, rel)
        locks.append(data)
        out += errs
    blocks, errs = allow_blocks(root)
    out += errs
    if len(blocks) != len(LOCKS):
        out.append(f"ci.yml: expected {len(LOCKS)} allow blocks "
                   f"(shipped + prototype), found {len(blocks)}")
    for rel, data, block in zip(LOCKS, locks, blocks):
        if data is None:
            continue
        external = data[2]
        if len(block) != len(set(block)):
            out.append(f"ci.yml allowlist for {rel}: duplicate entries")
        for name, version in sorted(external - set(block)):
            out.append(f"{rel}: {name} {version} not in ci.yml allowlist "
                       f"(ADR 0002: name it + justify in DEPENDENCY_AUDIT.md)")
        for name, version in sorted(set(block) - external):
            out.append(f"ci.yml allowlist: stale {name} {version} "
                       f"(not in {rel})")
    counts, errs = audit_counts(root)
    out += errs
    if counts and all(locks):
        (ext, total, workspace), proto = counts
        actual = (len(locks[0][2]), locks[0][0], locks[0][1])
        if (ext, total, workspace) != actual:
            out.append(f"docs/DEPENDENCY_AUDIT.md: shipped counts "
                       f"{ext} external/{total} total/{workspace} workspace "
                       f"!= Cargo.lock {actual[0]}/{actual[1]}/{actual[2]}")
        if proto != len(locks[1][2]):
            out.append(f"docs/DEPENDENCY_AUDIT.md: prototype {proto} external "
                       f"!= crates/tls-rustls/Cargo.lock {len(locks[1][2])}")
    return out


def main(argv):
    root = Path(__file__).resolve().parent.parent
    if (argv[:1] == ["--root"] and len(argv) == 2 and argv[1]
            and not argv[1].startswith("-")):
        root = Path(argv[1])
    elif argv:
        print("usage: check-dependencies.py [--root DIR]", file=sys.stderr)
        return 2
    found = problems(root)
    for problem in found:
        print(f"check-dependencies: {problem}")
    if found:
        return 1
    shipped, _ = lock_sets(root, LOCKS[0])
    proto, _ = lock_sets(root, LOCKS[1])
    print(f"check-dependencies: OK ({len(shipped[2])} shipped external, "
          f"{len(proto[2])} prototype external, allowlists + audit counts "
          f"in parity)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
