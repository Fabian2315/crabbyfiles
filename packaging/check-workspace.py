#!/usr/bin/env python3
"""Pin workspace metadata so a version bump or new crate cannot
silently desync the shipped workspace.

Checked, against the root Cargo.toml as source of truth:
- members are unique, exist, and none is also excluded;
  excluded paths exist (quarantines stay deliberate);
- every directory under crates/ is accounted for: a member or
  an excluded quarantine, never neither (a new crate that was
  never added to the workspace would otherwise build nowhere
  while still counting toward the public crate count);
- every member package (and the excluded crates/ quarantine)
  carries the same version as crates/app, license MIT, and
  edition 2021 -- the uniformity every packaging surface
  (AUR/nix/macOS/winget/MSIX) assumes when it reads the app
  version and stamps it on the whole suite;
- package names are unique across members;
- no dependency (member, workspace, patch/replace) names an
  alternate `registry =` -- ADR 0002 audits crates.io only, and a
  registry dep is neither git nor path so it rode past both pins;
  dependency tables that are not tables are drift, not skipped;
- every internal path dependency (dependencies,
  dev-dependencies, build-dependencies, target tables, plus
  root [workspace.dependencies] and [patch.*]/[replace]
  redirections) resolves to a workspace member whose package
  name matches the dependency key (or its `package` rename),
  so a renamed crate cannot leave dependents pointing at the
  wrong package; member/excluded paths traverse no symlink.

Static only: this does not build anything; cargo itself remains
the authority on whether the workspace compiles. External
dependencies are pinned by the ADR 0002 allowlist in ci.yml,
not here.

Read-only. Exit 1 with one line per drift, 2 on bad usage.
"""
import os
import stat
import pathlib
import sys
import tomllib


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

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_LICENSE = "MIT"
EXPECTED_EDITION = "2021"


def load_toml(path, problems):
    # Bounded regular-file read like every other checker: a
    # fifo Cargo.toml hung this checker on open, and an
    # oversized one loaded whole, because load_toml bypassed
    # read_text_bounded with a plain path open.
    try:
        data = tomllib.loads(read_text_bounded(path))
    except FileNotFoundError:
        problems.append(f"{path} is missing")
        return None
    except (OSError, UnicodeDecodeError, RecursionError,
            tomllib.TOMLDecodeError) as exc:
        problems.append(f"{path} does not parse: {exc}")
        return None
    if not isinstance(data, dict):
        problems.append(f"{path} is not a TOML table")
        return None
    return data


def dep_tables(manifest, owner, problems):
    """Yield (table_name, deps_dict) for every dependency table.

    A non-table dependencies/target value was silently skipped,
    so dependencies = "evil" (cargo rejects it) stayed green."""
    for name in ("dependencies", "dev-dependencies",
                 "build-dependencies"):
        deps = manifest.get(name)
        if deps is None:
            continue
        if isinstance(deps, dict):
            yield name, deps
        else:
            problems.append(f"{owner} [{name}] is not a table")
    target = manifest.get("target")
    if target is not None and not isinstance(target, dict):
        problems.append(f"{owner} [target] is not a table")
        return
    if isinstance(target, dict):
        for cfg, tables in target.items():
            if not isinstance(tables, dict):
                problems.append(f"{owner} [target.{cfg}] is not a table")
                continue
            for name in ("dependencies", "dev-dependencies",
                         "build-dependencies"):
                deps = tables.get(name)
                if deps is None:
                    continue
                if isinstance(deps, dict):
                    yield f"target.{cfg}.{name}", deps
                else:
                    problems.append(
                        f"{owner} [target.{cfg}.{name}] is not a table")


def check(root):
    problems = []
    workspace = load_toml(root / "Cargo.toml", problems)
    if workspace is None:
        return problems
    ws = workspace.get("workspace", {})
    if not isinstance(ws, dict):
        problems.append("root Cargo.toml [workspace] is not a table")
        return problems
    # A root [package] is an implicit workspace member this
    # checker never inspected (uniformity, name, path deps).
    if "package" in workspace:
        problems.append(
            "root Cargo.toml declares [package] (implicit "
            "member); the workspace root must stay virtual")
    members = ws.get("members", [])
    exclude = ws.get("exclude", [])
    # TOML type confusion (members = "crates/app", members =
    # [123]) iterated characters / crashed on .startswith
    # instead of listing the drift.
    for label, value in (("members", members), ("exclude", exclude)):
        if not isinstance(value, list) or not all(
                isinstance(v, str) and v for v in value):
            problems.append(
                f"workspace {label} must be a list of paths")
            return problems
        # Plain relative paths only: an absolute or ../ member
        # loaded a manifest outside the repo and checked that
        # tree instead of this one; aliases (crates/app/../app)
        # double-counted one crate under two spellings.
        for v in value:
            parts = v.split("/")
            if v.startswith(("/", "\\")) or "\\" in v or \
                    any(p in ("", ".", "..") for p in parts) or \
                    any(c in v for c in "*?["):
                problems.append(
                    f"workspace {label} entry {v!r} is not a "
                    "plain repo-relative path")
        if problems:
            return problems
    if len(set(exclude)) != len(exclude):
        problems.append("workspace exclude contains duplicates")
    if not members:
        problems.append("root Cargo.toml lists no workspace members")
        return problems
    if len(set(members)) != len(members):
        problems.append("workspace members contain duplicates")
    # default-members silently shrinks the default build.
    default_members = ws.get("default-members")
    if default_members is not None and (
            not isinstance(default_members, list)
            or set(default_members) != set(members)
            or len(default_members) != len(members)):
        problems.append(
            "workspace default-members must list every member "
            "exactly (a subset silently shrinks the build)")
    for rel in members:
        if rel in exclude:
            problems.append(f"{rel} is both a member and excluded")
    for rel in exclude:
        if not (root / rel).is_dir():
            problems.append(f"excluded path {rel} does not exist")
    # A plain relative spelling can still escape through a
    # symlink: crates/evil -> /elsewhere passed uniformity
    # from the external manifest while git tracks only the
    # link. No component of a member/excluded path (or its
    # manifest) may be a symlink.
    for rel in list(members) + list(exclude):
        probe = root
        for part in rel.split("/"):
            probe = probe / part
            if probe.is_symlink():
                problems.append(
                    f"{rel} traverses a symlink at {part!r}; "
                    "members must be real directories in the repo")
                break
        else:
            if (root / rel / "Cargo.toml").is_symlink():
                problems.append(
                    f"{rel}/Cargo.toml is a symlink; members "
                    "must carry a real manifest in the repo")

    crates_dir = root / "crates"
    on_disk = ({f"crates/{p.name}" for p in crates_dir.iterdir()
                if p.is_dir()} if crates_dir.is_dir() else set())
    accounted = {m for m in members if m.startswith("crates/")}
    accounted |= {e for e in exclude if e.startswith("crates/")}
    for rel in sorted(on_disk - accounted):
        problems.append(
            f"{rel} is neither a workspace member nor excluded")
    for rel in sorted(accounted - on_disk):
        problems.append(f"{rel} is listed but not on disk")

    manifests = {}
    for rel in members:
        manifest = load_toml(root / rel / "Cargo.toml", problems)
        if manifest is not None:
            manifests[rel] = manifest

    app_pkg = manifests.get("crates/app", {}).get("package", {})
    app = app_pkg if isinstance(app_pkg, dict) else {}
    app_version = app.get("version")
    if not isinstance(app_version, str) or not app_version:
        # A non-string version (123) compared equal across every
        # member and passed uniformity packaging cannot stamp.
        problems.append("crates/app has no string package version")
        return problems

    names = {}
    # Members plus the excluded crates/ quarantine share the
    # version/license/edition uniformity packaging assumes.
    uniform = list(members) + [e for e in exclude
                               if e.startswith("crates/")]
    for rel in uniform:
        manifest = manifests.get(rel)
        if manifest is None:
            manifest = load_toml(root / rel / "Cargo.toml", problems)
            if manifest is None:
                continue
            manifests[rel] = manifest
        pkg = manifest.get("package", {})
        if not isinstance(pkg, dict):
            problems.append(f"{rel} [package] is not a table")
            continue
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            # name = ["x"] is unhashable and crashed the
            # duplicate-name dict with a TypeError traceback.
            problems.append(f"{rel} has no string package name")
        elif rel in members:
            if name in names:
                problems.append(
                    f"package name {name} used by both "
                    f"{names[name]} and {rel}")
            names[name] = rel
        if pkg.get("version") != app_version:
            problems.append(
                f"{rel} version {pkg.get('version')!r} != "
                f"crates/app version {app_version!r}")
        if pkg.get("license") != EXPECTED_LICENSE:
            problems.append(
                f"{rel} license {pkg.get('license')!r} != "
                f"{EXPECTED_LICENSE!r}")
        if pkg.get("edition") != EXPECTED_EDITION:
            problems.append(
                f"{rel} edition {pkg.get('edition')!r} != "
                f"{EXPECTED_EDITION!r}")

    member_set = set(members)

    def check_path_dep(owner, table, dep_name, spec, base):
        if not isinstance(spec["path"], str) or not isinstance(
                spec.get("package", dep_name), str):
            problems.append(
                f"{owner} {table}.{dep_name} path/package "
                "must be strings")
            return
        try:
            target = (base / spec["path"]).resolve()
            target_rel = target.relative_to(
                root.resolve()).as_posix()
        except (ValueError, RuntimeError):
            problems.append(
                f"{owner} {table}.{dep_name} path "
                f"{spec['path']} escapes the repo")
            return
        if target_rel not in member_set:
            problems.append(
                f"{owner} {table}.{dep_name} path "
                f"{spec['path']} resolves to {target_rel}, "
                f"not a workspace member")
            return
        target_pkg = manifests.get(target_rel, {}).get(
            "package", {})
        if not isinstance(target_pkg, dict):
            target_pkg = {}
        expected = spec.get("package", dep_name)
        if target_pkg.get("name") != expected:
            problems.append(
                f"{owner} {table}.{dep_name} expects package "
                f"{expected}, {target_rel} is "
                f"{target_pkg.get('name')!r}")

    # Root-level redirections were never walked: a member's
    # foo.workspace=true inherits [workspace.dependencies],
    # and [patch.*]/[replace] substitute whole crates, so a
    # path there escaped the member/name pin entirely.
    ws_deps = ws.get("dependencies", {})
    if not isinstance(ws_deps, dict):
        problems.append(
            "root [workspace.dependencies] is not a table")
        ws_deps = {}
    root_tables = [("workspace.dependencies", ws_deps)]
    for section in ("patch", "replace"):
        tables = workspace.get(section, {})
        if section == "replace":
            tables = {"": tables} if tables else {}
        if not isinstance(tables, dict):
            problems.append(f"root [{section}] is not a table")
            continue
        for registry, deps in tables.items():
            if not isinstance(deps, dict):
                problems.append(
                    f"root [{section}.{registry}] is not a table")
                continue
            label = f"{section}.{registry}" if registry else section
            root_tables.append((label, deps))
    for table, deps in root_tables:
        for dep_name, spec in deps.items():
            if isinstance(spec, dict) and "registry" in spec:
                problems.append(
                    f"root Cargo.toml {table}.{dep_name} uses "
                    f"alternate registry {spec['registry']!r} "
                    "(ADR 0002 audits crates.io only)")
            if isinstance(spec, dict) and "git" in spec:
                # A git redirection substitutes unaudited code
                # for a registry crate; ADR 0002 allows only
                # the pinned registry + member path deps.
                problems.append(
                    f"root Cargo.toml {table}.{dep_name} is a "
                    "git dependency (unaudited source)")
            if isinstance(spec, dict) and "path" in spec:
                # [replace] keys are "name:version".
                name = dep_name.split(":", 1)[0] \
                    if table == "replace" else dep_name
                check_path_dep("root Cargo.toml", table,
                               name, spec, root)

    for rel in members:
        manifest = manifests.get(rel)
        if manifest is None:
            continue
        for table, deps in dep_tables(manifest, rel, problems):
            for dep_name, spec in deps.items():
                if not isinstance(spec, dict):
                    continue
                if "registry" in spec:
                    problems.append(
                        f"{rel} {table}.{dep_name} uses alternate "
                        f"registry {spec['registry']!r} "
                        "(ADR 0002 audits crates.io only)")
                if "git" in spec:
                    problems.append(
                        f"{rel} {table}.{dep_name} is a git "
                        "dependency (unaudited source)")
                if spec.get("workspace") is True \
                        and dep_name not in ws_deps:
                    problems.append(
                        f"{rel} {table}.{dep_name} inherits "
                        "workspace.dependencies, which has no "
                        f"{dep_name} entry")
                if "path" in spec:
                    check_path_dep(rel, table, dep_name, spec,
                                   root / rel)
    return problems


def main(argv):
    root = ROOT
    seen_root = False
    args = list(argv)
    while args:
        arg = args.pop(0)
        if (arg == "--root" and args and args[0]
                and not args[0].startswith("-")
                and not seen_root):
            root = pathlib.Path(args.pop(0))
            seen_root = True
        else:
            print(f"usage: check-workspace.py [--root DIR]",
                  file=sys.stderr)
            return 2
    problems = check(root)
    for problem in problems:
        print(f"workspace drift: {problem}")
    if problems:
        return 1
    ws = tomllib.loads(read_text_bounded((root / "Cargo.toml")))["workspace"]
    print(f"check-workspace: OK ({len(ws['members'])} members, "
          f"{len(ws.get('exclude', []))} excluded, uniform "
          f"version/license/edition, path deps resolve)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
