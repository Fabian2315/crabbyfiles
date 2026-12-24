#!/usr/bin/env python3
"""Drift-check public release facts against source truth.

Guards the counts that silently stale between releases:
- README agent-catalog "N typed actions" vs the host-side
  catalog size asserted in crates/crabby-agent/tests/bus.rs.
- Draft release notes suite-catalog row claim vs
  packaging/suite-apps.tsv data rows.
- README exact screenshot count vs PNGs on disk under
  screenshots/ and the gallery header in screenshots/README.md,
  plus gallery index completeness: <img src> refs == disk
  exactly (no unindexed, dangling, or duplicate shots) and
  every gallery TOC count == that directory's PNG count.
- README "**N crates**" vs crate directories under crates/.
- Pre-release version claims (README, CHANGELOG header,
  RELEASE_CHECKLIST snapshot heading) vs crates/app version,
  and the checklist snapshot's screenshot/catalog/crate/suite
  counts vs source, so the snapshot cannot silently stale.
- ARCHITECTURE current-status counts (crates, screenshots,
  typed actions) and the draft-notes re-measure line (PNGs,
  catalog, suite rows, crates) vs the same source truth, and
  EVERY gallery header claim (the gallery carries stacked
  historical header paragraphs; pinning only the first let a
  later paragraph stale silently).
- Draft notes must stay labelled DRAFT / not published while
  no v0.2.0 tag claim is made (publishing is Roshan-gated;
  this checker never publishes anything).
- Every repo path backticked in the public docs (README,
  PACKAGING, DISTRO, CONTRIBUTING, RELEASE_CHECKLIST) exists,
  and every relative markdown link in them resolves, so a
  renamed script/doc cannot leave public docs pointing at
  nothing.
- GitHub templates (.github/ISSUE_TEMPLATE, PR template)
  point at the current crabbyfiles/crabbyfiles owner, their
  contact-link/doc targets exist, and issue-form field ids
  are unique (a stale pre-transfer owner link shipped once).
- GitHub repo URLs in the public docs (README badge/clone/
  releases links, CONTRIBUTING, SECURITY, CONTRIBUTORS, …)
  use the current owner, blob/tree main targets exist, and
  actions/workflows/<name> badge/link targets are real
  workflow files.
- Every relative markdown link in the root public docs and
  docs/*.md resolves, and every #anchor matches a heading in
  the target doc (fenced draft snippets exempt), so a renamed
  doc or reworded heading cannot silently break cross-links.
- LICENSE stays the full MIT text (grant, as-is, liability
  clauses) matching every crate's license field and the
  README/CONTRIBUTING license + copyright claims, and
  SECURITY.md keeps its private reporting route, scope, and
  no-telemetry claim.
- Exactly one screenshot-count claim per secondary site
  (README organized line, ARCHITECTURE bold claim, checklist
  snapshot, draft re-measure): a union-merge stacked pair
  fails even when one of the pair matches disk. Duplicate
  adjacent long lines in those docs (the same merge artifact
  class) and a second current claim stacked into the gallery
  header paragraph fail too.
- ARCHITECTURE action counts in every form ("(N actions",
  "Registry N actions", typed actions), standalone-app count
  (apps/*/app.toml minus the core Files app), and direct /
  external dependency counts derived from the workspace
  manifests and Cargo.lock.
- README Settings page counts vs settings_core.rs, core-app
  count vs apps/*/app.toml, every crate count (total vs
  workspace framing), and exact (never floor "N+") screenshot
  claims.
- Download/verify presence: README Download, USER_GUIDE
  Install, and draft Downloads each name SHA256SUMS.txt, a
  verify command, the unsigned warning, and the three
  platform zip assets; PACKAGING carries the SHA256SUMS
  verify instruction and the suite group breakdown matching
  suite-apps.tsv; USER_GUIDE/PACKAGING version claims match
  the crate version with the unsigned warning present.
- False-green hardening: EVERY stacked claim is checked
  (not just the first match), source asserts/version/license
  must be unique and in their real section, suite-apps.tsv
  rows must be well-formed, referenced paths/links must stay
  inside the repo, checked files/screenshots must be regular
  non-symlink files, and substring lookalikes (asset.zip.bak,
  "not unsigned") do not satisfy download pins.

Round-26 depth: claims are read as rendered (HTML comments
stripped), screenshots must be valid PNGs (signature/IHDR/
IEND, not just *.png names), titled/angle/unquoted links
resolve, [dependencies.<name>] table-form deps count, and
source asserts inside strings/block comments do not count.
--root DIR runs the same check against a fixture tree for
packaging/test-checker-mutations.py.

Read-only. Exit 1 with one line per drift.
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
    # O_NOFOLLOW: a symlinked README/manifest pointing at a
    # hand-tuned file outside the repo must not launder claims.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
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


def read_md_bounded(path):
    """Markdown as rendered: HTML comments are not visible
    claims. A correct count parked in <!-- ... --> while the
    visible text went stale (or vanished) used to satisfy
    every claim pin that searched the raw file."""
    return re.sub(r"<!--.*?-->", "",
                  read_text_bounded(path), flags=re.S)


def read_bytes_bounded(path):
    return _read_bounded(path, MAX_READ_BYTES)


def read_head_bounded(path, count):
    return _read_bounded(path, count, head=True)

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _assert_values(text, pattern):
    """Distinct values of a source assert, ignoring matches
    commented out on their line (a commented stale assert
    before the real one used to win the first-match search),
    inside /* */ block comments, or inside string literals
    (an assert quoted in a string was laundered as the
    source-truth count after the real assert was removed)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r'r#".*?"#', '""', text, flags=re.S)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    values = set()
    for m in re.finditer(pattern, text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        if "//" in text[line_start:m.start()]:
            continue
        values.add(_num(m.group(1)))
    return values


def catalog_size(root):
    bus = read_text_bounded((root / "crates/crabby-agent/tests/bus.rs"))
    values = _assert_values(
        bus, r"assert_eq!\(reg\.descriptors\(\)\.len\(\), (\d+)\)")
    # Contradictory asserts are not a source truth to pin to.
    return values.pop() if len(values) == 1 else None


def _suite_data_rows(root):
    """Validated suite-apps.tsv data rows. A short/duplicate/
    whitespace row used to count toward the row total and then
    crash suite_group_counts with an IndexError traceback;
    malformed input is now a clean OSError (exit 1)."""
    lines = read_text_bounded(
        root / "packaging/suite-apps.tsv").splitlines()
    rows = []
    header = None
    seen_ids = set()
    for line in lines:
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if header is None:
            header = fields
            if len(fields) < 4 or fields[0] != "id" \
                    or fields[3] != "group":
                raise OSError(
                    "packaging/suite-apps.tsv header is not "
                    "id/.../group columns")
            continue
        if len(fields) != len(header):
            raise OSError(
                f"packaging/suite-apps.tsv row {fields[0]!r} has "
                f"{len(fields)} fields, header has {len(header)}")
        if not fields[0] or fields[0] != fields[0].strip() \
                or not fields[3] or fields[3] != fields[3].strip():
            raise OSError(
                "packaging/suite-apps.tsv row has a blank or "
                f"whitespace-padded id/group: {line[:60]!r}")
        if fields[0] in seen_ids:
            raise OSError(
                f"packaging/suite-apps.tsv duplicate id {fields[0]!r}")
        seen_ids.add(fields[0])
        rows.append(fields)
    if header is None:
        raise OSError("packaging/suite-apps.tsv has no header row")
    return rows


def suite_rows(root):
    return len(_suite_data_rows(root))


MAX_SCREENSHOTS = 50000
MAX_CRATES = 10000


# 1x1 PNG for self-test fixtures (valid signature/IHDR/IEND).
_MINIMAL_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108020000"
    "00907753de0000000c49444154789c6360000000020001e221bc3300"
    "00000049454e44ae426082")


def _check_png(path):
    """Signature + IHDR + IEND, head/tail only. An empty or
    truncated .png counted as a screenshot and satisfied the
    gallery index while rendering as a broken image."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
    try:
        size = os.fstat(fd).st_size
        head = os.read(fd, 33)
        if size < 45 or len(head) < 33 \
                or head[:8] != b"\x89PNG\r\n\x1a\n" \
                or head[12:16] != b"IHDR" \
                or int.from_bytes(head[16:20], "big") == 0 \
                or int.from_bytes(head[20:24], "big") == 0:
            raise OSError(
                f"screenshots/{path.name} is not a valid PNG "
                "(signature/IHDR)")
        os.lseek(fd, -12, os.SEEK_END)
        if os.read(fd, 12)[4:8] != b"IEND":
            raise OSError(
                f"screenshots/{path.name} is a truncated PNG "
                "(no IEND)")
    finally:
        os.close(fd)


def _screenshot_paths(root):
    """PNG paths under screenshots/, capped: an unbounded rglob
    over a planted tree of millions of entries hung the checker
    and built an unbounded dict before any claim was compared."""
    paths = []
    # Case-insensitive extension: a .PNG shot used to be
    # invisible to the count and the gallery index alike.
    for path in (root / "screenshots").rglob("*.[pP][nN][gG]"):
        if not stat.S_ISREG(path.lstat().st_mode):
            raise OSError(
                f"screenshots/{path.name} is not a regular file "
                "(symlink/fifo/directory named *.png does not "
                "count as a screenshot)")
        _check_png(path)
        paths.append(path)
        if len(paths) > MAX_SCREENSHOTS:
            raise OSError(
                f"screenshots/ has more than {MAX_SCREENSHOTS} "
                "PNGs; refusing an unbounded gallery scan")
    return paths


def screenshot_count(root):
    return len(_screenshot_paths(root))


def gallery_index_problems(root, gallery):
    """Gallery index completeness: every PNG on disk is indexed
    exactly once (<img src> refs == disk, no duplicates, no
    dangling refs) and each TOC entry's shot count equals the
    PNG count in that directory. A screenshot landing unindexed
    (or a TOC count left stale by a trio add) fails here instead
    of only drifting the header total."""
    problems = []
    base = root / "screenshots"
    disk = {}
    for p in _screenshot_paths(root):
        rel = p.relative_to(base).as_posix()
        disk[rel] = disk.get(rel, 0) + 1
    refs = re.findall(
        r"""<img src=["']([^"']+\.[pP][nN][gG])["']""", gallery)
    refs += re.findall(r"!\[[^\]]*\]\(([^)\s]+\.[pP][nN][gG])\)",
                       gallery)
    seen = {}
    for ref in refs:
        seen[ref] = seen.get(ref, 0) + 1
    for ref in sorted(disk):
        if ref not in seen:
            problems.append(f"gallery does not index screenshots/{ref}")
    for ref in sorted(seen):
        if ref not in disk:
            problems.append(f"gallery indexes missing screenshots/{ref}")
        elif seen[ref] > 1:
            problems.append(
                f"gallery indexes screenshots/{ref} {seen[ref]} times")
    per_dir = {}
    for rel in disk:
        parent = rel.rpartition("/")[0] or "."
        per_dir[parent] = per_dir.get(parent, 0) + 1
    toc = {}
    for name, n in re.findall(
            r"^- \[([^\]]+)\]\(#[^)]+\) — (\d+) shots\.", gallery, re.M):
        if name in toc:
            # A stacked duplicate TOC entry used to overwrite
            # the stale count with the correct one silently.
            problems.append(
                f"gallery TOC lists screenshots/{name} twice")
            continue
        toc[name] = _num(n)
    for name in sorted(set(toc) | set(per_dir)):
        if toc.get(name) != per_dir.get(name):
            problems.append(
                f"gallery TOC claims {toc.get(name)} shots for "
                f"screenshots/{name}, disk has {per_dir.get(name)}")
    return problems


def crate_count(root):
    # A crate is a non-symlink directory carrying a manifest;
    # an empty or symlinked directory used to inflate the
    # count (and escape the per-crate license pin).
    entries = dirs = 0
    for p in (root / "crates").iterdir():
        entries += 1
        if entries > MAX_CRATES:
            raise OSError(
                f"crates/ has more than {MAX_CRATES} entries; "
                "refusing an unbounded scan")
        if p.is_dir() and not p.is_symlink() \
                and (p / "Cargo.toml").is_file() \
                and not (p / "Cargo.toml").is_symlink():
            dirs += 1
    return dirs


def check(root):
    problems = []
    size = catalog_size(root)
    if size is None:
        problems.append(
            "catalog size assert missing or contradictory in bus.rs")
    else:
        readme = read_md_bounded((root / "README.md"))
        claims = [_num(n) for n in re.findall(r"\*\*([0-9,]+) typed actions\*\*", readme)]
        if not claims:
            problems.append("README makes no typed-actions claim")
        for n in claims:
            if n != size:
                problems.append(f"README claims {n} typed actions, source catalog is {size}")
    readme = read_md_bounded((root / "README.md"))
    shots = screenshot_count(root)
    claims = [_num(n) for n in re.findall(
        r"([0-9,]+) screenshots organized", readme)]
    problems.extend(_exactly_one(
        "README screenshots-organized", claims, shots, "screenshots"))
    gallery = read_md_bounded((root / "screenshots/README.md"))
    problems.extend(gallery_header_problems(gallery, shots))
    problems.extend(gallery_first_paragraph_problems(gallery, shots))
    problems.extend(gallery_index_problems(root, gallery))
    crates = crate_count(root)
    claims = [_num(n) for n in re.findall(r"\*\*(\d+) crates\*\*", readme)]
    if not claims:
        problems.append("README makes no crate-count claim")
    for n in claims:
        if n != crates:
            problems.append(f"README claims {n} crates, crates/ has {crates}")
    rows = suite_rows(root)
    draft = read_md_bounded((root / "docs/releases/v0.2.0-draft-notes.md"))
    claims = re.findall(r"suite-apps\.tsv`, (\d+) rows", draft)
    if not claims:
        problems.append("draft notes make no suite-apps.tsv row claim")
    for n in claims:
        if _num(n) != rows:
            problems.append(f"draft notes claim {n} suite rows, tsv has {rows}")
    if "DRAFT release notes (not published)" not in draft:
        problems.append("draft notes lost their DRAFT/not-published label")
    if "no `v0.2.0` tag" not in draft:
        problems.append("draft notes no longer state no v0.2.0 tag exists")
    problems.extend(secondary_count_problems(root, size, shots, crates, rows))
    problems.extend(version_problems(root, size, shots, crates, rows))
    problems.extend(changelog_problems(root))
    problems.extend(doc_path_problems(root))
    problems.extend(relative_link_problems(root))
    problems.extend(github_template_problems(root))
    problems.extend(github_url_problems(root))
    problems.extend(license_security_problems(root))
    problems.extend(duplicate_adjacent_problems(root))
    problems.extend(architecture_claim_problems(root, size, crates))
    problems.extend(readme_claim_problems(root, shots, crates))
    problems.extend(download_problems(root))
    return problems


def gallery_header_problems(gallery, shots):
    """Every stacked line-start "**N screenshots.**" header
    paragraph in the gallery must equal disk; checking only the
    first (re.search) left the second current header free to
    stale. Inline historical counts deeper in the changelog
    paragraphs are snapshots, not header claims, and exempt."""
    claims = [_num(n) for n in re.findall(
        r"^\*\*([0-9,]+) screenshots\.\*\*", gallery, re.M)]
    if not claims:
        return ["gallery header makes no screenshot-count claim"]
    return [f"gallery header claims {n} screenshots, disk has {shots}"
            for n in claims if n != shots]


def _exactly_one(site, claims, actual, unit):
    """One current claim per site: zero is a missing pin, two
    or more is the union-merge stacked-pair artifact and
    fails even when one claim matches the source."""
    problems = []
    if not claims:
        problems.append(f"{site} makes no {unit} count claim")
    elif len(claims) > 1:
        problems.append(
            f"{site} makes {len(claims)} {unit} count claims "
            f"{claims}, expected exactly one")
    for n in claims:
        if actual is not None and n != actual:
            problems.append(
                f"{site} claims {n} {unit}, source is {actual}")
    return problems


def gallery_first_paragraph_problems(gallery, shots):
    """The gallery header paragraph carries one current
    "**N screenshots" claim. Stacked recounts appended by
    union merges present stale totals as current; a later
    claim in the same paragraph is allowed only when marked
    historical/Previously immediately before it. Reported as
    one problem naming the stacked values, not one per
    historical recount in the paragraph."""
    for para in gallery.split("\n\n"):
        claims = list(re.finditer(r"\*\*([0-9,]+) screenshots", para))
        if not claims:
            continue
        stacked = []
        for m in claims[1:]:
            prefix = para[max(0, m.start() - 60):m.start()].lower()
            if "historical" not in prefix and "previously" not in prefix:
                stacked.append(_num(m.group(1)))
        if stacked:
            shown = ", ".join(str(n) for n in stacked[:5])
            return [
                f"gallery header paragraph stacks {len(stacked)} "
                f"further screenshot claims ({shown}"
                f"{', ...' if len(stacked) > 5 else ''}) after the "
                f"current {_num(claims[0].group(1))} (disk {shots}); "
                "mark historical recounts Previously/historical "
                "or move them out of the header paragraph"]
        return []
    return []


_DUP_DOCS = (
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/RELEASE_CHECKLIST.md",
    "docs/releases/v0.2.0-draft-notes.md",
)


def _duplicate_adjacent(text, label):
    problems = []
    lines = text.splitlines()
    for i, (a, b) in enumerate(zip(lines, lines[1:]), 1):
        stripped = a.strip()
        if (stripped and stripped == b.strip()
                and len(stripped) > 25
                and set(stripped) - set("-|:= ")):
            problems.append(
                f"{label}:{i}-{i + 1} duplicate adjacent line: "
                f"{stripped[:80]}")
    return problems


def duplicate_adjacent_problems(root):
    """Identical adjacent long lines are the union-merge
    artifact that stacked the screenshot claims; short or
    separator lines (table rules, blanks) repeat legitimately
    and are exempt."""
    problems = []
    for rel in _DUP_DOCS:
        path = root / rel
        if not path.exists():
            problems.append(f"{rel} is missing")
            continue
        problems.extend(
            _duplicate_adjacent(read_md_bounded(path), rel))
    return problems


def workspace_members(root):
    text = read_text_bounded(root / "Cargo.toml")
    blocks = re.findall(r"^members = \[(.*?)\]", text, re.M | re.S)
    if len(blocks) != 1:
        raise OSError(
            "Cargo.toml must have exactly one workspace members "
            f"list, found {len(blocks)}")
    members = re.findall(r'"([^"]+)"', blocks[0])
    if len(members) != len(set(members)):
        raise OSError("Cargo.toml workspace members contain duplicates")
    for member in members:
        parts = pathlib.PurePosixPath(member).parts
        if pathlib.PurePosixPath(member).is_absolute() \
                or ".." in parts or not parts:
            raise OSError(
                f"Cargo.toml workspace member escapes the repo: "
                f"{member!r}")
    return members


def _manifest_external_deps(text):
    """Direct non-path dependency names in [dependencies]
    (including target-cfg dependency tables; dev/build tables
    are not shipped direct deps)."""
    names = set()
    section = None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"\[([^\]]+)\]", line)
        if m:
            section = m.group(1)
            # Table form [dependencies.evil] (or a target-cfg
            # variant) is the same direct dependency; it was
            # invisible to the [dependencies] entry scan, so
            # the ARCHITECTURE direct count went stale-green.
            table = re.fullmatch(
                r"(?:target\..+\.)?dependencies\.([A-Za-z0-9_-]+)",
                section)
            if table:
                body = []
                j = i + 1
                while j < len(lines) and \
                        not re.match(r"\[", lines[j]):
                    body.append(lines[j])
                    j += 1
                if not re.search(r"(?m)^\s*path\s*=",
                                 "\n".join(body)):
                    names.add(table.group(1))
            i += 1
            continue
        if section == "dependencies" or (
                section is not None
                and section.endswith(".dependencies")
                and "dev-dependencies" not in section
                and "build-dependencies" not in section):
            m = re.match(r"([A-Za-z0-9_-]+)\s*=\s*(.*)", line)
            if m:
                chunk = m.group(2)
                while chunk.count("{") > chunk.count("}") \
                        and i + 1 < len(lines):
                    i += 1
                    chunk += lines[i]
                if not re.search(r"\bpath\s*=", chunk):
                    names.add(m.group(1))
        i += 1
    return names


def dependency_counts(root):
    """(direct, foundation_direct, external): direct external
    crates named by workspace-member manifests (foundation's
    crypto set plus crabby-security's argon2 today), and
    external packages in Cargo.lock (entries with a registry
    source; workspace packages have none)."""
    direct = set()
    for member in workspace_members(root):
        manifest = root / member / "Cargo.toml"
        if not manifest.is_file() or manifest.is_symlink():
            raise OSError(
                f"workspace member {member} has no regular "
                "Cargo.toml manifest")
        direct |= _manifest_external_deps(
            read_text_bounded(manifest))
    foundation = _manifest_external_deps(read_text_bounded(
        root / "crates/foundation/Cargo.toml"))
    lock = read_text_bounded(root / "Cargo.lock")
    external = len(re.findall(
        r'\[\[package\]\]\nname = "[^"]+"\nversion = "[^"]+"\n'
        r'source = "', lock))
    return len(direct), len(foundation), external


def app_manifest_slugs(root):
    slugs = []
    for manifest in sorted((root / "apps").glob("*/app.toml")):
        if len(slugs) > MAX_CRATES:
            raise OSError(
                "apps/ has too many app.toml manifests; "
                "refusing an unbounded scan")
        matches = re.findall(r'^slug = "([^"]+)"',
                             read_text_bounded(manifest), re.M)
        if len(matches) > 1:
            raise OSError(
                f"{manifest} declares slug more than once")
        slugs.append(matches[0] if matches else manifest.parent.name)
    if len(slugs) != len(set(slugs)):
        raise OSError("apps/*/app.toml contain duplicate slugs")
    return slugs


def architecture_claim_problems(root, size, crates):
    """ARCHITECTURE restates the catalog, standalone-app, and
    dependency counts in prose forms the bold-claim pins do
    not see ("(339 actions", "Registry 311 actions",
    "17 standalone apps", "10 direct, 56 external"): every
    such claim must equal source, derived not hardcoded."""
    path = root / "docs/ARCHITECTURE.md"
    if not path.exists():
        return ["docs/ARCHITECTURE.md is missing"]
    arch = read_md_bounded(path)
    problems = []
    if size is not None:
        for label, pattern in (
                ("parenthesised", r"\(([0-9,]+) actions\b"),
                ("Registry", r"Registry ([0-9,]+) actions\b")):
            for n in re.findall(pattern, arch):
                if _num(n) != size:
                    problems.append(
                        f"ARCHITECTURE {label} claim {n} actions,"
                        f" source catalog is {size}")
    slugs = app_manifest_slugs(root)
    # Standalone suite apps = app manifests minus the core
    # Files app, which is the flagship, not a standalone
    # suite download.
    standalone = len(slugs) - (1 if "files" in slugs else 0)
    claims = re.findall(r"([0-9,]+) standalone apps\b", arch)
    if not claims:
        problems.append(
            "ARCHITECTURE makes no standalone-apps count claim")
    for n in claims:
        if _num(n) != standalone:
            problems.append(
                f"ARCHITECTURE claims {n} standalone apps, "
                f"apps/*/app.toml minus core Files is {standalone}")
    direct, foundation, external = dependency_counts(root)
    direct_claims = 0
    for m in re.finditer(r"([0-9,]+) direct\b", arch):
        direct_claims += 1
        # "N direct crates in foundation" / "N direct there"
        # (foundation named just before) pins foundation's own
        # set; every other direct claim is the workspace total
        # (foundation + crabby-security's argon2).
        in_foundation = re.match(
            r"\s+(?:crates in\s+`?foundation`?|there\b)",
            arch[m.end():m.end() + 40]) and \
            "foundation" in arch[max(0, m.start() - 120):m.end() + 40]
        expected = foundation if in_foundation else direct
        scope = "foundation" if in_foundation else "workspace"
        if _num(m.group(1)) != expected:
            problems.append(
                f"ARCHITECTURE claims {m.group(1)} direct "
                f"({scope}), manifests have {expected}")
    if not direct_claims:
        problems.append(
            "ARCHITECTURE makes no direct-dependency count claim")
    external_claims = []
    for pattern in (r"([0-9,]+)\s+external\b",
                    r"transitive,\s*([0-9,]+) total\b",
                    r"\(([0-9,]+) with transitive\)"):
        external_claims += re.findall(pattern, arch)
    if not external_claims:
        problems.append(
            "ARCHITECTURE makes no external-dependency count claim")
    for n in external_claims:
        if _num(n) != external:
            problems.append(
                f"ARCHITECTURE claims {n} external crates, "
                f"Cargo.lock has {external} sourced packages")
    members = len(workspace_members(root))
    for n, workspace in re.findall(
            r"([0-9,]+) (workspace )?crates\b", arch):
        expected = members if workspace else crates
        if _num(n) != expected:
            problems.append(
                f"ARCHITECTURE claims {n} "
                f"{'workspace ' if workspace else ''}crates, "
                f"source is {expected}")
    return problems


def settings_page_counts(root):
    """(core, launch) from settings_core.rs: core is the
    asserted CORE_PAGES length cross-checked against the
    page entries in the array; launch is the catalog doc
    comment's launch subset of that core set."""
    text = read_text_bounded(
        root / "crates/crabby-shell/src/settings_core.rs")
    asserts = _assert_values(
        text, r"assert_eq!\(CORE_PAGES\.len\(\), (\d+)\)")
    docs = {(_num(a), _num(b)) for a, b in re.findall(
        r"The (\d+) core pages \((\d+) launch", text)}
    if len(asserts) != 1 or len(docs) != 1:
        return None
    core = asserts.pop()
    doc_core, launch = docs.pop()
    if doc_core != core:
        return None
    array = text.split("pub const CORE_PAGES", 1)[-1] \
        .split("\n];", 1)[0]
    entries = len(re.findall(
        r"^\s+(?:page|sibling_page)\(", array, re.M))
    if entries != core:
        return None
    return core, launch


def readme_claim_problems(root, shots, crates):
    """README prose counts beyond the bold pins: Settings
    pages, core apps, every crate count (total vs workspace
    framing), and screenshot claims, which must be exact --
    a floor "1,900+ screenshots" hides drift by design."""
    readme = read_md_bounded(root / "README.md")
    problems = []
    counts = settings_page_counts(root)
    if counts is None:
        problems.append(
            "settings_core.rs core/launch page counts not derivable")
    else:
        core_pages, launch_pages = counts
        core_claims = re.findall(r"([0-9,]+) core pages\b", readme)
        core_claims += re.findall(
            r"([0-9,]+)-page Settings core\b", readme)
        if not core_claims:
            problems.append(
                "README makes no Settings core-pages claim")
        for n in core_claims:
            if _num(n) != core_pages:
                problems.append(
                    f"README claims {n} Settings core pages, "
                    f"settings_core.rs has {core_pages}")
        launch_claims = re.findall(
            r"([0-9,]+)(?:-page Settings(?! core\b)"
            r"| launch(?:-page| pages)\b"
            r"| pages in launch scope\b)",
            readme)
        if not launch_claims:
            problems.append(
                "README makes no Settings launch-pages claim")
        for n in launch_claims:
            if _num(n) != launch_pages:
                problems.append(
                    f"README claims {n} Settings launch pages, "
                    f"settings_core.rs has {launch_pages}")
    apps = len(app_manifest_slugs(root))
    claims = re.findall(r"([0-9,]+) core(?: suite)? apps\b", readme)
    if not claims:
        problems.append("README makes no core-apps count claim")
    for n in claims:
        if _num(n) != apps:
            problems.append(
                f"README claims {n} core apps, "
                f"apps/*/app.toml has {apps}")
    members = len(workspace_members(root))
    workspace_framing = False
    for n, workspace in re.findall(
            r"([0-9,]+) (workspace )?crates\b", readme):
        if workspace:
            workspace_framing = True
        expected = members if workspace else crates
        if _num(n) != expected:
            problems.append(
                f"README claims {n} "
                f"{'workspace ' if workspace else ''}crates, "
                f"source is {expected}")
    if not workspace_framing:
        problems.append(
            f"README lost the {members} workspace crates framing")
    for n, plus, organized in re.findall(
            r"([0-9,]+)(\+)? screenshots( organized)?\b", readme):
        if plus:
            problems.append(
                f"README floor claim {n}+ screenshots, "
                f"exact count is {shots}")
        elif not organized and _num(n) != shots:
            problems.append(
                f"README claims {n} screenshots, disk has {shots}")
    return problems


def _sections(text, heading):
    """Every section with this heading: a stacked second
    Download section used to escape because only the first
    was checked."""
    sections = []
    for m in re.finditer(rf"^(#{{1,3}}) {heading}\b.*$", text, re.M):
        rest = text[m.start():]
        nxt = re.search(
            rf"\n#{{1,{len(m.group(1))}}} ", rest[len(m.group(0)):])
        sections.append(
            rest[:len(m.group(0)) + nxt.start()] if nxt else rest)
    return sections


def _section(text, heading):
    sections = _sections(text, heading)
    return sections[0] if sections else None


# Published naming since v0.2.0 is crabby-suite-<ver>-<os>.zip
# (plus per-app crabby-<slug>-<ver>-<os>.zip); the older
# single-binary crabbyfiles-<os>.zip naming stays accepted.
# macOS was not in v0.2.0, so an explicit absence statement
# also satisfies the macos-arm64 pin (see below).
_ASSETS = (
    ("windows-x64",
     r"(?<![A-Za-z0-9_-])(?:crabbyfiles|crabby-suite)"
     r"(?:-([0-9.]+))?-windows-x64"
     r"\.zip(?![A-Za-z0-9_.-])"),
    ("linux-x86_64",
     r"(?<![A-Za-z0-9_-])(?:crabbyfiles|crabby-suite)"
     r"(?:-([0-9.]+))?-linux-x86_64"
     r"\.zip(?![A-Za-z0-9_.-])"),
    ("macos-arm64",
     r"(?<![A-Za-z0-9_-])(?:crabbyfiles|crabby-suite)"
     r"(?:-([0-9.]+))?-macos-arm64"
     r"\.zip(?![A-Za-z0-9_.-])"),
)
_MACOS_ABSENT_RE = re.compile(
    r"macOS is not in v?[0-9]+\.[0-9]+\.[0-9]+", re.I)
_VERIFY_RE = re.compile(r"\b(?:sha256sum|Get-FileHash|shasum)\b")
_UNSIGNED_RE = re.compile(r"unsigned|not signed|no signed", re.I)
_SUMS_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])SHA256SUMS\.txt(?![A-Za-z0-9_.-])")


def _has_unsigned_warning(text):
    """An unsigned warning that is not negated: "builds are
    not unsigned, they are signed" must not satisfy the pin
    by substring."""
    for m in _UNSIGNED_RE.finditer(text):
        if m.group(0).lower() == "unsigned":
            prefix = text[max(0, m.start() - 30):m.start()].lower()
            if re.search(r"(?:\b(?:not|never|no longer)|n't)\s+"
                         r"(?:\w+\s+){0,2}$", prefix):
                continue
        return True
    return False


def _download_section_problems(label, section, version):
    if section is None:
        return [f"{label} section is missing"]
    problems = []
    if not _SUMS_RE.search(section):
        problems.append(f"{label} does not name SHA256SUMS.txt")
    if not _VERIFY_RE.search(section):
        problems.append(
            f"{label} gives no checksum verify command "
            "(sha256sum/Get-FileHash/shasum)")
    if not _has_unsigned_warning(section):
        problems.append(f"{label} has no unsigned warning")
    for asset, pattern in _ASSETS:
        versions = re.findall(pattern, section)
        if not versions and not (
                asset == "macos-arm64"
                and _MACOS_ABSENT_RE.search(section)):
            problems.append(
                f"{label} does not name the {asset} zip asset")
        for found in versions:
            if found and version and found != version:
                problems.append(
                    f"{label} {asset} asset version {found}, "
                    f"crates/app is {version}")
    return problems


def _all_section_problems(label, text, heading, version):
    sections = _sections(text, heading)
    if not sections:
        return [f"{label} section is missing"]
    problems = []
    for section in sections:
        problems.extend(
            _download_section_problems(label, section, version))
    return problems


def suite_group_counts(root):
    counts = {}
    for fields in _suite_data_rows(root):
        counts[fields[3]] = counts.get(fields[3], 0) + 1
    return counts


def download_problems(root):
    """A downloader must be able to verify what they got from
    each download surface, and PACKAGING must restate the
    suite breakdown and current version truthfully."""
    problems = []
    version = app_version(root)
    readme = read_md_bounded(root / "README.md")
    problems.extend(_all_section_problems(
        "README Download", readme, "Download", version))
    guide_path = root / "docs/USER_GUIDE.md"
    if not guide_path.exists():
        problems.append("docs/USER_GUIDE.md is missing")
    else:
        guide = read_md_bounded(guide_path)
        problems.extend(_all_section_problems(
            "USER_GUIDE Install", guide, "Install", version))
        claims = re.findall(
            r"pre-release ([0-9]+\.[0-9]+\.[0-9]+)", guide)
        if not claims:
            problems.append(
                "USER_GUIDE makes no pre-release version claim")
        for found in claims:
            if version and found != version:
                problems.append(
                    f"USER_GUIDE pre-release {found}, "
                    f"crates/app is {version}")
        if not _has_unsigned_warning(guide):
            problems.append("USER_GUIDE has no unsigned warning")
    draft = read_md_bounded(
        root / "docs/releases/v0.2.0-draft-notes.md")
    problems.extend(_all_section_problems(
        "draft notes Downloads", draft, "Downloads", version))
    packaging_path = root / "docs/PACKAGING.md"
    if not packaging_path.exists():
        problems.append("docs/PACKAGING.md is missing")
        return problems
    packaging = read_md_bounded(packaging_path)
    if not _SUMS_RE.search(packaging) \
            or not _VERIFY_RE.search(packaging):
        problems.append(
            "PACKAGING gives no SHA256SUMS.txt verify instruction "
            "(sha256sum/Get-FileHash/shasum)")
    groups = suite_group_counts(root)
    for label, pattern, group in (
            ("everyday apps", r"([0-9,]+) everyday apps\b", "apps"),
            ("system tools", r"([0-9,]+) system tools\b", "tools"),
            ("shell layer", r"([0-9,]+)(?:-row)? shell\b", "shell")):
        claims = re.findall(pattern, packaging)
        if not claims:
            problems.append(
                f"PACKAGING makes no suite {label} count claim")
        for n in claims:
            if _num(n) != groups.get(group):
                problems.append(
                    f"PACKAGING claims {n} suite {label}, "
                    f"suite-apps.tsv {group} group has "
                    f"{groups.get(group)}")
    # Bare semvers in PACKAGING are current-version claims
    # (draft/pkgver/tag); historical releases are v-prefixed.
    claims = re.findall(
        r"(?<![\w.])([0-9]+\.[0-9]+\.[0-9]+)", packaging)
    if not claims:
        problems.append("PACKAGING makes no version claim")
    for found in claims:
        if version and found != version:
            problems.append(
                f"PACKAGING version claim {found}, "
                f"crates/app is {version}")
    if not _has_unsigned_warning(packaging):
        problems.append("PACKAGING has no unsigned warning")
    return problems


def secondary_count_problems(root, size, shots, crates, rows):
    """ARCHITECTURE current-status and draft-notes re-measure
    counts restate the README pins; unpinned, a catalog/gallery
    landing updated README+checklist and left these stale."""
    problems = []
    arch_path = root / "docs/ARCHITECTURE.md"
    if not arch_path.exists():
        problems.append("docs/ARCHITECTURE.md is missing")
    else:
        arch = read_md_bounded(arch_path)
        for label, pattern, actual in (
            ("crate", r"\*\*([0-9,]+) crates\*\*", crates),
            ("catalog", r"\*\*([0-9,]+) typed actions\*\*", size),
        ):
            claims = re.findall(pattern, arch)
            if not claims:
                problems.append(
                    f"ARCHITECTURE makes no {label} count claim")
            for n in claims:
                if actual is not None and _num(n) != actual:
                    problems.append(
                        f"ARCHITECTURE claims {n} {label},"
                        f" source is {actual}")
        # The bold screenshot claim is a single current-status
        # site: a stacked pair (union merge) fails even if one
        # of the pair matches disk.
        problems.extend(_exactly_one(
            "ARCHITECTURE bold screenshot",
            [_num(n) for n in re.findall(
                r"\*\*([0-9,]+) screenshots\*\*", arch)],
            shots, "screenshots"))
    draft_path = root / "docs/releases/v0.2.0-draft-notes.md"
    if draft_path.exists():
        draft = read_md_bounded(draft_path)
        problems.extend(_exactly_one(
            "draft notes re-measure screenshot",
            [_num(n) for n in re.findall(
                r"\(([0-9,]+) PNGs on `main`", draft)],
            shots, "screenshots"))
        for label, pattern, actual in (
            ("catalog", r"catalog ([0-9,]+) typed actions", size),
            ("suite-row", r"suite ([0-9,]+) rows", rows),
            ("crate", r"suite [0-9,]+ rows, ([0-9,]+) crates", crates),
        ):
            claims = re.findall(pattern, draft)
            if not claims:
                problems.append(
                    f"draft notes re-measure makes no {label} claim")
            for n in claims:
                if actual is not None and _num(n) != actual:
                    problems.append(
                        f"draft notes re-measure claims {n}"
                        f" {label}, source is {actual}")
    return problems


def _package_field(text, field):
    """The single `field = "..."` in [package], or None. A
    version/license under [dependencies.*] (or a duplicate
    key) used to be laundered as the package's own."""
    section = None
    values = []
    for line in text.splitlines():
        m = re.match(r"\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip()
            continue
        if section == "package":
            m = re.match(rf'{field} = "([^"]+)"', line)
            if m:
                values.append(m.group(1))
    return values[0] if len(values) == 1 else None


def app_version(root):
    text = read_text_bounded((root / "crates/app/Cargo.toml"))
    return _package_field(text, "version")


def _num(text):
    # A several-thousand-digit claim must be a listed drift
    # (never equal to a real count), not a ValueError from
    # int()'s digit-conversion limit crashing the checker.
    digits = text.replace(",", "")
    return int(digits) if len(digits) <= 12 else -1


def version_problems(root, size, shots, crates, rows):
    problems = []
    version = app_version(root)
    if version is None:
        return ["crates/app/Cargo.toml version not found"]
    # Every claim, not the first: a union-merge stacked stale
    # second claim used to pass behind the current first one.
    readme = read_md_bounded((root / "README.md"))
    claims = re.findall(r"Pre-release \*\*([0-9.]+)\*\*", readme) \
        + re.findall(r"\*\*v([0-9.]+) pre-release\b", readme)
    if not claims:
        problems.append("README makes no pre-release version claim")
    for found in claims:
        if found != version:
            problems.append(
                f"README pre-release {found}, crates/app is {version}")
    changelog = read_md_bounded((root / "CHANGELOG.md"))
    claims = re.findall(r"\(currently ([0-9.]+),", changelog)
    if not claims:
        problems.append("CHANGELOG header makes no current-version claim")
    for found in claims:
        if found != version:
            problems.append(
                f"CHANGELOG currently {found}, crates/app is {version}")
    checklist = read_md_bounded((root / "docs/RELEASE_CHECKLIST.md"))
    headings = list(re.finditer(
        r"^## v([0-9.]+) status snapshot.*$", checklist, re.M))
    if not headings:
        problems.append("RELEASE_CHECKLIST has no version status snapshot")
    for heading in headings:
        if heading.group(1) != version:
            problems.append(
                f"RELEASE_CHECKLIST snapshot is v{heading.group(1)},"
                f" crates/app is {version}")
        snap = checklist[heading.end():].split("\n## ", 1)[0]
        problems.extend(_exactly_one(
            "RELEASE_CHECKLIST snapshot screenshot",
            [_num(n) for n in re.findall(
                r"\(([0-9,]+) PNGs on `main`", snap)],
            shots, "screenshots"))
        for label, pattern, actual in (
            ("catalog", r"\(([0-9,]+) typed actions\)", size),
            ("crate-manifest", r"all ([0-9,]+) crate manifests", crates),
            ("suite-row", r"suite catalog ([0-9,]+) rows", rows),
        ):
            claims = re.findall(pattern, snap)
            if not claims:
                problems.append(
                    f"RELEASE_CHECKLIST snapshot makes no {label}"
                    " count claim")
            for n in claims:
                if actual is not None and _num(n) != actual:
                    problems.append(
                        f"RELEASE_CHECKLIST snapshot claims {n} {label},"
                        f" source is {actual}"
                    )
    return problems


def changelog_problems(root):
    """CHANGELOG structure: [Unreleased] first, version headings
    unique, dated releases semver- and date-descending with valid
    ISO dates, and a section for the current crate version. A
    duplicated heading or out-of-order release silently corrupts
    the release record the checklist and draft notes point at.
    Non-version sections (e.g. [Pre-0.1.0 development notes]) are
    allowed anywhere after [Unreleased]."""
    import datetime

    problems = []
    text = read_md_bounded((root / "CHANGELOG.md"))
    headings = re.findall(r"^## \[([^\]]+)\](?: - (.+?))?\s*$", text, re.M)
    if not headings:
        return ["CHANGELOG has no ## [..] section headings"]
    if headings[0][0] != "Unreleased":
        problems.append(
            f"CHANGELOG first section is [{headings[0][0]}], not [Unreleased]"
        )
    seen = set()
    for label, _ in headings:
        if label in seen:
            problems.append(f"CHANGELOG has duplicate section [{label}]")
        seen.add(label)
    dated = []  # (semver tuple, date, label) in file order
    unreleased_versions = []
    for label, suffix in headings:
        if not re.fullmatch(r"\d+\.\d+\.\d+", label):
            continue
        semver = tuple(_num(p) for p in label.split("."))
        if suffix == "unreleased":
            unreleased_versions.append((semver, label))
            continue
        try:
            day = datetime.date.fromisoformat(suffix or "")
        except ValueError:
            problems.append(
                f"CHANGELOG [{label}] suffix {suffix!r} is neither"
                " 'unreleased' nor a valid ISO date"
            )
            continue
        dated.append((semver, day, label))
    for (v1, d1, l1), (v2, d2, l2) in zip(dated, dated[1:]):
        if v2 >= v1:
            problems.append(
                f"CHANGELOG dated releases out of order: [{l1}]"
                f" before [{l2}]"
            )
        if d2 > d1:
            problems.append(
                f"CHANGELOG release dates out of order: [{l1}] {d1}"
                f" before [{l2}] {d2}"
            )
    for semver, label in unreleased_versions:
        for dated_semver, _, dated_label in dated:
            if semver <= dated_semver:
                problems.append(
                    f"CHANGELOG unreleased [{label}] is not newer than"
                    f" dated [{dated_label}]"
                )
    version = app_version(root)
    if version is not None and version not in seen:
        problems.append(
            f"CHANGELOG has no section for current version {version}"
        )
    return problems


# Backticked repo-relative paths in the public docs. Globs
# (crates/*/Cargo.toml, draft-*/) and placeholders (<version>) are
# patterns, not paths, and are skipped. Bare script names
# (`check-macos.py`) must exist under packaging/ or tools/; other
# bare names (INSTALL-MACOS.md, SHA256SUMS.txt) are generated
# artifacts, not repo files, and are not pinned. Relative markdown
# links must resolve against the doc's own directory.
_PATH_RE = re.compile(
    r"^(?:packaging|tools|docs|crates|screenshots|android|assets|apps)/"
    r"[A-Za-z0-9_./-]+$"
)
_BARE_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_-]+\.(?:py|sh|ps1)$")
_ROOT_FILES = ("CHANGELOG.md", "Cargo.lock", "LICENSE")
_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "docs/PACKAGING.md",
    "docs/DISTRO.md",
    "docs/RELEASE_CHECKLIST.md",
)


def _exists_in_root(root, rel):
    """Existence confined to the repo: a referenced path that
    traverses out (../../etc/passwd) or symlinks out must not
    pass just because it exists on this machine."""
    pure = pathlib.PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        return False
    dest = root / rel
    return dest.exists() and dest.resolve().is_relative_to(
        root.resolve())


def doc_path_problems(root):
    problems = []
    script_names = None
    for rel in _DOCS:
        doc = root / rel
        if not doc.exists():
            problems.append(f"{rel} is missing")
            continue
        text = read_md_bounded(doc)
        seen = set()
        for span in re.findall(r"`([^`]+)`", text):
            for token in span.replace("\\", "/").split():
                # Quoted/bracketed/./-prefixed spellings are the
                # same path reference; they used to escape the
                # anchored path regex entirely.
                token = token.strip("(),:;\"'[]")
                if token.startswith("./"):
                    token = token[2:]
                if token in seen or "*" in token or "<" in token:
                    continue
                seen.add(token)
                if _PATH_RE.match(token):
                    if not _exists_in_root(root, token):
                        problems.append(
                            f"{rel} references missing path {token}"
                        )
                elif _BARE_SCRIPT_RE.match(token):
                    # One capped scan, cached: rglob per token
                    # rescanned packaging/+tools/ for every bare
                    # script name in every doc (quadratic).
                    if script_names is None:
                        script_names = set()
                        entries = 0
                        for d in ("packaging", "tools"):
                            for p in (root / d).rglob("*"):
                                # Cap entries scanned, not unique
                                # names: millions of same-named
                                # entries used to scan unbounded.
                                # Only regular files are scripts;
                                # a directory named x.py is not.
                                entries += 1
                                if entries > 50000:
                                    raise OSError(
                                        "packaging/+tools/ has "
                                        "more than 50000 entries; "
                                        "refusing unbounded scan")
                                if p.is_file() and not p.is_symlink():
                                    script_names.add(p.name)
                    found = token in script_names
                    if not found:
                        problems.append(
                            f"{rel} references missing script {token}"
                        )
                elif token in _ROOT_FILES and not (root / token).exists():
                    problems.append(
                        f"{rel} references missing root file {token}"
                    )
    return problems


_LINK_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CONTRIBUTORS.md",
    "CHANGELOG.md",
)


def _strip_fences(text):
    return re.sub(r"```.*?```", "", text, flags=re.S)


def _heading_anchors(path):
    anchors = set()
    seen = {}
    for line in _strip_fences(read_md_bounded(path)).splitlines():
        m = re.match(r"#{1,6}\s+(.*)", line)
        if not m:
            continue
        slug = m.group(1).strip().lower()
        slug = re.sub(r"<[^>]+>", "", slug)
        slug = re.sub(r"[`*_]", "", slug)
        slug = "".join(c for c in slug if c.isalnum() or c in " -")
        slug = re.sub(r"\s+", "-", slug.strip())
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        anchors.add(slug if n == 0 else f"{slug}-{n}")
    return anchors


def relative_link_problems(root):
    import urllib.parse

    problems = []
    docs = [root / rel for rel in _LINK_DOCS]
    # docs/**/*.md, not just docs/*.md: docs/releases/ draft
    # notes links used to escape entirely. Capped scan.
    for doc in sorted((root / "docs").rglob("*.md")):
        docs.append(doc)
        if len(docs) > 5000:
            raise OSError(
                "docs/ has more than 5000 markdown files; "
                "refusing an unbounded link scan")
    root_resolved = root.resolve()
    anchor_cache = {}
    for doc in docs:
        if not doc.exists():
            continue
        rel = doc.relative_to(root)
        if doc.is_symlink():
            problems.append(f"{rel} is a symlink, not a regular doc")
            continue
        text = _strip_fences(read_md_bounded(doc))
        # Inline links with a title -- [x](docs/GONE.md "t")
        # -- escaped the bare ](target) regex entirely, as
        # did angle-bracket targets.
        targets = re.findall(
            r"\]\(\s*(<[^>\s]+>|[^\s)]+)"
            r"(?:\s+[\"'][^\"']*[\"'])?\s*\)", text)
        # Reference-style definitions and HTML href/src are
        # links too; only inline ](target) used to be checked.
        targets += [
            t for label, t in re.findall(
                r"(?m)^ {0,3}\[([^\]]+)\]:\s*(\S+)", text)
            if not label.startswith("^")]
        targets += re.findall(
            r"""<(?:a|img)\b[^>]*\b(?:href|src)=["']([^"']+)["']""",
            text)
        targets += re.findall(
            r"""<(?:a|img)\b[^>]*\b(?:href|src)=([^\s>"']+)""",
            text)
        for target in targets:
            target = target.strip("<>")
            if target.startswith(("http://", "https://", "mailto:",
                                  "data:", "tel:")):
                continue
            local, _, frag = target.partition("#")
            local = urllib.parse.unquote(local.partition("?")[0])
            frag = urllib.parse.unquote(frag)
            if local.startswith("/"):
                problems.append(
                    f"{rel} links outside the repo {target}")
                continue
            dest = doc.parent / local if local else doc
            if local and not dest.resolve().is_relative_to(
                    root_resolved):
                problems.append(
                    f"{rel} links outside the repo {target}")
                continue
            if local and not dest.exists():
                problems.append(f"{rel} links to missing {target}")
                continue
            if frag and dest.suffix == ".md":
                anchors = anchor_cache.setdefault(
                    dest, _heading_anchors(dest)
                )
                # Exact: GitHub heading ids are lowercase and
                # fragment matching is case-sensitive.
                if frag not in anchors:
                    problems.append(
                        f"{rel} links to missing anchor {target}"
                    )
    return problems


# The repo moved owners once; issue-template contact links kept
# pointing at the old owner because nothing pinned them. Any
# github.com/<owner>/crabbyfiles URL in a template must use the
# current owner, blob/main targets must exist in the tree, issue
# forms need name+description and unique field ids (GitHub
# silently drops/misrenders forms that break these), and doc
# paths named in the PR template must exist.
# Owner/repo are case-insensitive on GitHub and the SSH form
# (git@github.com:owner/repo) is the same repo reference; both
# spellings of a stale owner used to escape.
_REPO_URL_RE = re.compile(
    r"github\.com[/:]([A-Za-z0-9-]+)/crabbyfiles\b", re.I)
_BLOB_RE = re.compile(
    r"github\.com/crabbyfiles/crabbyfiles/blob/main/([A-Za-z0-9_./-]+)",
    re.I)


def github_template_problems(root):
    problems = []
    template_dir = root / ".github/ISSUE_TEMPLATE"
    templates = sorted(template_dir.glob("*.yml")) \
        + sorted(template_dir.glob("*.yaml"))
    if len(templates) > 1000:
        raise OSError(
            ".github/ISSUE_TEMPLATE has too many templates; "
            "refusing an unbounded scan")
    pr_template = root / ".github/pull_request_template.md"
    if not templates:
        problems.append(".github/ISSUE_TEMPLATE has no templates")
    if not pr_template.exists():
        problems.append(".github/pull_request_template.md is missing")
    for path in templates + ([pr_template] if pr_template.exists() else []):
        rel = path.relative_to(root)
        text = read_md_bounded(path) if path.suffix == ".md" \
            else read_text_bounded(path)
        for owner in _REPO_URL_RE.findall(text):
            if owner.lower() != "crabbyfiles":
                problems.append(
                    f"{rel} links to stale owner {owner}/crabbyfiles"
                )
        for target in _BLOB_RE.findall(text):
            if not _exists_in_root(root, target.rstrip(".,")):
                problems.append(f"{rel} links to missing {target}")
        if path.name in ("config.yml", "config.yaml"):
            if "contact_links:" not in text:
                problems.append(f"{rel} has no contact_links")
            continue
        if path.suffix in (".yml", ".yaml"):
            for key in ("name:", "description:", "body:"):
                if not re.search(rf"^{key}", text, re.M):
                    problems.append(f"{rel} issue form missing {key}")
            ids = re.findall(
                r"""^\s+id:\s*["']?([A-Za-z0-9_-]+)["']?\s*(?:#.*)?$""",
                text, re.M)
            if len(ids) != len(set(ids)):
                problems.append(f"{rel} issue form has duplicate ids {ids}")
        if path == pr_template:
            for token in re.findall(r"docs/[A-Za-z0-9_./-]+\.md", text):
                if not _exists_in_root(root, token):
                    problems.append(
                        f"{rel} references missing doc {token}"
                    )
    return problems


# Same stale-owner risk in the public docs themselves: the
# README CI badge, clone URL, and releases link, plus any
# blob/tree deep link or workflow badge, must name the current
# owner and a target that exists. Personal profile links
# (github.com/<user> with no /crabbyfiles) are not repo URLs
# and are left alone.
_URL_DOCS = _DOCS + ("SECURITY.md", "CONTRIBUTORS.md")
_TREE_RE = re.compile(
    r"github\.com/crabbyfiles/crabbyfiles/(?:blob|tree)/main/"
    r"([A-Za-z0-9_./-]+)", re.I)
_WORKFLOW_RE = re.compile(
    r"github\.com/crabbyfiles/crabbyfiles/actions/workflows/"
    r"([A-Za-z0-9_.-]+\.ya?ml)\b", re.I)


def github_url_problems(root):
    problems = []
    for rel in _URL_DOCS:
        doc = root / rel
        if not doc.exists():
            problems.append(f"{rel} is missing")
            continue
        text = read_md_bounded(doc)
        for owner in _REPO_URL_RE.findall(text):
            if owner.lower() != "crabbyfiles":
                problems.append(
                    f"{rel} links to stale owner {owner}/crabbyfiles"
                )
        for target in _TREE_RE.findall(text):
            target = target.rstrip(".,")
            if not _exists_in_root(root, target):
                problems.append(f"{rel} links to missing {target}")
        for name in _WORKFLOW_RE.findall(text):
            if not (root / ".github/workflows" / name).exists():
                problems.append(
                    f"{rel} links to missing workflow {name}"
                )
    return problems


# LICENSE and SECURITY.md are the two files GitHub surfaces
# before any code: a truncated license, a crate quietly
# relicensed away from the README badge, a copyright holder
# that disagrees between LICENSE and README, or a SECURITY.md
# that loses its private reporting route / no-telemetry claim
# would all ship silently. Pin them to each other.
def license_security_problems(root):
    problems = []
    license_path = root / "LICENSE"
    if not license_path.exists():
        return ["LICENSE is missing"]
    text = read_text_bounded(license_path)
    flat = " ".join(text.split())  # clauses wrap across lines
    if not text.startswith("MIT License"):
        problems.append("LICENSE does not start with 'MIT License'")
    for clause in (
        "Permission is hereby granted, free of charge",
        'THE SOFTWARE IS PROVIDED "AS IS"',
        "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE",
    ):
        if clause not in flat:
            problems.append(f"LICENSE is missing clause: {clause[:40]}...")
    m = re.search(r"^Copyright \(c\) \d{4} (.+)$", text, re.M)
    holder = m.group(1).strip() if m else None
    if holder is None:
        problems.append("LICENSE has no Copyright (c) holder line")
    readme = read_md_bounded((root / "README.md")) \
        if (root / "README.md").exists() else ""
    if "License: MIT" not in readme:
        problems.append("README license badge does not claim MIT")
    if "MIT — see [LICENSE](LICENSE)" not in readme:
        problems.append("README license section does not point at LICENSE")
    if holder is not None and not re.search(
            rf"Copyright © \d{{4}} {re.escape(holder)}\b", readme):
        problems.append(
            f"README copyright holder disagrees with LICENSE ({holder})"
        )
    contributing = read_md_bounded((root / "CONTRIBUTING.md")) \
        if (root / "CONTRIBUTING.md").exists() else ""
    if "MIT-licensed (see `LICENSE`)" not in contributing:
        problems.append("CONTRIBUTING does not claim MIT via LICENSE")
    manifests = sorted((root / "crates").glob("*/Cargo.toml"))
    if len(manifests) > MAX_CRATES:
        raise OSError(
            "crates/ has too many manifests; refusing an "
            "unbounded scan")
    for manifest in manifests:
        license_value = _package_field(
            read_text_bounded(manifest), "license")
        if license_value != "MIT":
            problems.append(
                f"{manifest.relative_to(root)} license is "
                f"{license_value or 'missing'}, LICENSE is MIT"
            )
    security_path = root / "SECURITY.md"
    if not security_path.exists():
        problems.append("SECURITY.md is missing")
        return problems
    security = read_md_bounded(security_path)
    for needle, what in (
        ("private vulnerability reporting", "private reporting route"),
        ("**Scope:**", "scope section"),
        ("No telemetry is collected", "no-telemetry claim"),
    ):
        if needle not in security:
            problems.append(f"SECURITY.md lost its {what}")
    for token in re.findall(r"`(docs/[A-Za-z0-9_./-]+\.md)`", security):
        if not _exists_in_root(root, token):
            problems.append(f"SECURITY.md references missing {token}")
    return problems


def self_test():
    # Wrong-count detection on synthetic text via check() pieces.
    assert re.findall(r"\*\*(\d+) typed actions\*\*", "**1 typed actions**") == ["1"]
    # Doc path/link pin: existing paths pass, renamed/missing fail,
    # globs and generated-artifact names are not pinned.
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "docs").mkdir()
        (root / "packaging").mkdir()
        (root / "packaging/real.py").write_text("")
        for rel in _DOCS:
            (root / rel).write_text("")
        (root / "README.md").write_text(
            "run `python3 packaging/real.py`, see `crates/*/Cargo.toml`,"
            " ship `SHA256SUMS.txt`, [packaging](docs/PACKAGING.md)\n"
        )
        assert doc_path_problems(root) == []
        (root / "README.md").write_text(
            "run `packaging/renamed-away.py` and `check-gone.py`,"
            " [gone](docs/GONE.md)\n"
        )
        problems = doc_path_problems(root)
        assert len(problems) == 2, problems
        # Relative-link/anchor pin: resolving links and anchors
        # pass (fenced draft snippets exempt); a missing target
        # and a reworded-heading anchor each fail.
        (root / "docs/GUIDE.md").write_text("# Guide\n\n## Getting Started\n")
        (root / "README.md").write_text(
            "[guide](docs/GUIDE.md#getting-started) [top](#readme)\n"
            "# README\n\n```markdown\n[draft](docs/GONE.md)\n```\n"
        )
        assert relative_link_problems(root) == []
        (root / "README.md").write_text(
            "[gone](docs/GONE.md) [bad](docs/GUIDE.md#renamed)\n"
        )
        problems = relative_link_problems(root)
        assert len(problems) == 2, problems
        (root / "README.md").write_text("")
        # GitHub template pin: current owner + existing targets
        # pass; stale owner, missing blob target, duplicate form
        # ids, and a missing PR-template doc each fail.
        tpl = root / ".github/ISSUE_TEMPLATE"
        tpl.mkdir(parents=True)
        (root / "docs/GUIDE.md").write_text("")
        (tpl / "config.yml").write_text(
            "contact_links:\n  - name: Guide\n    url: https://"
            "github.com/crabbyfiles/crabbyfiles/blob/main/"
            "docs/GUIDE.md\n"
        )
        (tpl / "bug.yml").write_text(
            "name: Bug\ndescription: Broken\nbody:\n"
            "  - type: input\n    id: version\n"
            "  - type: textarea\n    id: what\n"
        )
        (root / ".github/pull_request_template.md").write_text(
            "Update docs/GUIDE.md\n"
        )
        assert github_template_problems(root) == []
        (tpl / "config.yml").write_text(
            "contact_links:\n  - name: Guide\n    url: https://"
            "github.com/oldowner/crabbyfiles/blob/main/"
            "docs/GONE.md\n"
        )
        (tpl / "bug.yml").write_text(
            "name: Bug\ndescription: Broken\nbody:\n"
            "  - type: input\n    id: version\n"
            "  - type: textarea\n    id: version\n"
        )
        (root / ".github/pull_request_template.md").write_text(
            "Update docs/GONE.md\n"
        )
        problems = github_template_problems(root)
        assert len(problems) == 3, problems
        # GitHub doc-URL pin: current owner, existing blob
        # target and workflow pass (personal profile links are
        # not repo URLs); stale owner, missing blob target,
        # and missing workflow each fail.
        (root / "SECURITY.md").write_text("")
        (root / "CONTRIBUTORS.md").write_text(
            "[Roshan](https://github.com/roshan1595)\n"
        )
        workflows = root / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text("")
        (root / "README.md").write_text(
            "[![CI](https://github.com/crabbyfiles/crabbyfiles/"
            "actions/workflows/ci.yml/badge.svg)](https://"
            "github.com/crabbyfiles/crabbyfiles/actions/"
            "workflows/ci.yml) [guide](https://github.com/"
            "crabbyfiles/crabbyfiles/blob/main/docs/GUIDE.md)\n"
        )
        assert github_url_problems(root) == []
        (root / "README.md").write_text(
            "https://github.com/oldowner/crabbyfiles/releases "
            "https://github.com/crabbyfiles/crabbyfiles/blob/"
            "main/docs/GONE.md https://github.com/crabbyfiles/"
            "crabbyfiles/actions/workflows/gone.yml\n"
        )
        problems = github_url_problems(root)
        assert len(problems) == 3, problems
        # Version/snapshot pin: matching claims pass, stale fail.
        (root / "crates/app").mkdir(parents=True)
        (root / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\n')
        (root / "README.md").write_text("Pre-release **0.2.0** in development\n")
        (root / "CHANGELOG.md").write_text("(currently 0.2.0, pre-release)\n")
        (root / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- Version 0.2.0 consistent across all 51 crate manifests\n"
            "- gallery (1,979 PNGs on `main` at refresh)\n"
            "- catalog matches source (451 typed actions),"
            " suite catalog 40 rows\n"
        )
        assert version_problems(root, 451, 1979, 51, 40) == []
        (root / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- Version 0.2.0 consistent across all 51 crate manifests\n"
            "- gallery (1,970 PNGs on `main` at refresh)\n"
            "- catalog matches source (449 typed actions),"
            " suite catalog 40 rows\n"
        )
        problems = version_problems(root, 451, 1979, 51, 40)
        assert len(problems) == 2, problems
        # Changelog structure pin: ordered unique sections pass;
        # duplicate, out-of-order, bad-date, and missing-current
        # each fail.
        (root / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - unreleased\n\n"
            "## [0.1.3] - 2026-12-14\n\n## [Pre-0.1.0 notes]\n\n"
            "## [0.1.0] - 2026-12-13\n"
        )
        assert changelog_problems(root) == []
        (root / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [0.1.0] - 2026-12-13\n\n"
            "## [0.1.3] - 2026-13-40\n\n## [0.1.3] - 2026-12-14\n"
        )
        problems = changelog_problems(root)
        # not-Unreleased-first, duplicate [0.1.3], bad date,
        # version+date out of order (0.1.0 before 0.1.3),
        # missing [0.2.0]
        assert len(problems) == 6, problems
        # License/security pin: full MIT + matching claims pass;
        # truncated license, relicensed crate, holder mismatch,
        # and a SECURITY.md without its reporting route fail.
        (root / "LICENSE").write_text(
            "MIT License\n\nCopyright (c) 2026 A Holder\n\n"
            "Permission is hereby granted, free of charge, to any\n"
            'person. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT\n'
            "WARRANTY. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT\n"
            "HOLDERS BE LIABLE.\n"
        )
        (root / "README.md").write_text(
            "![License: MIT](x)\nMIT — see [LICENSE](LICENSE). "
            "Copyright © 2026 A Holder.\n"
        )
        (root / "CONTRIBUTING.md").write_text(
            "CrabbyFiles is MIT-licensed (see `LICENSE`).\n"
        )
        (root / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\nlicense = "MIT"\n'
        )
        (root / "docs/DEPENDENCY_AUDIT.md").write_text("")
        (root / "SECURITY.md").write_text(
            "Use private vulnerability reporting. **Scope:** parsers. "
            "See `docs/DEPENDENCY_AUDIT.md`. "
            "No telemetry is collected.\n"
        )
        assert license_security_problems(root) == []
        (root / "LICENSE").write_text(
            "MIT License\n\nCopyright (c) 2026 A Holder\n"
        )
        (root / "README.md").write_text(
            "![License: MIT](x)\nMIT — see [LICENSE](LICENSE). "
            "Copyright © 2026 Someone Else.\n"
        )
        (root / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\nlicense = "Apache-2.0"\n'
        )
        (root / "SECURITY.md").write_text(
            "**Scope:** parsers. See `docs/GONE.md`.\n"
        )
        problems = license_security_problems(root)
        # 3 missing clauses, holder mismatch, relicensed crate,
        # missing reporting route, missing no-telemetry claim,
        # missing referenced doc
        assert len(problems) == 8, problems
        # Gallery index pin: refs == disk + TOC counts pass;
        # an unindexed shot, a dangling ref, a duplicate ref,
        # and a stale TOC count each fail.
        shots_dir = root / "screenshots/apps/demo"
        shots_dir.mkdir(parents=True)
        (shots_dir / "demo-light.png").write_bytes(_MINIMAL_PNG)
        (shots_dir / "demo-dark.png").write_bytes(_MINIMAL_PNG)
        gallery = (
            "- [apps/demo](#appsdemo) — 2 shots. Demo\n"
            '<img src="apps/demo/demo-light.png">\n'
            '<img src="apps/demo/demo-dark.png">\n'
        )
        assert gallery_index_problems(root, gallery) == []
        (shots_dir / "demo-glass.png").write_bytes(_MINIMAL_PNG)
        problems = gallery_index_problems(
            root, gallery + '<img src="apps/demo/demo-light.png">\n'
            '<img src="apps/demo/demo-gone.png">\n')
        # unindexed glass, duplicate light, dangling gone,
        # TOC 2 vs disk 3
        assert len(problems) == 4, problems
        # Secondary-count + stacked-header pin: matching
        # ARCHITECTURE/draft claims and every gallery header
        # pass; a stale second header, ARCHITECTURE count, and
        # draft re-measure count each fail.
        assert gallery_header_problems(
            "**3 screenshots.** a\n**3 screenshots.** b\n", 3) == []
        assert len(gallery_header_problems(
            "**3 screenshots.** a\n**2 screenshots.** b\n", 3)) == 1
        assert len(gallery_header_problems("no claim\n", 3)) == 1
        (root / "docs/releases").mkdir(parents=True, exist_ok=True)
        (root / "docs/ARCHITECTURE.md").write_text(
            "**51 crates**, **2,127 screenshots**,"
            " **691 typed actions**\n")
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "(2,127 PNGs on `main` at re-measure; catalog 691"
            " typed actions, suite 40 rows, 51 crates)\n")
        assert secondary_count_problems(
            root, 691, 2127, 51, 40) == []
        (root / "docs/ARCHITECTURE.md").write_text(
            "**50 crates**, **2,120 screenshots**,"
            " **690 typed actions**\n")
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "(2,120 PNGs on `main`; catalog 690 typed actions,"
            " suite 39 rows, 50 crates)\n")
        problems = secondary_count_problems(root, 691, 2127, 51, 40)
        assert len(problems) == 7, problems
        # Exactly-one screenshot sites: a stacked pair fails
        # even when one claim matches disk.
        assert _exactly_one("site", [2127], 2127, "screenshots") == []
        problems = _exactly_one(
            "site", [2127, 2100], 2127, "screenshots")
        assert len(problems) == 2, problems
        assert len(_exactly_one("site", [], 2127, "screenshots")) == 1
        (root / "docs/ARCHITECTURE.md").write_text(
            "**51 crates**, **2,127 screenshots**,"
            " **2,100 screenshots**, **691 typed actions**\n")
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "(2,127 PNGs on `main`; (2,100 PNGs on `main`;"
            " catalog 691 typed actions, suite 40 rows,"
            " 51 crates)\n")
        problems = secondary_count_problems(root, 691, 2127, 51, 40)
        assert len(problems) == 4, problems
        assert sum("exactly one" in p for p in problems) == 2
        (root / "README.md").write_text("Pre-release **0.2.0**\n")
        (root / "CHANGELOG.md").write_text("(currently 0.2.0, x)\n")
        (root / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- all 51 crate manifests\n"
            "- gallery (1,979 PNGs on `main`; (1,970 PNGs on `main`)\n"
            "- catalog (451 typed actions), suite catalog 40 rows\n")
        problems = version_problems(root, 451, 1979, 51, 40)
        assert len(problems) == 2, problems
        # Duplicate adjacent long lines: union artifact fails,
        # short/separator repeats pass.
        assert _duplicate_adjacent(
            "short\nshort\n|---|---|\n|---|---|\n", "x") == []
        problems = _duplicate_adjacent(
            "- a long duplicated claim line here\n"
            "- a long duplicated claim line here\n", "x")
        assert len(problems) == 1, problems
        # Gallery header paragraph: stacked current claims
        # fail; Previously/historical-marked recounts pass.
        assert gallery_first_paragraph_problems(
            "**100 screenshots.** current. Previously"
            " **90 screenshots.** old.\n", 100) == []
        assert gallery_first_paragraph_problems(
            "**100 screenshots.** current (historical"
            " **90 screenshots.**).\n", 100) == []
        problems = gallery_first_paragraph_problems(
            "**100 screenshots.** current. **90 screenshots.**"
            " stacked.\n", 100)
        assert len(problems) == 1, problems
        # Architecture/README/download pins on a synthetic
        # source tree: derived counts pass, drifted fail.
        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = [\n    "crates/foundation",\n'
            '    "crates/crabby-security",\n]\n')
        (root / "crates/foundation").mkdir(exist_ok=True)
        (root / "crates/foundation/Cargo.toml").write_text(
            '[package]\nname = "foundation"\n[dependencies]\n'
            'sha2 = { version = "=1" }\naes = { version = "=1" }\n')
        (root / "crates/crabby-security").mkdir(exist_ok=True)
        (root / "crates/crabby-security/Cargo.toml").write_text(
            '[package]\nname = "crabby-security"\n[dependencies]\n'
            'foundation = { path = "../foundation" }\n'
            'argon2 = { version = "=1" }\n')
        (root / "Cargo.lock").write_text("".join(
            f'[[package]]\nname = "ext{i}"\nversion = "1"\n'
            'source = "registry+x"\n' for i in range(4))
            + '[[package]]\nname = "foundation"\nversion = "1"\n')
        for slug in ("files", "paint", "notes"):
            app = root / "apps" / slug
            app.mkdir(parents=True, exist_ok=True)
            (app / "app.toml").write_text(f'slug = "{slug}"\n')
        shell_src = root / "crates/crabby-shell/src"
        shell_src.mkdir(parents=True, exist_ok=True)
        (shell_src / "settings_core.rs").write_text(
            "/// The 3 core pages (2 launch + 1 later pages).\n"
            "pub const CORE_PAGES: &[CorePage] = &[\n"
            '    page("a"),\n    page("b"),\n'
            '    sibling_page("c"),\n];\n'
            "assert_eq!(CORE_PAGES.len(), 3);\n")
        (root / "packaging/suite-apps.tsv").write_text(
            "id\tbinary\tdisplay\tgroup\n"
            "files\tf\tFiles\tcore\npaint\tp\tPaint\tapps\n"
            "notes\tn\tNotes\tapps\nstore\ts\tStore\ttools\n"
            "shell\tsh\tShell\tshell\n")
        (root / "docs/ARCHITECTURE.md").write_text(
            "registry (3 actions), Registry 3 actions,"
            " 2 standalone apps, **3 crates**"
            " (2 workspace crates); foundation (2 direct there,"
            " plus argon2 — 3 direct, 4 external crates);"
            " 2 direct crates in `foundation`;"
            " (direct + transitive, 4 total);"
            " 3 direct (4 with transitive)\n")
        assert architecture_claim_problems(root, 3, 3) == []
        (root / "docs/ARCHITECTURE.md").write_text(
            "registry (2 actions), Registry 2 actions,"
            " 3 standalone apps, 9 crates (9 workspace crates);"
            " foundation (9 direct there — 9 direct,"
            " 9 external crates)\n")
        problems = architecture_claim_problems(root, 3, 3)
        # 2 action forms, standalone, total+workspace crates,
        # foundation+workspace direct, external
        assert len(problems) == 8, problems
        download = (
            "\n## Download\n\n`crabbyfiles-0.2.0-windows-x64.zip`"
            " `crabbyfiles-linux-x86_64.zip`"
            " `crabbyfiles-macos-arm64.zip` `SHA256SUMS.txt`;"
            " verify with `sha256sum <asset>`; builds are"
            " unsigned.\n")
        (root / "README.md").write_text(
            "Settings (3 core pages), the 3-page Settings core"
            " (2 pages in launch scope), 3 core apps,"
            " **3 crates** (2 workspace crates),"
            " **100 screenshots**\n" + download)
        assert readme_claim_problems(root, 100, 3) == []
        (root / "README.md").write_text(
            "Settings (9 core pages), 9 launch pages,"
            " 9 core apps, 9 crates, **90+ screenshots**\n")
        problems = readme_claim_problems(root, 100, 3)
        # core+launch pages, core apps, crates, missing
        # workspace framing, floor screenshots
        assert len(problems) == 6, problems
        (root / "README.md").write_text("intro\n" + download)
        (root / "docs/USER_GUIDE.md").write_text(
            "pre-release 0.2.0; builds are unsigned.\n"
            + download.replace("## Download", "## Install"))
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "draft\n" + download.replace(
                "## Download", "## Downloads"))
        (root / "docs/PACKAGING.md").write_text(
            "Verify against `SHA256SUMS.txt` with"
            " `sha256sum <asset>`; unsigned. Suite: 2 everyday"
            " apps, 1 system tools, and the 1-row shell layer."
            " Draft for 0.2.0.\n")
        assert download_problems(root) == []
        (root / "docs/PACKAGING.md").write_text(
            "Suite: 9 everyday apps, 9 system tools, and the"
            " 9-row shell layer. Draft for 9.9.9.\n")
        problems = download_problems(root)
        # SHA256SUMS verify, 3 group counts, version, unsigned
        assert len(problems) == 6, problems
        problems = _download_section_problems(
            "README Download", "## Download\n\nnothing here\n",
            "0.2.0")
        # SHA256SUMS, verify command, unsigned, 3 assets
        assert len(problems) == 6, problems
        # Hostile/false-green regressions: stacked second
        # claims, laundered source truth, malformed suite TSV
        # (clean OSError, not an IndexError traceback), path
        # traversal, substring download pins, gallery TOC
        # overwrite, .yaml templates, and symlink reads.
        hostile = root / "hostile"
        (hostile / "crates/app").mkdir(parents=True)
        (hostile / "docs/releases").mkdir(parents=True)
        (hostile / "packaging").mkdir()
        (hostile / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\n')
        (hostile / "README.md").write_text(
            "Pre-release **0.2.0**\nPre-release **0.1.0**\n")
        (hostile / "CHANGELOG.md").write_text(
            "(currently 0.2.0, x) (currently 0.1.0, y)\n")
        (hostile / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- all 51 crate manifests\n"
            "- (10 PNGs on `main`)\n"
            "- (5 typed actions), suite catalog 40 rows\n"
            "## v0.1.0 status snapshot\n"
            "- all 99 crate manifests\n")
        problems = version_problems(hostile, 5, 10, 51, 40)
        assert len(problems) == 7, problems
        (hostile / "crates/app/Cargo.toml").write_text(
            '[package]\nname = "x"\n[dependencies.foo]\n'
            'version = "9.9.9"\n')
        assert app_version(hostile) is None
        (hostile / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\nversion = "9.9.9"\n')
        assert app_version(hostile) is None
        bus = hostile / "crates/crabby-agent/tests"
        bus.mkdir(parents=True)
        (bus / "bus.rs").write_text(
            "// assert_eq!(reg.descriptors().len(), 761)\n"
            "assert_eq!(reg.descriptors().len(), 999);\n")
        assert catalog_size(hostile) == 999
        (bus / "bus.rs").write_text(
            "assert_eq!(reg.descriptors().len(), 761);\n"
            "assert_eq!(reg.descriptors().len(), 999);\n")
        assert catalog_size(hostile) is None
        for bad in ("id\tb\td\tgroup\nonlyonefield\n",
                    "id\tb\td\tgroup\na\tb\tc\tapps\na\tb\tc\tapps\n",
                    "id\tb\td\tgroup\na\tb\tc\t apps\n"):
            (hostile / "packaging/suite-apps.tsv").write_text(bad)
            try:
                suite_group_counts(hostile)
            except OSError:
                pass
            else:
                raise AssertionError(f"suite TSV accepted: {bad!r}")
        for rel in _LINK_DOCS:
            (hostile / rel).write_text("")
        (hostile / "docs/GUIDE.md").write_text(
            "# Guide\n## Getting Started\n")
        (hostile / "README.md").write_text(
            "[x](../../etc/passwd) [y](/etc/passwd) [z][r]\n"
            "[r]: docs/GONE.md\n"
            '<a href="docs/GONE2.md">h</a> '
            "[g](docs/GUIDE.md#Getting-Started)\n")
        (hostile / "docs/releases/notes.md").write_text(
            "[gone](../GONE.md)\n")
        problems = relative_link_problems(hostile)
        # traversal, absolute, reference, HTML, anchor case,
        # subdir doc
        assert len(problems) == 6, problems
        for rel in _DOCS:
            (hostile / rel).parent.mkdir(parents=True, exist_ok=True)
            (hostile / rel).write_text("")
        (hostile / "SECURITY.md").write_text("")
        (hostile / "CONTRIBUTORS.md").write_text("")
        (hostile / "README.md").write_text(
            "https://github.com/crabbyfiles/crabbyfiles/blob/"
            "main/../../etc/passwd "
            "https://github.com/oldowner/CrabbyFiles/releases "
            "git@github.com:oldowner/crabbyfiles.git\n")
        problems = github_url_problems(hostile)
        assert len(problems) == 3, problems
        (hostile / "README.md").write_text(
            "`'packaging/gone.py'` `./packaging/gone2.py`\n")
        assert len(doc_path_problems(hostile)) == 2
        problems = _download_section_problems(
            "DL",
            "## Download\nnotcrabbyfiles-windows-x64.zip.bak "
            "crabbyfiles-linux-x86_64.zip.bak "
            "crabbyfiles-macos-arm64.zip.bak SHA256SUMS.txt.bak "
            "notsha256sum builds are not unsigned, signed\n",
            "0.2.0")
        assert len(problems) == 6, problems
        shots_dir = hostile / "screenshots/apps/demo"
        shots_dir.mkdir(parents=True)
        (shots_dir / "a.png").write_bytes(_MINIMAL_PNG)
        (shots_dir / "b.PNG").write_bytes(_MINIMAL_PNG)
        gallery = (
            "- [apps/demo](#x) — 99 shots.\n"
            "- [apps/demo](#x) — 2 shots.\n"
            '<img src="apps/demo/a.png">\n'
            "<img src='apps/demo/b.PNG'>\n")
        problems = gallery_index_problems(hostile, gallery)
        assert len(problems) == 2, problems  # duplicate + stale TOC
        if hasattr(os, "mkfifo"):
            os.mkfifo(shots_dir / "c.png")
            try:
                screenshot_count(hostile)
            except OSError:
                pass
            else:
                raise AssertionError("fifo counted as screenshot")
        tpl = hostile / ".github/ISSUE_TEMPLATE"
        tpl.mkdir(parents=True)
        (tpl / "config.yml").write_text("contact_links:\n")
        (tpl / "bug.yaml").write_text(
            "name: B\ndescription: d\nbody:\n"
            '  - type: input\n    id: "v" # c\n'
            '  - type: input\n    id: "v"\n')
        (hostile / ".github/pull_request_template.md").write_text(
            "docs/../README.md\n")
        problems = github_template_problems(hostile)
        assert len(problems) == 2, problems
        (hostile / "crates/empty").mkdir()
        assert crate_count(hostile) == 1  # only crates/app
        (hostile / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["crates/app", "crates/app"]\n')
        try:
            workspace_members(hostile)
        except OSError:
            pass
        else:
            raise AssertionError("duplicate members accepted")
        if hasattr(os, "symlink"):
            (hostile / "target.md").write_text("outside claims\n")
            os.symlink(hostile / "target.md", hostile / "link.md")
            try:
                read_text_bounded(hostile / "link.md")
            except OSError:
                pass
            else:
                raise AssertionError("symlinked doc read accepted")
        # Round-26 false-greens: empty PNG counted, titled
        # link to a missing doc, [dependencies.evil] table
        # form, assert quoted in a string, claim parked in
        # an HTML comment.
        (shots_dir / "empty.png").write_bytes(b"")
        try:
            screenshot_count(hostile)
        except OSError:
            pass
        else:
            raise AssertionError("empty PNG counted")
        (shots_dir / "empty.png").unlink()
        for rel in _LINK_DOCS:
            (hostile / rel).write_text("")
        for doc in (hostile / "docs").rglob("*.md"):
            doc.write_text("")
        (hostile / "README.md").write_text(
            '[x](docs/GONE.md "title") <a href=docs/GONE2.md>h</a>\n')
        assert len(relative_link_problems(hostile)) == 2
        assert _manifest_external_deps(
            "[dependencies.evil]\nversion = \"1\"\n") == {"evil"}
        assert _manifest_external_deps(
            "[dependencies.local]\npath = \"../local\"\n") == set()
        (bus / "bus.rs").write_text(
            'let s = "assert_eq!(reg.descriptors().len(), 761)";\n')
        assert catalog_size(hostile) is None
        (hostile / "claim.md").write_text(
            "<!-- **761 typed actions** -->\nvisible\n")
        assert "761" not in read_md_bounded(hostile / "claim.md")
    return True


if __name__ == "__main__":
    args = sys.argv[1:]
    # --root exists so packaging/test-checker-mutations.py can
    # run seeded false-green mutations against a fixture
    # tree, like every other packaging checker. Strict like
    # the rest: repeated/empty/flag-shaped values refuse rc2.
    root = ROOT
    if args[:1] == ["--root"]:
        if len(args) != 2 or not args[1] \
                or args[1].startswith("-"):
            print("usage: check-release-facts.py "
                  "[--self-test | --root DIR]", file=sys.stderr)
            sys.exit(2)
        root = pathlib.Path(args[1])
        args = []
    if args not in ([], ["--self-test"]):
        print("usage: check-release-facts.py "
              "[--self-test | --root DIR]", file=sys.stderr)
        sys.exit(2)
    try:
        if args == ["--self-test"]:
            self_test()
            print("check-release-facts self-test: OK")
        problems = check(root)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
    for p in problems:
        print(f"release-facts drift: {p}")
    if problems:
        sys.exit(1)
    print(
        f"release facts OK: catalog {catalog_size(root)} typed actions, "
        f"suite {suite_rows(root)} rows, {screenshot_count(root)} screenshots, "
        f"{crate_count(root)} crates, draft notes labelled unpublished"
    )
