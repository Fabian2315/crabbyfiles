#!/usr/bin/env python3
"""Pin the brand kit's factual claims to the assets on disk.

brand/README.md and the asset filenames carry size claims that
external surfaces depend on exactly: GitHub's social preview
(1280x640), the website OG/Twitter card (1200x630), profile
avatars (800x800), and the icon rasters (256/512/1024). A
re-export at the wrong size would silently break those uploads,
and nothing verified them. This checker (stdlib only, no image
library) asserts:

- every PNG under brand/ is a structurally whole PNG (chunk
  CRCs, IDAT present, IEND exactly at EOF -- a file truncated
  after IHDR used to pass on dims alone) whose IHDR dimensions
  match any size claim in its filename (-NNN = square NNN,
  -WxH = exact); uppercase .PNG/.SVG extensions are flagged
  rather than invisible to the inventory;
- the README social table's Size column matches the actual
  dimensions of the file it names;
- the README inventory tables and the files on disk agree
  (backticked names in table rows only -- a prose mention does
  not count -- including the `-512.png` / `.png` shorthand
  rows, expand to real files; every asset on disk is listed;
  a basename shared by two subdirectories is ambiguous and
  must be listed by brand-relative path instead);
- every SVG is well-formed XML with a numeric viewBox, carries
  no <script> and no external references (href/src in either
  quote style, CSS url(...) and @import; only internal #fragment
  refs allowed -- a relative <image href="other.png"> is just as
  external as an https one), so the vector stays self-contained;
- each *lockup* PNG is exactly 2x its SVG viewBox, so the
  raster and vector lockups cannot drift apart in aspect
  (scoped to lockups: a future 1x raster/vector pair elsewhere
  is not forced to 2x).

What this cannot prove: that the artwork itself is unchanged or
on-brand (colors/clear space are BRAND_GUIDELINES.md, human
review), or that anyone uploaded the social preview/avatar --
those uploads are manual and Roshan-gated; this only keeps the
in-repo assets honest.

Usage: check-brand.py [--root DIR]   (default: repo root)
Exit 1 listing every problem found.
"""
import os
import stat
import pathlib
import re
import binascii
import struct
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
import xml.etree.ElementTree as ET

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def png_dims(path):
    data = read_bytes_bounded(path)
    if png_problem(data) is not None or data[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", data[16:24])


def png_problem(data):
    """Structural PNG validation beyond the IHDR dims claim.

    Dims-only checking passed a file truncated right after IHDR
    (33 bytes, no image data) and any trailing polyglot bytes.
    Walk the chunks: CRC32 each, IHDR first, at least one IDAT,
    IEND last and exactly at EOF."""
    if len(data) < 33 or not data.startswith(PNG_SIG):
        return "not a valid PNG (signature/IHDR)"
    pos, seen_idat, first = 8, False, True
    while pos < len(data):
        if pos + 12 > len(data):
            return "truncated PNG chunk"
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if end > len(data):
            return f"truncated PNG {kind!r} chunk"
        crc = struct.unpack(">I", data[end - 4:end])[0]
        if binascii.crc32(data[pos + 4:end - 4]) & 0xffffffff != crc:
            return f"PNG {kind.decode('latin1')} chunk CRC mismatch"
        if first and kind != b"IHDR":
            return "first PNG chunk is not IHDR"
        if kind == b"IDAT":
            seen_idat = True
        if kind == b"IEND":
            if end != len(data):
                return "trailing bytes after PNG IEND"
            return None if seen_idat else "PNG has no IDAT"
        first = False
        pos = end
    return "PNG has no IEND"


def readme_inventory(readme):
    """Expand backticked asset names in the README tables.

    Rows use shorthands: `crabbyfiles-icon-256.png` / `-512.png`
    and `crabbyfiles-lockup-dark.svg` / `.png`. A token starting
    with '-' replaces the trailing -<segment> of the previous
    full name; a token that is only an extension swaps the
    previous name's extension.
    """
    names = []
    prev = None
    # Table rows only: a prose mention must not mask a missing
    # inventory row.
    rows = "\n".join(line for line in readme.splitlines()
                      if line.lstrip().startswith("|"))
    for tok in re.findall(r"`([^`]+)`", rows):
        tok = tok.strip()
        if re.fullmatch(r"-[\w.-]+\.(?:png|svg)", tok) and prev:
            stem = re.sub(r"-[^-.]+(\.\w+)$", "", prev)
            names.append(stem + tok)
        elif re.fullmatch(r"[\w./-]+\.(?:png|svg)", tok):
            names.append(tok)
            prev = tok
        elif re.fullmatch(r"\.(?:png|svg)", tok) and prev:
            names.append(re.sub(r"\.\w+$", tok, prev))
    return names


def check(root):
    problems = []
    brand = root / "brand"
    if not brand.is_dir():
        return [f"{brand}: missing brand directory"]
    assets = sorted(p for p in brand.rglob("*")
                    if p.is_file() and p.suffix.lower() in (".png", ".svg"))
    for p in assets:
        if p.suffix not in (".png", ".svg"):
            problems.append(
                f"{p.relative_to(root)}: uppercase extension "
                f"{p.suffix!r} (inventory/packaging match lowercase)")
    assets = [p for p in assets if p.suffix in (".png", ".svg")]
    if not assets:
        problems.append("brand/: no png/svg assets found")

    dims = {}
    for p in assets:
        rel = p.relative_to(root)
        if p.suffix == ".png":
            d = png_dims(p)
            if d is None:
                problems.append(
                    f"{rel}: {png_problem(read_bytes_bounded(p))}")
                continue
            dims[p.relative_to(brand).as_posix()] = d
            m = re.search(r"-(\d+)x(\d+)\.png$", p.name)
            if m and d != (int(m.group(1)), int(m.group(2))):
                problems.append(
                    f"{rel}: filename claims {m.group(1)}x{m.group(2)}"
                    f" but PNG is {d[0]}x{d[1]}")
                continue
            m = re.search(r"-(\d+)\.png$", p.name)
            if m and d != (int(m.group(1)), int(m.group(1))):
                problems.append(
                    f"{rel}: filename claims {m.group(1)}x{m.group(1)}"
                    f" but PNG is {d[0]}x{d[1]}")
        else:
            try:
                tree = ET.parse(p)
            except ET.ParseError as e:
                problems.append(f"{rel}: SVG not well-formed: {e}")
                continue
            root_el = tree.getroot()
            view_box = root_el.get("viewBox")
            if not view_box:
                problems.append(f"{rel}: SVG has no viewBox")
            text = read_text_bounded(p, errors="replace")
            if "<script" in text.lower():
                problems.append(f"{rel}: SVG contains <script>")
            refs = re.findall(
                r"""(?:href|src)\s*=\s*["']([^"']+)["']""", text)
            refs += re.findall(
                r"""url\(\s*["']?([^"')]+)["']?\s*\)""", text)
            refs += re.findall(
                r"""@import\s+(?:url\()?\s*["']([^"']+)["']""", text)
            for ref in refs:
                if not ref.strip().startswith("#"):
                    problems.append(
                        f"{rel}: SVG external reference {ref!r} "
                        "(only internal #fragment refs allowed)")
            # Lockup raster must stay 2x the vector viewBox.
            png = p.with_suffix(".png")
            png_rel = png.relative_to(brand).as_posix()
            if view_box:
                parts = view_box.replace(",", " ").split()
                try:
                    if len(parts) != 4:
                        raise ValueError("not four numbers")
                    vw, vh = float(parts[2]), float(parts[3])
                except ValueError:
                    problems.append(
                        f"{rel}: viewBox {view_box!r} is not four "
                        f"numbers")
                else:
                    if "lockup" in p.stem and png_rel in dims and \
                            dims[png_rel] != (2 * vw, 2 * vh):
                        problems.append(
                            f"{rel}: viewBox {vw:g}x{vh:g} but "
                            f"{png.name} is {dims[png_rel][0]}x"
                            f"{dims[png_rel][1]} (expected 2x)")

    readme_path = brand / "README.md"
    if not readme_path.is_file():
        problems.append("brand/README.md: missing")
        return problems
    readme = read_text_bounded(readme_path)
    listed = readme_inventory(readme)
    on_disk = {p.relative_to(brand).as_posix() for p in assets}
    by_base = {}
    for rel in on_disk:
        by_base.setdefault(pathlib.PurePosixPath(rel).name,
                           []).append(rel)
    resolved = set()
    for name in listed:
        if name in on_disk:
            resolved.add(name)
        elif len(by_base.get(name, [])) == 1:
            resolved.add(by_base[name][0])
        elif by_base.get(name):
            problems.append(
                f"brand/README.md: {name} is ambiguous "
                f"({', '.join(sorted(by_base[name]))}); list the "
                f"brand-relative path")
        else:
            problems.append(
                f"brand/README.md: lists {name} but it is not on disk")
    for rel in sorted(on_disk - resolved):
        problems.append(
            f"brand/README.md: {rel} on disk but not listed")
    # Social table Size column: | `file.png` | WxH | ... |
    for name, w, h in re.findall(
            r"\|\s*`([\w./-]+\.png)`\s*\|\s*(\d+)[x×](\d+)\s*\|",
            readme):
        rel = name if name in dims else \
            (by_base[name][0] if len(by_base.get(name, [])) == 1
             else None)
        if rel in dims and dims[rel] != (int(w), int(h)):
            problems.append(
                f"brand/README.md: {name} size claim {w}x{h} but PNG"
                f" is {dims[rel][0]}x{dims[rel][1]}")
    return problems


def main(argv):
    root = pathlib.Path(__file__).resolve().parent.parent
    seen_root = False
    i = 0
    while i < len(argv):
        if (argv[i] == "--root" and i + 1 < len(argv)
                and not argv[i + 1].startswith("-") and not seen_root):
            root = pathlib.Path(argv[i + 1])
            seen_root = True
            i += 2
        else:
            print(f"check-brand: unknown or incomplete argument "
                  f"{argv[i]!r} (usage: check-brand.py [--root DIR])")
            return 2
    problems = check(root)
    if problems:
        print("check-brand: FAIL")
        for p in problems:
            print(f"  - {p}")
        return 1
    n = len(list((root / "brand").rglob("*.png"))) \
        + len(list((root / "brand").rglob("*.svg")))
    print(f"check-brand: OK ({n} assets, size/inventory claims exact)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
