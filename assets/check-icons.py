#!/usr/bin/env python3
"""Pin the shipped icon assets to their size/inventory claims.

Installers ship assets/icons/crabbyfiles-<N>.png (Linux hicolor
sizes, AUR, Nix), assets/icons/crabbyfiles.ico (Windows), and
assets/icons/suite/crabby-<slug>.svg (per-app desktop icons,
generated from crates/crabby-suite-ui/src/icons.rs). Nothing
verified that a re-export kept the claimed size, that the ICO
still embeds the same PNGs, or that the suite SVG set still
matches the SUITE_ICONS catalog it is generated from. This
checker (stdlib only) asserts:

- every crabbyfiles-<N>.png is a structurally whole PNG (chunk
  CRCs, IDAT, IEND at EOF; the 512 rung is not in the ICO, so a
  truncation after IHDR passed on dims alone) of exactly NxN,
  and the size set is the documented hicolor ladder;
- crabbyfiles.ico is a valid ICO whose entries are exactly the
  PNG ladder up to 256, each entry byte-identical to the
  corresponding crabbyfiles-<N>.png (512 stays PNG-only);
- assets/icon.svg and every suite SVG are well-formed XML with
  a numeric viewBox (suite: 0 0 64 64 per the suite README),
  no <script>, and no external references (href/src in either
  quote style, CSS url(...)/@import; only internal #fragment
  refs allowed, xmlns is not a reference);
- the suite SVG inventory is exactly crabby-<slug>.svg for the
  slugs in SUITE_ICONS in icons.rs, no missing/extra files.

What this cannot prove: that the artwork matches the runtime
glyphs (regenerate with gen-suite-icons; visual review), or
that any OS renders them correctly on real hardware.

Usage: check-icons.py [--root DIR]   (default: repo root)
Exit 1 listing every problem; exit 2 on bad arguments.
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
LADDER = (16, 24, 32, 48, 64, 128, 256, 512)


def png_dims(data):
    if len(data) < 33 or not data.startswith(PNG_SIG) \
            or data[12:16] != b"IHDR":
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


def svg_problems(path, rel, want_view_box=None):
    problems = []
    try:
        root_el = ET.parse(path).getroot()
    except ET.ParseError as e:
        return [f"{rel}: SVG not well-formed: {e}"]
    view_box = root_el.get("viewBox")
    if not view_box:
        problems.append(f"{rel}: SVG has no viewBox")
    else:
        parts = view_box.replace(",", " ").split()
        try:
            nums = [float(p) for p in parts]
            if len(nums) != 4:
                raise ValueError
        except ValueError:
            problems.append(
                f"{rel}: viewBox {view_box!r} is not four numbers")
        else:
            if want_view_box and tuple(nums) != want_view_box:
                problems.append(
                    f"{rel}: viewBox {view_box!r}, expected "
                    f"{' '.join(f'{n:g}' for n in want_view_box)}")
    text = read_text_bounded(path, errors="replace")
    if "<script" in text.lower():
        problems.append(f"{rel}: SVG contains <script>")
    refs = re.findall(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", text)
    refs += re.findall(r"""url\(\s*["']?([^"')]+)["']?\s*\)""", text)
    refs += re.findall(r"""@import\s+(?:url\()?\s*["']([^"']+)["']""",
                       text)
    for ref in refs:
        if not ref.strip().startswith("#"):
            problems.append(
                f"{rel}: SVG external reference {ref!r} "
                "(only internal #fragment refs allowed)")
    return problems


def check(root):
    problems = []
    icons = root / "assets" / "icons"
    if not icons.is_dir():
        return [f"{icons}: missing icons directory"]

    png_bytes = {}
    for n in LADDER:
        p = icons / f"crabbyfiles-{n}.png"
        rel = p.relative_to(root)
        if not p.is_file():
            problems.append(f"{rel}: missing from icon ladder")
            continue
        data = read_bytes_bounded(p)
        png_bytes[n] = data
        if png_dims(data) != (n, n):
            problems.append(
                f"{rel}: filename claims {n}x{n} but PNG dims are "
                f"{png_dims(data)}")
        if png_problem(data) is not None:
            problems.append(f"{rel}: {png_problem(data)}")
    for p in sorted(icons.iterdir()):
        if p.is_file() and p.suffix.lower() in (".png", ".svg", ".ico") \
                and p.suffix not in (".png", ".svg", ".ico"):
            problems.append(
                f"{p.relative_to(root)}: uppercase extension "
                f"{p.suffix!r} (packaging matches lowercase)")
    for p in sorted(icons.glob("crabbyfiles-*.png")):
        m = re.fullmatch(r"crabbyfiles-(\d+)\.png", p.name)
        if not m or int(m.group(1)) not in LADDER:
            problems.append(
                f"{p.relative_to(root)}: size not in documented "
                f"ladder {LADDER}")

    ico_path = icons / "crabbyfiles.ico"
    if not ico_path.is_file():
        problems.append("assets/icons/crabbyfiles.ico: missing")
    else:
        ico = read_bytes_bounded(ico_path)
        if len(ico) < 6 or ico[:4] != b"\x00\x00\x01\x00":
            problems.append("assets/icons/crabbyfiles.ico: bad header")
        else:
            count = struct.unpack("<H", ico[4:6])[0]
            want = [n for n in LADDER if n <= 256]
            if count != len(want):
                problems.append(
                    f"assets/icons/crabbyfiles.ico: {count} entries, "
                    f"expected {len(want)} (ladder up to 256)")
            seen = []
            for i in range(count):
                entry = ico[6 + i * 16:22 + i * 16]
                if len(entry) < 16:
                    problems.append(
                        "assets/icons/crabbyfiles.ico: truncated entry")
                    break
                size_px = entry[0] or 256
                seen.append(size_px)
                if (entry[1] or 256) != size_px:
                    problems.append(
                        f"assets/icons/crabbyfiles.ico: entry {i} not "
                        f"square ({size_px}x{entry[1] or 256})")
                nbytes, offset = struct.unpack("<II", entry[8:16])
                data = ico[offset:offset + nbytes]
                if png_problem(data) is not None:
                    problems.append(
                        f"assets/icons/crabbyfiles.ico: entry "
                        f"{size_px}px {png_problem(data)}")
                elif png_dims(data) != (size_px, size_px):
                    problems.append(
                        f"assets/icons/crabbyfiles.ico: entry "
                        f"{size_px}px embeds PNG dims {png_dims(data)}")
                elif size_px in png_bytes and data != png_bytes[size_px]:
                    problems.append(
                        f"assets/icons/crabbyfiles.ico: entry "
                        f"{size_px}px differs from "
                        f"crabbyfiles-{size_px}.png (stale ICO?)")
            if sorted(seen) != want:
                problems.append(
                    f"assets/icons/crabbyfiles.ico: entry sizes "
                    f"{sorted(seen)}, expected {want}")

    icon_svg = root / "assets" / "icon.svg"
    if not icon_svg.is_file():
        problems.append("assets/icon.svg: missing")
    else:
        problems += svg_problems(icon_svg, "assets/icon.svg")

    icons_rs = root / "crates/crabby-suite-ui/src/icons.rs"
    suite = icons / "suite"
    if not icons_rs.is_file():
        problems.append(f"{icons_rs.relative_to(root)}: missing")
    elif not suite.is_dir():
        problems.append("assets/icons/suite: missing directory")
    else:
        text = read_text_bounded(icons_rs)
        m = re.search(r"pub const SUITE_ICONS.*?\n\];", text, re.S)
        slugs = re.findall(r'slug:\s*"([\w-]+)"', m.group(0)) if m else []
        if not slugs:
            problems.append(
                "crates/crabby-suite-ui/src/icons.rs: no SUITE_ICONS "
                "slugs parsed")
        if len(slugs) != len(set(slugs)):
            problems.append(
                "crates/crabby-suite-ui/src/icons.rs: duplicate "
                "SUITE_ICONS slugs")
        want = {f"crabby-{s}.svg" for s in slugs}
        have = {p.name for p in suite.glob("*.svg")}
        for p in sorted(suite.iterdir()):
            if p.is_file() and p.suffix.lower() == ".svg" \
                    and p.suffix != ".svg":
                problems.append(
                    f"assets/icons/suite/{p.name}: uppercase "
                    "extension (packaging matches lowercase)")
        for name in sorted(want - have):
            problems.append(
                f"assets/icons/suite/{name}: in SUITE_ICONS but "
                f"missing on disk (regenerate gen-suite-icons)")
        for name in sorted(have - want):
            problems.append(
                f"assets/icons/suite/{name}: on disk but not in "
                f"SUITE_ICONS (stale generated file?)")
        for name in sorted(have & want):
            problems += svg_problems(
                suite / name, f"assets/icons/suite/{name}",
                want_view_box=(0, 0, 64, 64))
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
            print(f"check-icons: unknown or incomplete argument "
                  f"{argv[i]!r} (usage: check-icons.py [--root DIR])")
            return 2
    problems = check(root)
    if problems:
        print("check-icons: FAIL")
        for p in problems:
            print(f"  - {p}")
        return 1
    n_suite = len(list((root / "assets/icons/suite").glob("*.svg")))
    print(f"check-icons: OK ({len(LADDER)} ladder PNGs, ICO entries "
          f"byte-identical, {n_suite} suite SVGs match SUITE_ICONS)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
