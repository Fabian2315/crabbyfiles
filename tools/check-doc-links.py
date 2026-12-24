#!/usr/bin/env python3
"""Check local Markdown links and heading anchors in CrabbyFiles docs.

Usage: python3 tools/check-doc-links.py
Run from anywhere; the repository root is relative to this script.
Reports file:line -> target (reason), and exits 1 for broken links.
Checks inline links/images, reference definitions, ATX/setext headings and
explicit HTML anchors. Skips fenced/indented code, inline code and HTML
comments; does not fetch external URLs or check fragments in non-Markdown
assets. This is a local Markdown check, not a full CommonMark renderer.
"""

import html
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent
MAX_READ_BYTES = 8 * 1024 * 1024
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
ATX = re.compile(r"^ {0,3}#{1,6}(?:[ \t]+|$)(.*)$")
SETEXT = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
REFERENCE = re.compile(r"^ {0,3}\[(?!\^)[^\]\n]+\]:[ \t]*(?:<([^>]+)>|(\S+))")
EXPLICIT_ANCHOR = re.compile(
    r'<a\b[^>]*?\b(?:id|name)\s*=\s*["\']([^"\']+)["\']', re.I
)
BACKTICK_RUN = re.compile(r"`+")
QUOTE_PREFIX = re.compile(r" {0,3}>[ \t]?")
ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")


def within(root, path):
    """Return a resolved path only when it stays inside the repository."""
    try:
        resolved = path.resolve()
        return resolved if resolved.is_relative_to(root) else None
    except (OSError, RuntimeError, ValueError):
        return None


def read_text(path):
    """Bound reads and reject devices/FIFOs rather than following hostile input."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_READ_BYTES + 1)
        if len(data) > MAX_READ_BYTES:
            raise OSError("Markdown file exceeds 8 MiB")
        return data.decode("utf-8")
    finally:
        os.close(fd)


def visible_lines(text):
    """Yield numbered non-code lines; mask comments rather than moving lines."""
    fence = None
    fence_quote_depth = 0
    comment = False
    for number, raw in enumerate(text.splitlines(), 1):
        offset, quote_depth = 0, 0
        while (prefix := QUOTE_PREFIX.match(raw, offset)) is not None:
            offset = prefix.end()
            quote_depth += 1
        line = raw[offset:]
        # A fenced block inside a quote ends when that quote ends; a closer
        # nested more deeply in quoted code is literal text, not a closer.
        if fence and quote_depth < fence_quote_depth:
            fence = None
        if fence:
            closing = FENCE.match(line)
            if (quote_depth == fence_quote_depth and closing
                    and closing[1][0] == fence[0]
                    and len(closing[1]) >= len(fence) and not closing[2].strip()):
                fence = None
            yield number, ""
            continue

        # A comment can begin/end inline or span several lines. Scan by offset
        # so a line containing many comments is still linear.
        parts, offset = [], 0
        masked = strip_code(line)
        while offset < len(line):
            if comment:
                end = line.find("-->", offset)
                if end < 0:
                    break
                offset = end + 3
                comment = False
            else:
                start = masked.find("<!--", offset)
                if start < 0:
                    parts.append(line[offset:])
                    break
                parts.append(line[offset:start])
                offset = start + 4
                comment = True
        line = "".join(parts)
        opening = FENCE.match(line)
        if opening and not (opening[1][0] == "`" and "`" in opening[2]):
            fence = opening[1]
            fence_quote_depth = quote_depth
            yield number, ""
        elif line.startswith(("    ", "\t")):
            yield number, ""
        else:
            yield number, line


def code_spans(line):
    """Yield paired code-span offsets and delimiter width in linear time."""
    runs = list(BACKTICK_RUN.finditer(line))
    last, next_equal = {}, {}
    for index in range(len(runs) - 1, -1, -1):
        size = len(runs[index][0])
        if size in last:
            next_equal[index] = last[size]
        last[size] = index
    index = 0
    while index < len(runs):
        end = next_equal.get(index)
        if end is None:
            index += 1
            continue
        yield runs[index].start(), runs[end].end(), len(runs[index][0])
        index = end + 1


def strip_code(line):
    """Mask code spans without quadratic backtracking on unmatched backticks."""
    parts, offset = [], 0
    for start_pos, end_pos, _ in code_spans(line):
        parts.extend((line[offset:start_pos], " " * (end_pos - start_pos)))
        offset = end_pos
    parts.append(line[offset:])
    return "".join(parts)


def plain_heading(text):
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]*>", "", text)
    text = html.unescape(ESCAPE.sub(r"\1", text))
    # Strip paired underscore emphasis, but keep literal snake_case.
    return re.sub(r"(?<!\w)(_+)([^_]+)\1(?!\w)", r"\2", text)


def heading_slug(heading):
    """GitHub-style slug: lowercase visible heading text, remove punctuation,
    preserve Unicode letters/numbers/marks, underscores and hyphens.
    """
    parts, offset = [], 0
    for start, end, width in code_spans(heading):
        parts.append(plain_heading(heading[offset:start]))
        literal = heading[start + width:end - width]
        if literal.startswith(" ") and literal.endswith(" ") and literal.strip():
            literal = literal[1:-1]
        parts.append(literal)
        offset = end
    parts.append(plain_heading(heading[offset:]))
    chars = []
    for char in "".join(parts).strip().lower():
        if char.isspace():
            chars.append("-")
        elif char in "-_" or unicodedata.category(char)[0] in "LNM":
            chars.append(char)
    return "".join(chars)


def anchors(text):
    claimed = set()
    next_suffix = {}
    explicit = set()
    previous = ""
    for _, line in visible_lines(text):
        # Explicit anchors do not consume heading slug suffixes.
        explicit.update(EXPLICIT_ANCHOR.findall(strip_code(line)))
        match = ATX.match(line)
        if match:
            heading = re.sub(r"[ \t]+#+[ \t]*$", "", match[1])
        elif SETEXT.match(line) and previous.strip() and not ATX.match(previous):
            heading = previous.strip()
        else:
            previous = line
            continue
        previous = ""
        base = heading_slug(heading)
        if not base:
            continue
        slug = base
        suffix = next_suffix.get(base, 1)
        while slug in claimed:
            slug = f"{base}-{suffix}"
            suffix += 1
        next_suffix[base] = suffix
        claimed.add(slug)
    return claimed | explicit


def destination(line, start):
    """Read a Markdown destination, including escaped/nested parentheses.
    Optional link titles are not part of the target. Malformed links are ignored.
    """
    index = start
    while index < len(line) and line[index].isspace():
        index += 1
    if index >= len(line):
        return None
    if line[index] == "<":
        end = line.find(">", index + 1)
        if end < 0:
            return None
        target, index = line[index + 1:end], end + 1
    else:
        first, depth = index, 0
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                if depth == 0:
                    break
                depth -= 1
            elif char.isspace() and depth == 0:
                break
            index += 1
        if depth:
            return None
        target = line[first:index]
    if index >= len(line):
        return None
    while index < len(line) and line[index].isspace():
        index += 1
    tail = line[index:]
    if tail.startswith(")"):
        return ESCAPE.sub(r"\1", target), index + 1
    # Conventional quoted or parenthesized Markdown link title.
    title = re.match(r'^(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\((?:\\.|[^)\\])*\))\s*\)', tail)
    if title:
        return ESCAPE.sub(r"\1", target), index + title.end()
    return None


def links(text):
    for number, line in visible_lines(text):
        line = strip_code(line)
        ref = REFERENCE.match(line)
        if ref:
            yield number, ESCAPE.sub(r"\1", ref[1] if ref[1] is not None else ref[2])
            continue
        index, brackets = 0, 0
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if char == "[":
                brackets += 1
            elif char == "]" and brackets:
                brackets -= 1
                if line[index + 1:index + 2] == "(":
                    parsed = destination(line, index + 2)
                    if parsed is not None:
                        target, index = parsed
                        yield number, target
                        continue
            index += 1


def resolve_link(root, source, target, anchor_cache):
    try:
        parsed = urlsplit(html.unescape(target))
        if parsed.scheme or parsed.netloc or target.startswith("//"):
            return None
        path, fragment = unquote(parsed.path), unquote(parsed.fragment)
        if not path:
            candidate = source
        elif path.startswith("/"):
            candidate = root / path.lstrip("/")
        else:
            candidate = source.parent / path

        resolved = within(root, candidate)
        if resolved is None:
            return "path escapes repository or is invalid"
        if not resolved.exists():
            return "file or directory does not exist"
        if fragment and resolved.suffix.lower() == ".md" and resolved.is_file():
            if resolved not in anchor_cache:
                anchor_cache[resolved] = anchors(read_text(resolved))
            if fragment not in anchor_cache[resolved]:
                return f"anchor #{fragment} does not exist"
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        return f"invalid or unreadable target: {error}"
    return None


def check(root):
    root = root.resolve()
    sources = [root / "README.md", root / "CONTRIBUTING.md"]
    sources.extend(sorted((root / "docs").rglob("*.md")))
    broken = []
    anchor_cache = {}
    for source in sources:
        relative = source.relative_to(root).as_posix()
        resolved = within(root, source)
        if resolved is None:
            broken.append((relative, 1, str(source.name), "source escapes repository"))
            continue
        try:
            text = read_text(resolved)
        except (OSError, UnicodeError, ValueError) as error:
            broken.append((relative, 1, relative, f"cannot read Markdown: {error}"))
            continue
        anchor_cache[resolved] = anchors(text)
        for number, target in links(text):
            reason = resolve_link(root, resolved, target, anchor_cache)
            if reason:
                broken.append((relative, number, target, reason))
    return sorted(broken)


def main():
    broken = check(ROOT)
    for path, number, target, reason in broken:
        print(f"{path}:{number} -> {target} ({reason})")
    if broken:
        print(f"{len(broken)} broken local Markdown link(s).")
        return 1
    print("Local Markdown links and anchors are valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
