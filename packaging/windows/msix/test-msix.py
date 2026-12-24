#!/usr/bin/env python3
"""Static checks for the MSIX manifest template + build script.

Runs anywhere (Linux CI included): no MakeAppx needed. The actual
pack proof is .github/workflows/msix.yml on windows-latest.

Proof round 15b (hostile/false-green depth): validation is
structural, not substring-based. The manifest must match an exact
element/attribute/namespace shape (duplicates, extra elements,
wrong-namespace capabilities, comment-masked protocol/tokens and
reordered sections all fail); build-msix.ps1 pins must appear on
active (non-comment) lines with exact critical lines (a commented
-out validation, a removed exit-code check, swapped substitution
variables or ErrorActionPreference=Continue all fail); the app
version is read from Cargo.toml's [package] section only.

Every run also executes seeded-defect self-tests: each seed
mutates one input in memory and must make validate() fail, and
positive controls must keep passing. A seed whose anchor text no
longer exists fails loudly instead of silently testing nothing.
Static only: this cannot prove MakeAppx/Store acceptance, real
Windows install, or DLL/COM behaviour in the MSIX container.
"""
import os
import pathlib
import re
import stat
import struct
import sys
import xml.etree.ElementTree as ET

if len(sys.argv) > 1:
    print("usage: test-msix.py", file=sys.stderr)
    sys.exit(2)

ROOT = pathlib.Path(__file__).resolve().parents[3]
MSIX = ROOT / "packaging" / "windows" / "msix"
MAX_READ_BYTES = 8 * 1024 * 1024

F = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
UAP = "http://schemas.microsoft.com/appx/manifest/uap/windows10"
RESCAP = ("http://schemas.microsoft.com/appx/manifest/foundation/"
          "windows10/restrictedcapabilities")
DESKTOP = "http://schemas.microsoft.com/appx/manifest/desktop/windows10"
TOKENS = ("{{IDENTITY_NAME}}", "{{PUBLISHER}}",
          "{{PUBLISHER_DISPLAY_NAME}}", "{{VERSION}}")
ASSETS = {  # file -> (width, height) build-msix.ps1 must generate
    "StoreLogo.png": (50, 50),
    "Square44x44Logo.png": (44, 44),
    "Square71x71Logo.png": (71, 71),
    "Square150x150Logo.png": (150, 150),
    "Square310x310Logo.png": (310, 310),
    "Wide310x150Logo.png": (310, 150),
    "SplashScreen.png": (620, 300),
}


def read_bytes_bounded(path):
    """Bounded regular-file read: a fifo/oversized file in the
    checked tree must refuse cleanly, never hang or load whole.
    Raises OSError; callers record a failure."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"refusing to read non-regular file: {path}")
        chunks, total = [], 0
        while total < MAX_READ_BYTES + 1:
            chunk = os.read(fd, min(65536,
                                    MAX_READ_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_READ_BYTES:
            raise OSError(f"file exceeds {MAX_READ_BYTES} bytes: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_text_bounded(path):
    return read_bytes_bounded(path).decode("utf-8")


def q(ns, tag):
    return f"{{{ns}}}{tag}"


def active_ps_lines(script):
    """PowerShell lines that can execute: drop <# #> block comments
    and #-comment lines, so a commented-out validation or exit
    check cannot satisfy a text pin."""
    out, in_block = [], False
    for line in script.splitlines():
        s = line.strip()
        if in_block:
            if "#>" in s:
                in_block = False
            continue
        if s.startswith("<#"):
            if "#>" not in s[2:]:
                in_block = True
            continue
        if s.startswith("#"):
            continue
        out.append(line)
    return out


def validate(inp):
    """inp: dict tpl/script/readme/cargo/wf (str), icon (bytes).
    Returns list of (ok, msg)."""
    res = []

    def check(cond, msg):
        res.append((bool(cond), msg))

    tpl, script = inp["tpl"], inp["script"]
    readme, cargo, wf, icon = (inp["readme"], inp["cargo"],
                               inp["wf"], inp["icon"])

    # ---- Manifest: comment-stripped raw checks first, so nothing
    # required can hide inside an XML comment.
    tpl_nc = re.sub(r"<!--.*?-->", "", tpl, flags=re.S)
    check("<!--" not in tpl_nc, "manifest comments balanced")
    check("<!DOCTYPE" not in tpl_nc,
          "manifest has no DOCTYPE/DTD (entity masking)")
    check(re.findall(r"<\?(?!xml[\s?])", tpl_nc) == [],
          "manifest has no processing instructions besides xml decl")
    for decl in (f'xmlns="{F}"', f'xmlns:uap="{UAP}"',
                 f'xmlns:rescap="{RESCAP}"',
                 f'xmlns:desktop="{DESKTOP}"'):
        check(decl in tpl_nc, f"manifest declares {decl}")
    for token in TOKENS:
        check(tpl_nc.count(token) == 1,
              f"token {token} exactly once outside comments")
    stripped = tpl_nc
    for token in TOKENS:
        stripped = stripped.replace(token, "")
    check("{{" not in stripped and "}}" not in stripped,
          "no stray/unknown {{...}} tokens in manifest")

    try:
        root = ET.fromstring(tpl)
    except ET.ParseError as exc:
        check(False, f"AppxManifest.xml.in is not well-formed XML: {exc}")
        return res
    check(root.tag == q(F, "Package"), "root is foundation Package")
    check(root.attrib == {"IgnorableNamespaces": "uap rescap desktop"},
          f"IgnorableNamespaces exact (got {root.attrib})")
    top = [c.tag for c in root]
    check(top == [q(F, t) for t in ("Identity", "Properties",
                                    "Dependencies", "Resources",
                                    "Applications", "Capabilities")],
          f"top-level elements exact+ordered (got {top})")
    allowed = {q(F, t) for t in (
        "Package", "Identity", "Properties", "DisplayName",
        "PublisherDisplayName", "Logo", "Description", "Dependencies",
        "TargetDeviceFamily", "Resources", "Resource", "Applications",
        "Application", "Extensions", "Capabilities", "Capability")}
    allowed |= {q(UAP, t) for t in ("VisualElements", "DefaultTile",
                                    "SplashScreen", "Extension",
                                    "Protocol")}
    allowed.add(q(RESCAP, "Capability"))
    tags = {e.tag for e in root.iter()}
    check(tags <= allowed,
          f"no unknown/extra elements (got {sorted(tags - allowed)})")

    def only(parent, ns, tag, what):
        kids = [c for c in parent if c.tag == q(ns, tag)] \
            if parent is not None else []
        check(len(kids) == 1, f"exactly one {what} (got {len(kids)})")
        return kids[0] if kids else None

    def kids_of(el):
        return [c.tag for c in el] if el is not None else []

    ident = only(root, F, "Identity", "Identity")
    check(ident is not None and ident.attrib == {
        "Name": "{{IDENTITY_NAME}}", "Publisher": "{{PUBLISHER}}",
        "Version": "{{VERSION}}", "ProcessorArchitecture": "x64"},
        f"Identity attrs exact tokens+x64 (got "
        f"{ident.attrib if ident is not None else None})")
    check(ident is not None and len(ident) == 0
          and not (ident.text or "").strip(), "Identity is empty")

    props = only(root, F, "Properties", "Properties")
    check(kids_of(props) == [q(F, t) for t in (
        "DisplayName", "PublisherDisplayName", "Logo", "Description")],
        "Properties children exact+ordered")
    ptext = {c.tag: (c.text or "") for c in props} if props is not None \
        else {}
    check(ptext.get(q(F, "DisplayName")) == "CrabbyFiles",
          "Properties DisplayName is CrabbyFiles")
    check(ptext.get(q(F, "PublisherDisplayName"))
          == "{{PUBLISHER_DISPLAY_NAME}}",
          "PublisherDisplayName is exactly its token")
    check(ptext.get(q(F, "Logo")) == r"Assets\StoreLogo.png",
          "Properties Logo is Assets\\StoreLogo.png")
    desc = ptext.get(q(F, "Description"), "")
    check(len(desc) >= 20 and "placeholder" not in desc.lower()
          and "todo" not in desc.lower(),
          "Description is real text, no placeholder")
    check(props is not None and all(c.attrib == {} and len(c) == 0
                                    for c in props),
          "Properties children have no attrs/children")

    deps = only(root, F, "Dependencies", "Dependencies")
    check(kids_of(deps) == [q(F, "TargetDeviceFamily")],
          "exactly one TargetDeviceFamily")
    tdf = deps[0] if deps is not None and len(deps) else None
    check(tdf is not None and tdf.attrib == {
        "Name": "Windows.Desktop", "MinVersion": "10.0.17763.0",
        "MaxVersionTested": "10.0.26100.0"},
        f"TargetDeviceFamily exact (got "
        f"{tdf.attrib if tdf is not None else None})")

    resources = only(root, F, "Resources", "Resources")
    check(kids_of(resources) == [q(F, "Resource")]
          and resources[0].attrib == {"Language": "en-us"},
          "exactly one Resource en-us")

    apps = only(root, F, "Applications", "Applications")
    app = only(apps, F, "Application", "Application")
    check(app is not None and app.attrib == {
        "Id": "CrabbyFiles", "Executable": "crabbyfiles.exe",
        "EntryPoint": "Windows.FullTrustApplication"},
        f"Application attrs exact (got "
        f"{app.attrib if app is not None else None})")
    check(kids_of(app) == [q(UAP, "VisualElements"),
                           q(F, "Extensions")],
          "Application children exact+ordered")
    ve = app[0] if app is not None and len(app) else None
    check(ve is not None and ve.attrib == {
        "DisplayName": "CrabbyFiles",
        "Description": "Fast Rust file explorer with nearby sharing",
        "BackgroundColor": "transparent",
        "Square150x150Logo": r"Assets\Square150x150Logo.png",
        "Square44x44Logo": r"Assets\Square44x44Logo.png"},
        f"VisualElements attrs exact (got "
        f"{ve.attrib if ve is not None else None})")
    check(kids_of(ve) == [q(UAP, "DefaultTile"),
                          q(UAP, "SplashScreen")],
          "VisualElements children exact+ordered")
    tile = ve[0] if ve is not None and len(ve) > 0 else None
    check(tile is not None and tile.attrib == {
        "Wide310x150Logo": r"Assets\Wide310x150Logo.png",
        "Square71x71Logo": r"Assets\Square71x71Logo.png",
        "Square310x310Logo": r"Assets\Square310x310Logo.png"},
        "DefaultTile logo attrs exact")
    splash = ve[1] if ve is not None and len(ve) > 1 else None
    check(splash is not None and splash.attrib == {
        "Image": r"Assets\SplashScreen.png"}, "SplashScreen exact")

    exts = app[1] if app is not None and len(app) > 1 else None
    check(kids_of(exts) == [q(UAP, "Extension")],
          "exactly one Extension (protocol only, no file assoc)")
    ext = exts[0] if exts is not None and len(exts) else None
    check(ext is not None and ext.attrib == {
        "Category": "windows.protocol"}, "Extension is windows.protocol")
    check(kids_of(ext) == [q(UAP, "Protocol")]
          and ext[0].attrib == {"Name": "crabby-share"}
          and len(ext[0]) == 0,
          "Protocol crabby-share exact (parsed, not comment text)")

    caps_el = only(root, F, "Capabilities", "Capabilities")
    caps = [(c.tag, c.get("Name")) for c in caps_el] \
        if caps_el is not None else []
    check(caps == [(q(RESCAP, "Capability"), "runFullTrust"),
                   (q(F, "Capability"), "privateNetworkClientServer")],
          f"capabilities exact incl. namespaces (got {caps})")
    check(caps_el is not None and all(
        c.attrib == {"Name": c.get("Name")} and len(c) == 0
        for c in caps_el), "capability elements bare")

    # ---- Source icon: real 512x512 PNG, not just a filename.
    check(len(icon) >= 24 and icon[:8] == b"\x89PNG\r\n\x1a\n"
          and icon[12:16] == b"IHDR"
          and struct.unpack(">II", icon[16:24]) == (512, 512),
          "source icon is a 512x512 PNG (IHDR)")

    # ---- App version from Cargo.toml [package] only: a comment or
    # dependency version must not mask the real one (build-msix.ps1
    # derives the same way; prerelease/workspace versions refuse).
    section, versions, pkg_name = None, [], None
    for line in cargo.splitlines():
        s = line.strip()
        m = re.match(r"\[(.+)\]\s*(?:#.*)?$", s)
        if m:
            section = m.group(1).strip()
            continue
        if section == "package" and not s.startswith("#"):
            vm = re.match(r'version\s*=\s*"([^"]*)"', s)
            if vm:
                versions.append(vm.group(1))
            nm = re.match(r'name\s*=\s*"([^"]*)"', s)
            if nm:
                pkg_name = nm.group(1)
    check(pkg_name == "crabbyfiles", "crates/app package name")
    check(len(versions) == 1,
          f"exactly one [package] version (got {versions})")
    vm = re.fullmatch(r"(\d{1,5})\.(\d{1,5})\.(\d{1,5})",
                      versions[0]) if versions else None
    check(vm is not None,
          f"[package] version is plain x.y.z (got {versions})")
    maj, minor, patch = (int(x) for x in vm.groups()) if vm else (0, 0, 0)
    msix_version = f"{max(maj, 1)}.{minor}.{patch}.0"
    check(re.fullmatch(r"[1-9]\d*\.\d+\.\d+\.0", msix_version)
          and max(maj, 1) <= 65535 and minor <= 65535
          and patch <= 65535,
          f"derived MSIX version {msix_version} satisfies Store rules")

    # ---- README facts (whitespace-normalized).
    flat = re.sub(r"\s+", " ", readme)
    check("(not the 40-binary suite)" in flat
          and not re.search(r"(?<!\d)39-binary", flat),
          "README says core-only, not the 40-binary suite")
    for needle in ("runFullTrust", "privateNetworkClientServer",
                   "unsigned", "placeholder"):
        check(needle.lower() in flat.lower(),
              f"README mentions {needle}")

    # ---- build-msix.ps1: active-line pins only.
    lines = active_ps_lines(script)
    active = "\n".join(lines)
    stripped_lines = [ln.strip() for ln in lines]

    def has(needle, what=None):
        check(needle in active, what or f"build-msix.ps1 active: {needle!r}")

    def has_line(exact, what=None):
        check(exact in stripped_lines,
              what or f"build-msix.ps1 line: {exact!r}")

    def before(first, second, what):
        check(first in active and second in active
              and active.index(first) < active.index(second), what)

    eap = [ln for ln in stripped_lines
           if re.match(r"\$ErrorActionPreference\s*=", ln)]
    check(eap == ['$ErrorActionPreference = "Stop"'],
          f"ErrorActionPreference Stop exactly once (got {eap})")
    check(not any(re.match(r"(exit|return)\b", ln)
                  for ln in lines if ln == ln.strip()),
          "no top-level exit/return masking later steps")
    for exact in (
        '[string]$IdentityName = "CrabbyFiles.Placeholder",',
        '[string]$Publisher = "CN=CrabbyFiles Placeholder",',
        '[string]$PublisherDisplayName = "CrabbyFiles Placeholder",',
        '$stubSuffix = if ($StubBinary) { "-stub" } else { "" }',
        '$msix = Join-Path $OutDir '
        '"CrabbyFiles_${Version}_x64${stubSuffix}.msix"',
        'Copy-Item (Join-Path $repo "LICENSE") '
        '(Join-Path $stage "LICENSE.txt")',
        "[IO.File]::WriteAllText((Join-Path $stage "
        '"AppxManifest.xml"), $manifest, '
        "(New-Object Text.UTF8Encoding($false)))",
    ):
        has_line(exact)
    for needle in (
        "-StubBinary and -BinaryPath conflict",
        r"'^[A-Za-z0-9][A-Za-z0-9.\-]{1,48}[A-Za-z0-9]$'",
        r"$IdentityName -match '\.\.'",
        r"'^CN=[A-Za-z0-9](?:[A-Za-z0-9 .,\-_]{0,253}[A-Za-z0-9])?$'",
        r"""'["<>&{}\p{Cc}]'""",
        "$PublisherDisplayName.Trim()",
        r"'^([1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.0$'",
        "-gt 65535",
        "OutDir '$OutDir' refused",
        '$inPackage = ($Matches[1] -eq "package")',
        r"""'^\s*version\s*=\s*"(\d{1,5})\.(\d{1,5})\.(\d{1,5})"\s*(#.*)?$'""",
        'if ($IdentityName -like "*Placeholder*")',
        'if ($Publisher -like "*Placeholder*")',
        'if ($PublisherDisplayName -like "*Placeholder*")',
        "Assert-PlainDirectory $OutDir",
        "Assert-PlainDirectory $stage",
        "is a junction/symlink", "is not a directory",
        "[System.IO.FileAttributes]::ReparsePoint",
        "-PathType Leaf",
        'Copy-Item $dll (Join-Path $stage "crabby_shell.dll")',
        'throw "crabby_shell.dll not found beside',
        "-AllowMissingShellDll",
        "Do not submit this build",
        "Where-Object { $_.FullName -match 'x64' }",
        r"if ($manifest -match '\{\{' -or $manifest -match '\}\}')",
        "Do not upload to Partner Center",
        "unsigned (correct for Store upload",
    ):
        has(needle)
    for token, var in (("{{IDENTITY_NAME}}", "$IdentityName"),
                       ("{{PUBLISHER}}", "$Publisher"),
                       ("{{PUBLISHER_DISPLAY_NAME}}",
                        "$PublisherDisplayName"),
                       ("{{VERSION}}", "$Version")):
        has(f'$manifest.Replace("{token}", {var})',
            f"substitution {token} <- {var} (not swapped)")
    for logo, (w, h) in sorted(ASSETS.items()):
        check(re.search(rf'^\s*Save-Asset "{re.escape(logo)}"\s+'
                        rf"{w}\s+{h}\s*$", active, re.M) is not None,
              f"build script generates {logo} at {w}x{h} (active)")
    for first in ("-StubBinary and -BinaryPath conflict",
                  "IdentityName '$IdentityName' invalid",
                  "Publisher '$Publisher' invalid",
                  "PublisherDisplayName invalid",
                  "OutDir '$OutDir' refused",
                  "MSIX version '$Version' invalid",
                  "Assert-PlainDirectory $stage"):
        before(first, "Remove-Item $stage",
               f"{first.split(' ')[0]} validation before stage deletion")
    # Native tool failures must throw on the very next active line.
    for invoke, throw in (
            ("& $makeappx pack /d $stage /p $msix /o",
             'if ($LASTEXITCODE -ne 0) { throw "makeappx failed'),
            ("& $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $msix",
             'if ($LASTEXITCODE -ne 0) { throw "signtool failed')):
        idx = [i for i, ln in enumerate(stripped_lines) if ln == invoke]
        check(len(idx) == 1 and idx[0] + 1 < len(stripped_lines)
              and stripped_lines[idx[0] + 1].startswith(throw),
              f"{invoke.split()[1]} exit code checked immediately")

    # ---- Workflow: active lines, not comments.
    wf_active = "\n".join(ln for ln in wf.splitlines()
                          if not ln.strip().startswith("#"))
    for needle in ("runs-on: windows-latest",
                   "python packaging/windows/msix/test-msix.py",
                   "pwsh packaging/windows/msix/build-msix.ps1"):
        check(needle in wf_active, f"CI active line: {needle}")
    return res


# Identity/publisher/display shapes mirrored from build-msix.ps1
# (validate() pins the exact regex strings in the script).
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{1,48}[A-Za-z0-9]$")
PUB_RE = re.compile(r"^CN=[A-Za-z0-9](?:[A-Za-z0-9 .,\-_]{0,253}"
                    r"[A-Za-z0-9])?$")


def identity_ok(v):
    return IDENT_RE.match(v) is not None and ".." not in v


def publisher_ok(v):
    return PUB_RE.match(v) is not None


def display_ok(v):
    return (1 <= len(v) <= 256 and v == v.strip()
            and not re.search(r'["<>&{}\x00-\x1f\x7f]', v))


# Seeded defects: (name, input key, old, new). Each must be caught.
SEEDS = [
    ("identity hardcoded, token only in comment", "tpl",
     'Name="{{IDENTITY_NAME}}"', 'Name="Hardcoded.Wrong"'),
    ("publisher-display token dropped", "tpl",
     "<PublisherDisplayName>{{PUBLISHER_DISPLAY_NAME}}"
     "</PublisherDisplayName>",
     "<PublisherDisplayName>Wrong Name</PublisherDisplayName>"),
    ("duplicate Identity (arm64)", "tpl",
     'ProcessorArchitecture="x64" />',
     'ProcessorArchitecture="x64" />\n  <Identity Name="Evil.App" '
     'Publisher="CN=Evil" Version="9.9.9.0" '
     'ProcessorArchitecture="arm64" />'),
    ("second Application evil.exe", "tpl", "</Applications>",
     '<Application Id="Evil" Executable="evil.exe" '
     'EntryPoint="Windows.FullTrustApplication" /></Applications>'),
    ("runFullTrust in wrong namespace", "tpl",
     '<rescap:Capability Name="runFullTrust" />',
     '<Capability Name="runFullTrust" />'),
    ("privateNetwork in rescap namespace", "tpl",
     '<Capability Name="privateNetworkClientServer" />',
     '<rescap:Capability Name="privateNetworkClientServer" />'),
    ("protocol only in comment", "tpl",
     '<uap:Extension Category="windows.protocol">\n'
     '          <uap:Protocol Name="crabby-share" />\n'
     '        </uap:Extension>',
     '<!-- <uap:Extension Category="windows.protocol">'
     '<uap:Protocol Name="crabby-share" /></uap:Extension> -->'),
    ("extra file-association extension", "tpl", "</Extensions>",
     '<uap:Extension Category="windows.fileTypeAssociation">'
     '<uap:FileTypeAssociation Name="evil" /></uap:Extension>'
     '</Extensions>'),
    ("splash screen dropped", "tpl",
     '<uap:SplashScreen Image="Assets\\SplashScreen.png" />', ""),
    ("tile logo ref swapped to 44px asset", "tpl",
     'Square150x150Logo="Assets\\Square150x150Logo.png"',
     'Square150x150Logo="Assets\\Square44x44Logo.png"'),
    ("MinVersion above MaxVersionTested", "tpl",
     'MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0"',
     'MinVersion="10.0.26100.0" MaxVersionTested="10.0.17763.0"'),
    ("wrong device family", "tpl",
     'Name="Windows.Desktop"', 'Name="Windows.Universal"'),
    ("empty DisplayName", "tpl",
     "<DisplayName>CrabbyFiles</DisplayName>",
     "<DisplayName></DisplayName>"),
    ("IgnorableNamespaces dropped", "tpl",
     ' IgnorableNamespaces="uap rescap desktop"', ""),
    ("uap xmlns URI spoofed", "tpl",
     f'xmlns:uap="{UAP}"', 'xmlns:uap="http://example.invalid/uap"'),
    ("DOCTYPE entity masking", "tpl", "<Package",
     '<!DOCTYPE Package [<!ENTITY cap "runFullTrust">]>\n<Package'),
    ("stray unknown token", "tpl",
     "no telemetry.</Description>", "no telemetry {{FOO}}.</Description>"),
    ("extra Identity attribute", "tpl",
     'ProcessorArchitecture="x64" />',
     'ProcessorArchitecture="x64" Foo="bar" />'),
    ("empty second Capabilities block", "tpl", "</Capabilities>",
     "</Capabilities>\n  <Capabilities></Capabilities>"),
    ("capability case spoof", "tpl",
     'Name="runFullTrust"', 'Name="RunFullTrust"'),
    ("executable path traversal", "tpl",
     'Executable="crabbyfiles.exe"', 'Executable="..\\evil.exe"'),
    ("asset size swapped in script", "script",
     'Save-Asset "Square150x150Logo.png" 150 150',
     'Save-Asset "Square150x150Logo.png" 44 44'),
    ("Save-Asset commented out", "script",
     'Save-Asset "StoreLogo.png"', '# Save-Asset "StoreLogo.png"'),
    ("ErrorActionPreference Continue", "script",
     '$ErrorActionPreference = "Stop"',
     '$ErrorActionPreference = "Continue"'),
    ("makeappx exit check removed", "script",
     'if ($LASTEXITCODE -ne 0) { throw "makeappx failed '
     '($LASTEXITCODE)" }', "# makeappx exit unchecked"),
    ("identity validation commented out", "script",
     "if ($IdentityName -notmatch", "# if ($IdentityName -notmatch"),
    ("substitution variables swapped", "script",
     '$manifest.Replace("{{IDENTITY_NAME}}", $IdentityName)',
     '$manifest.Replace("{{IDENTITY_NAME}}", $Publisher)'),
    ("default identity real-looking", "script",
     '[string]$IdentityName = "CrabbyFiles.Placeholder",',
     '[string]$IdentityName = "12345Someone.CrabbyFiles"'),
    ("missing-DLL throw removed", "script",
     'throw "crabby_shell.dll not found beside',
     'Write-Host "crabby_shell.dll not found beside'),
    ("stub suffix removed", "script",
     '$stubSuffix = if ($StubBinary) { "-stub" } else { "" }',
     '$stubSuffix = "" # "-stub"'),
    ("version regex allows revision", "script",
     r"'^([1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.0$'",
     r"'^([1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.\d$'"),
    ("LICENSE copy removed", "script",
     'Copy-Item (Join-Path $repo "LICENSE") '
     '(Join-Path $stage "LICENSE.txt")', "# LICENSE not staged"),
    ("sdk x64 filter removed", "script",
     "Where-Object { $_.FullName -match 'x64' }",
     "Where-Object { $true }"),
    ("placeholder guard commented out", "script",
     'if ($Publisher -like "*Placeholder*")',
     '# if ($Publisher -like "*Placeholder*")'),
    ("cargo comment version masks real", "cargo",
     'version = "0.2.0"', 'version = "70000.0.0"'),
    ("cargo prerelease version", "cargo",
     'version = "0.2.0"', 'version = "0.2.0-beta.1"'),
    ("workflow windows only in comment", "wf",
     "runs-on: windows-latest", "runs-on: ubuntu-latest # windows-latest"),
    ("README claims full suite ships", "readme",
     "(not the 40-binary", "(the whole 40-binary"),
]


def main():
    failures = []

    def check(cond, msg):
        print(("ok  " if cond else "FAIL") + " " + msg)
        if not cond:
            failures.append(msg)

    def read_text(path):
        try:
            return read_text_bounded(path)
        except (OSError, UnicodeDecodeError) as exc:
            check(False, f"{path.name} unreadable: {exc}")
            return ""

    try:
        icon = read_bytes_bounded(
            ROOT / "assets/icons/crabbyfiles-512.png")
    except OSError as exc:
        check(False, f"source icon unreadable: {exc}")
        icon = b""
    inp = {
        "tpl": read_text(MSIX / "AppxManifest.xml.in"),
        "script": read_text(MSIX / "build-msix.ps1"),
        "readme": read_text(MSIX / "README.md"),
        "cargo": read_text(ROOT / "crates/app/Cargo.toml"),
        "wf": read_text(ROOT / ".github/workflows/msix.yml"),
        "icon": icon,
    }
    for ok, msg in validate(inp):
        check(ok, msg)

    # Shape mirrors (build-msix.ps1 regexes pinned by validate()).
    for good in ("CrabbyFiles.Placeholder",
                 "12345Publisher.CrabbyFiles", "A.B"):
        check(identity_ok(good), f"identity {good!r} accepted")
    for bad in ('x" ProcessorArchitecture="arm64', "a<b", "ab",
                "-lead", "has space", "Trail.", "Trail-", "a..b",
                "a" * 51):
        check(not identity_ok(bad), f"identity {bad!r} refused")
    for good in ("CN=CrabbyFiles Placeholder",
                 "CN=XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX", "CN=A"):
        check(publisher_ok(good), f"publisher {good!r} accepted")
    for bad in ('CN=x" Name="evil', "CN=a&b", "Publisher", "CN=",
                "CN=Foo ", "CN=Foo.", "CN= Foo"):
        check(not publisher_ok(bad), f"publisher {bad!r} refused")
    for good in ("CrabbyFiles Placeholder", "Roshan"):
        check(display_ok(good), f"display name {good!r} accepted")
    for bad in ("", "   ", " Foo", "Foo ", "{{VERSION}}", 'a"b',
                "a<b", "x" * 257):
        check(not display_ok(bad), f"display name {bad!r} refused")

    # Seeded defects must all be caught; anchors must exist.
    for name, key, old, new in SEEDS:
        if old not in inp[key]:
            check(False, f"seed anchor missing ({name}): {old!r}")
            continue
        mutated = dict(inp)
        mutated[key] = inp[key].replace(old, new, 1)
        if name == "cargo comment version masks real":
            mutated[key] = '# version = "0.2.0"\n' + mutated[key]
        caught = [m for ok, m in validate(mutated) if not ok]
        check(bool(caught), f"seed caught: {name}")
    # Non-text seed: icon replaced by non-PNG bytes.
    mutated = dict(inp, icon=b"not a png at all")
    check(any(not ok for ok, _ in validate(mutated)),
          "seed caught: icon not a PNG")
    # Positive controls: legitimate changes keep passing.
    for name, key, old, new in (
            ("cargo version bump", "cargo",
             'version = "0.2.0"', 'version = "0.3.1"'),
            ("manifest comment edit", "tpl",
             "Version is 4-part", "Version is four-part"),
            ("script comment added", "script",
             "$ErrorActionPreference",
             "# note\n$ErrorActionPreference")):
        if old not in inp[key]:
            check(False, f"control anchor missing ({name})")
            continue
        mutated = dict(inp)
        mutated[key] = inp[key].replace(old, new, 1)
        bad = [m for ok, m in validate(mutated) if not ok]
        check(not bad, f"positive control passes: {name}"
              + (f" (failed: {bad})" if bad else ""))

    if failures:
        print(f"\n{len(failures)} failure(s)")
        return 1
    print("\nall MSIX static checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
