#!/usr/bin/env python3
"""Static lockstep check for the Android companion (android/).

docs/ANDROID.md says Protocol.kt mirrors crates/core/src/nearby.rs
"must stay in lockstep", but nothing enforced it: the manifest
deep-link comment had already drifted to v=2 while the protocol is
v3. This checker pins, without an Android SDK:

- Protocol.kt constants vs nearby.rs (protocol version, service
  type modulo the NSD ".local" suffix, MAGIC, chunk/frame caps,
  every frame kind, secret-kind bytes, ct1_ token prefix);
- Noise.kt protocol name + prologue vs nearby.rs;
- Discovery.kt TXT keys advertised (id/name/platform/fp/v) and
  read back (v/name/platform/fp), and the version gate;
- NativePake.kt external funs vs the Rust JNI exports in
  crates/crabby-nearby-jni (each #[no_mangle] pub unsafe extern
  "system", exactly once), loadLibrary name vs its [lib] name;
- AndroidManifest.xml: exact permission set (incl.
  uses-permission-sdk-23/-sdk-m spellings), cleartext off, the
  exact intent-filter set (launcher, crabby-share://pair deep
  link, SEND/SEND_MULTIPLE share sheet), and the deep-link
  comment version matching PROTOCOL_VERSION;
- Gradle: namespace/applicationId vs Kotlin package, min/target/
  compile SDK ordering, and the no-third-party-dependencies rule
  (every dependencies block empty, not just the first).
  All source pins run on comment-stripped text: a correct string
  surviving only in a comment must not mask live drift.

Static only: a Gradle build and on-device run are still owed
(docs/ANDROID.md); this proves source-level agreement, not that
the app compiles or interoperates.
"""
import os
import stat
import argparse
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
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "android/app/src/main/java/com/crabbyfiles/app"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

errors = []


def check(cond, msg):
    if not cond:
        errors.append(msg)


def read(path):
    return read_text_bounded(Path(path))


def num(expr):
    """Evaluate a simple integer literal / a * b expression."""
    expr = expr.strip().rstrip(";")
    parts = [p.strip() for p in expr.split("*")]
    val = 1
    for p in parts:
        val *= int(p, 0)
    return val


def rust_const(src, name):
    m = re.search(rf"\b{name}\s*:\s*[\w<>&' ]+?\s*=\s*([^;]+);", src)
    return m.group(1).strip() if m else None


def kotlin_const(src, name):
    m = re.search(rf"const val {name}(?::\s*\w+)?\s*=\s*([^\n/]+)", src)
    return m.group(1).strip() if m else None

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


def main():
    global ROOT, APP
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--root", default=str(ROOT),
                    help="repo root to check (fixture testing)")
    if sum(a == "--root" or a.startswith("--root=") for a in sys.argv[1:]) > 1:
        ap.error("--root given more than once")
    ROOT = Path(ap.parse_args().root)
    APP = ROOT / "android/app/src/main/java/com/crabbyfiles/app"
    nearby = strip_comments(read(ROOT / "crates/core/src/nearby.rs"))
    protocol = strip_comments(read(APP / "Protocol.kt"))
    noise = strip_comments(read(APP / "Noise.kt"))
    transfer = strip_comments(read(APP / "Transfer.kt"))
    main_activity = strip_comments(read(APP / "MainActivity.kt"))
    discovery = strip_comments(read(APP / "Discovery.kt"))
    native = strip_comments(read(APP / "NativePake.kt"))
    jni = strip_comments(read(ROOT / "crates/crabby-nearby-jni/src/lib.rs"))
    jni_cargo = read(ROOT / "crates/crabby-nearby-jni/Cargo.toml")
    manifest_src = read(ROOT / "android/app/src/main/AndroidManifest.xml")
    gradle = strip_comments(read(ROOT / "android/app/build.gradle.kts"))

    # --- Protocol constants: Kotlin vs Rust core ---
    for name in ["PROTOCOL_VERSION", "CHUNK_SIZE", "MAX_FRAME",
                 "FRAME_HEADER", "FRAME_CHUNK", "FRAME_DONE",
                 "FRAME_ACCEPT", "FRAME_REJECT", "FRAME_ACK",
                 "FRAME_PAKE_1", "FRAME_PAKE_2", "FRAME_HANDSHAKE_1",
                 "FRAME_HANDSHAKE_2", "FRAME_HANDSHAKE_3"]:
        # Exactly one definition each side: a second (shadowing /
        # duplicate) definition was invisible to first-match regex.
        check(len(re.findall(rf"\b{name}\s*:", nearby)) == 1,
              f"nearby.rs must define {name} exactly once")
        check(len(re.findall(rf"const val {name}\b", protocol)) == 1,
              f"Protocol.kt must define {name} exactly once")
        r, k = rust_const(nearby, name), kotlin_const(protocol, name)
        check(r is not None, f"nearby.rs missing {name}")
        check(k is not None, f"Protocol.kt missing {name}")
        if r is not None and k is not None:
            check(num(r) == num(k),
                  f"{name}: nearby.rs={r} Protocol.kt={k}")

    version = num(rust_const(nearby, "PROTOCOL_VERSION"))

    r_svc = rust_const(nearby, "SERVICE_TYPE").strip('"')
    k_svc = kotlin_const(protocol, "SERVICE_TYPE").strip('"')
    check(r_svc == k_svc + ".local",
          f"SERVICE_TYPE: nearby.rs={r_svc} Protocol.kt={k_svc} "
          "(Kotlin NSD form omits .local)")

    r_magic = re.search(r'MAGIC[^=]*=\s*b"([^"]+)"', nearby).group(1)
    k_magic = re.search(r'val MAGIC = "([^"]+)"', protocol).group(1)
    check(r_magic == k_magic, f"MAGIC: nearby.rs={r_magic} Protocol.kt={k_magic}")
    check(r_magic.endswith(str(version)),
          f"MAGIC {r_magic} does not end with protocol version {version}")

    # Secret kinds: Rust consts vs Kotlin secretKind() literals.
    pin = num(rust_const(nearby, "SECRET_KIND_PIN"))
    tok = num(rust_const(nearby, "SECRET_KIND_TOKEN"))
    m = re.search(r'fun secretKind.*startsWith\("([^"]+)"\)\)\s*(\d+)\s*else\s*(\d+)',
                  protocol)
    check(m is not None, "Protocol.kt secretKind shape changed; update checker")
    if m:
        check(int(m.group(2)) == tok and int(m.group(3)) == pin,
              f"secretKind bytes: Kotlin tok={m.group(2)} pin={m.group(3)}, "
              f"Rust tok={tok} pin={pin}")
        check(f'"{m.group(1)}"' in nearby or m.group(1) in nearby,
              f"token prefix {m.group(1)} not found in nearby.rs")

    # --- Kotlin parser parity with core nearby.rs (proof50) ---
    # Per-kind caps before allocation, identity id-binding,
    # strict UTF-8, header trailing/count/name/size refusal,
    # chunk bounds, pairing-secret canonical form. Each pin is
    # a live-code literal; mutations A7-A14 in
    # packaging/test-checker-mutations.py prove they bite.
    for needle, why in [
        ("fun frameCap(kind: Byte): Int?", "per-kind frame cap"),
        ("FRAME_HEADER -> 32 * 1024 * 1024 + 16", "header frame cap"),
        ("FRAME_CHUNK -> 12 + CHUNK_SIZE + 16", "chunk frame cap"),
        ("FRAME_PAKE_1 -> 33", "PAKE1 frame cap"),
        ("FRAME_PAKE_2 -> 64", "PAKE2 frame cap"),
        ("FRAME_HANDSHAKE_1 -> 32 + 16 + 32", "handshake1 frame cap"),
        ("FRAME_HANDSHAKE_2, FRAME_HANDSHAKE_3 -> 1024", "handshake2/3 frame cap"),
        ("require(cap != null && len in 0..minOf(cap, MAX_FRAME))",
         "unknown-kind/oversize frame refusal before allocation"),
        ("fun validatePairingSecret(secret: String)", "pairing secret validation"),
        ("hex.length == 32", "canonical ct1_ token length"),
        ("fun strictUtf8(bytes: ByteArray): String", "strict UTF-8 decode"),
        ("CodingErrorAction.REPORT", "strict UTF-8 error action"),
        ("id.contentEquals(Protocol.sha256(publicKey).copyOfRange(0, 16))",
         "identity id bound to public key"),
        ("validDisplayField(name, 128)", "identity name bound"),
        ("validDisplayField(platform, 64)", "identity platform bound"),
        ("require(count in 1..100_000)", "header file count bound"),
        ('require(pos == data.size) { "header trailing bytes" }',
         "header trailing-byte refusal"),
        ("require(Protocol.isSafeFileName(name))", "header exact safe name"),
        ("total = Math.addExact(total, size)", "header total overflow refusal"),
        ("payload.size in 12..12 + Protocol.CHUNK_SIZE", "chunk size bound"),
        ("require(index >= 0 && offset >= 0)", "chunk sign refusal"),
        ('"COM1"', "reserved Windows stem COM1"),
        ('"LPT9"', "reserved Windows stem LPT9"),
    ]:
        check(needle in protocol, f"Protocol.kt missing {why}: {needle}")
    check(protocol.count(
        "id.contentEquals(Protocol.sha256(publicKey).copyOfRange(0, 16))") == 2,
        "Protocol.kt identity id-binding must guard both encode and decode")
    for needle, why in [
        ("Protocol.validatePairingSecret(secret)", "handshake secret validation"),
        ('require(consumed2 == identityBytes2.size) { "identity trailing bytes" }',
         "msg2 identity trailing refusal"),
        ('require(consumed3 == identityBytes3.size) { "identity trailing bytes" }',
         "msg3 identity trailing refusal"),
        ("Protocol.FRAME_REJECT -> 0", "plaintext REJECT exact cap"),
        ("require(peerPublicRaw.size == 32)", "DH peer key size"),
    ]:
        check(needle in noise, f"Noise.kt missing {why}: {needle}")
    for needle, why in [
        ("StandardOpenOption.CREATE_NEW", "receive output create-new"),
        ("require(index in outputs.indices)", "chunk index bounds"),
        ("chunk exceeds declared file size", "chunk declared-size bound"),
        ('require(offset == file.size) { "file changed during send" }',
         "send size honesty"),
        ("require(size < 0 || size == counted)", "prepare counted-size honesty"),
        ("Protocol.isSafeFileName(name)", "exact safe file name"),
    ]:
        check(needle in transfer, f"Transfer.kt missing {why}: {needle}")
    check("substringAfterLast" not in transfer,
          "Transfer.kt must not strip paths to a basename (renames ../../x)")
    for needle, why in [
        ("Protocol.validFingerprint(fingerprint)", "discovery fingerprint shape"),
        ("info.port !in 1..65535", "discovery port bound"),
        ("Protocol.strictUtf8(it)", "discovery strict TXT decode"),
    ]:
        check(needle in discovery, f"Discovery.kt missing {why}: {needle}")
    for needle, why in [
        ("Protocol.isValidPinOrToken(pin)", "UI PIN/token shape"),
        ('uri.getQueryParameter("v") == Protocol.PROTOCOL_VERSION.toString()',
         "pairing-link version gate"),
        ("files.take(20)", "bounded accept prompt"),
    ]:
        check(needle in main_activity, f"MainActivity.kt missing {why}: {needle}")

    # --- Noise name + prologue ---
    for const_name in ["PROTOCOL_NAME", "PROLOGUE"]:
        r = re.search(rf'{const_name}[^=]*=\s*b"([^"]+)"', nearby).group(1)
        check(f'"{r}"' in noise, f"Noise.kt missing {const_name} {r!r} from nearby.rs")

    # --- Discovery TXT keys + version gate ---
    advertised_list = re.findall(r'setAttribute\("([^"]+)"', discovery)
    advertised = set(advertised_list)
    check(advertised == {"id", "name", "platform", "fp", "v"}
          and len(advertised_list) == len(advertised),
          f"Discovery.kt TXT keys {sorted(advertised)} != id/name/platform/fp/v")
    # Reader side too: attr("fp") -> attr("xx") kept the advertised
    # set green while fingerprint silently read as empty.
    read_keys = set(re.findall(r'\battr\("([^"]+)"\)', discovery))
    check(read_keys == {"v", "name", "platform", "fp"},
          f"Discovery.kt TXT reader keys {sorted(read_keys)} "
          "!= v/name/platform/fp")
    check('attr("v") != Protocol.PROTOCOL_VERSION.toString()' in discovery,
          "Discovery.kt must reject peers whose TXT v != PROTOCOL_VERSION")

    # --- JNI surface: Kotlin external funs vs Rust exports ---
    k_list = re.findall(r"external fun (\w+)", native)
    k_funs = set(k_list)
    # A JNI export without #[no_mangle] (or not pub unsafe extern
    # "system") exports no Java_ symbol at all; name-only matching
    # stayed green when the attribute was dropped.
    r_list = re.findall(
        r'#\[no_mangle\]\s*pub unsafe extern "system" fn '
        r"Java_com_crabbyfiles_app_NativePake_(\w+)", jni)
    r_funs = set(r_list)
    any_java = set(re.findall(
        r"fn Java_com_crabbyfiles_app_NativePake_(\w+)", jni))
    check(any_java == r_funs,
          "JNI exports missing #[no_mangle] pub unsafe extern "
          f'"system": {sorted(any_java - r_funs)}')
    check(len(k_list) == len(k_funs) and len(r_list) == len(r_funs),
          "duplicate JNI external/export definitions")
    check(k_funs == r_funs,
          f"JNI mismatch: Kotlin {sorted(k_funs)} vs Rust {sorted(r_funs)}")
    lib = re.search(r'\[lib\]\s*\nname = "([^"]+)"', jni_cargo).group(1)
    check(f'System.loadLibrary("{lib}")' in native,
          f"NativePake loadLibrary must be {lib!r} (crabby-nearby-jni [lib] name)")

    # --- Manifest ---
    root = ET.fromstring(manifest_src)
    # uses-permission-sdk-23 / -sdk-m grant the same permission;
    # iterating only <uses-permission> let CAMERA ride in unseen.
    perms = {p.get(f"{ANDROID_NS}name") for p in root.iter()
             if p.tag.startswith("uses-permission")}
    check(perms == {
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_WIFI_MULTICAST_STATE",
        "android.permission.NEARBY_WIFI_DEVICES",
    }, f"manifest permissions drifted: {sorted(perms)}")
    app = root.find("application")
    check(app.get(f"{ANDROID_NS}usesCleartextTraffic") == "false",
          "manifest must keep usesCleartextTraffic=false")
    schemes = {(d.get(f"{ANDROID_NS}scheme"), d.get(f"{ANDROID_NS}host"))
               for d in root.iter("data") if d.get(f"{ANDROID_NS}scheme")}
    check(schemes == {("crabby-share", "pair")},
          f"manifest deep links drifted: {sorted(schemes)}")
    check(f"crabby-share://pair?v={version}" in manifest_src,
          f"manifest deep-link comment must say v={version}")
    check("crabby-share://pair?v=" in nearby or "pair?v={PROTOCOL_VERSION}" in nearby,
          "nearby.rs pairing URL shape changed; update checker")
    # Exact activity + intent-filter surface: removing the SEND
    # share-sheet filter (or adding an exported activity) was
    # invisible to the scheme/permission pins above.
    activities = root.findall(".//activity")
    check(len(activities) == 1
          and activities[0].get(f"{ANDROID_NS}name") == ".MainActivity"
          and activities[0].get(f"{ANDROID_NS}exported") == "true",
          "manifest must have exactly the exported .MainActivity")
    filters = set()
    for f in root.iter("intent-filter"):
        actions = tuple(sorted(a.get(f"{ANDROID_NS}name")
                               for a in f.findall("action")))
        cats = tuple(sorted(c.get(f"{ANDROID_NS}name")
                            for c in f.findall("category")))
        data = tuple(sorted(tuple(sorted(
            (k.replace(ANDROID_NS, ""), v) for k, v in d.attrib.items()))
            for d in f.findall("data")))
        filters.add((actions, cats, data))
    A, C = "android.intent.action.", "android.intent.category."
    check(filters == {
        ((A + "MAIN",), (C + "LAUNCHER",), ()),
        ((A + "VIEW",), (C + "BROWSABLE", C + "DEFAULT"),
         ((("host", "pair"), ("scheme", "crabby-share")),)),
        ((A + "SEND",), (C + "DEFAULT",), ((("mimeType", "*/*"),),)),
        ((A + "SEND_MULTIPLE",), (C + "DEFAULT",),
         ((("mimeType", "*/*"),),)),
    }, f"manifest intent filters drifted: {sorted(filters)}")

    # --- Gradle + packages ---
    ns = re.search(r'namespace = "([^"]+)"', gradle).group(1)
    app_id = re.search(r'applicationId = "([^"]+)"', gradle).group(1)
    check(ns == app_id, f"gradle namespace {ns} != applicationId {app_id}")
    for kt in sorted(APP.rglob("*.kt")):
        pkg = re.search(r"^package (\S+)",
                        strip_comments(read(kt)), re.M).group(1)
        check(pkg == ns, f"{kt.name} package {pkg} != gradle namespace {ns}")
    sdks = {k: int(re.search(rf"{k} = (\d+)", gradle).group(1))
            for k in ["compileSdk", "minSdk", "targetSdk"]}
    check(sdks["minSdk"] <= sdks["targetSdk"] <= sdks["compileSdk"],
          f"SDK ordering broken: {sdks}")
    # Every dependencies block, brace-matched: a second block (or
    # quoted-configuration syntax) added a dep past the first-block
    # regex. dependencies.* calls are the same bypass spelled out.
    check("dependencies." not in gradle.replace(" ", ""),
          "gradle must not call dependencies.* (no third-party deps)")
    blocks = [m.end() for m in re.finditer(r"\bdependencies\s*\{", gradle)]
    check(bool(blocks), "gradle dependencies block missing")
    for start in blocks:
        depth, i = 1, start
        while i < len(gradle) and depth:
            if gradle[i] == '"':
                i += 1
                while i < len(gradle) and gradle[i] != '"':
                    i += 2 if gradle[i] == "\\" else 1
            elif gradle[i] == "{":
                depth += 1
            elif gradle[i] == "}":
                depth -= 1
            i += 1
        check(not gradle[start:i - 1].strip(),
              "every gradle dependencies block must stay empty "
              "(no third-party deps)")

    if errors:
        print("check-android: FAIL")
        for e in errors:
            print(f"  - {e}")
        return 1
    print(f"check-android: OK (protocol v{version}, "
          f"{len(k_funs)} JNI funs, {len(perms)} permissions; "
          "static only, Gradle/device build still owed)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
