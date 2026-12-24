#!/bin/sh
# Validate the distro profile without building an ISO (no root, no lb):
#  - packaging/suite-apps.tsv (the single catalog every installer
#    reads; no distro-local manifest) covers EVERY workspace
#    binary target exactly (src/main.rs, src/bin/*.rs and [[bin]]
#    entries; crabby-agent's two CLI binaries included), no
#    duplicates/extras, well-formed, package column correct
#  - mimeapps.list defaults reference catalog apps only, and every
#    MimeType an app claims has a mimeapps.list default
#  - shell pinned apps exist in the catalog (or are @internal views)
#  - session/autostart/first-boot files present; preview login/lock/wm
#    are NOT wired as session components (honest stubs stay labeled)
#  - shell syntax of every script/hook; splash is a 640x480 PNG
#  - GRUB theme present/well-formed, boot-menu hook wires it
#    idempotently on a fixture tree and stays a no-op without it
#  - boot-smoke unit/script gated on crabby.smoke=1 only; the
#    normal bootappend never carries smoke/persistence flags
#  - persistence design checker accepts the fixture conf and
#    rejects the bad fixtures (full-root/bind/outside-home/
#    duplicate/malformed/empty/traversal); opt-in persistent
#    boot entry (LUKS, home-only) is added by the boot-menu hook
#    over checked-in menu fixtures while the default entry stays
#    non-persistent; the setup wrapper refuses the destructive
#    step (dry-run prototype); the guest persistence probe
#    (write/check/absent) is fixture-tested against a temp home
#    and the QEMU persistence harness builds+verifies its
#    labelled ext4 fixture image in --dry-run (no ISO boot here)
#  - power-loss harness fixtures: the five scenario journals
#    dry-run, strict args/env, overwrite/symlink refusal and
#    fixture-classify plumbing against a stub installer
#    (classifier contract only; no QEMU boot here, the green
#    power-loss run stays owed)
#  - prose drift: check-doc-drift.py proves the current-state
#    docs match the catalog count, installer test count, hook,
#    probe/harness markers, workflow and package list, and its
#    --self-test proves a wrong count / stale claim is caught
#  - installer prototype ships in the catalog (NoDisplay) with a
#    visible live-session "Install Crabby Linux" entry; the
#    first-boot hook prefers crabby-installer --first-boot and
#    falls back to the CrabbyFiles wizard
#  - dry-run staging: stage-suite.sh with stub binaries produces
#    every binary + .desktop entry exactly as build-iso.sh will,
#    refuses a partial suite, and the first-boot hook runs once
#    per home with its opt-out honored
# Usage: packaging/distro/validate-distro.sh
set -eu
if [ "$#" -ne 0 ]; then
  echo "usage: validate-distro.sh (no arguments)" >&2
  exit 2
fi
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DISTRO="$ROOT/packaging/distro"
CFG="$DISTRO/live-build/config"
MANIFEST="$ROOT/packaging/suite-apps.tsv"
FAIL=0
err() { echo "FAIL: $*" >&2; FAIL=1; }

# --- checked-tree preflight ---
# The embedded-Python reads below are bounded regular-file reads,
# but the shell-level grep/awk/sed/sh -n/cp reads of checked-tree
# files are not: a fifo anywhere in the distro tree (package
# list, mimeapps, hooks, autostart, fixtures, includes.chroot)
# or a fifo catalog hangs the validator forever, and a huge file
# loads whole into grep/awk. Refuse non-regular or oversize
# entries fail-closed before any shell read. A symlink is only
# accepted when it resolves to a regular file within the cap
# (the systemd .wants link); symlinked directories are refused
# so cp -r / grep -R cannot be redirected out of the tree.
python3 - "$DISTRO" "$MANIFEST" <<'PY' || { echo "FAIL: checked-tree preflight" >&2; exit 1; }
import os, stat, sys
CAP = 1048576
MAX_ENTRIES = 4096
problems = []
count = 0
def check_file(path):
    global count
    count += 1
    if count > MAX_ENTRIES:
        problems.append(f"checked tree implausibly large: >{MAX_ENTRIES} entries")
        return
    try:
        st = os.stat(path)  # follows the one legitimate symlink
    except OSError as exc:
        problems.append(f"unreadable checked-tree entry {path}: {exc.strerror}")
        return
    if not stat.S_ISREG(st.st_mode):
        problems.append(f"refusing non-regular checked-tree file: {path}")
    elif st.st_size > CAP:
        problems.append(f"checked-tree file exceeds {CAP} bytes: {path}")
check_file(sys.argv[2])
for dirpath, dirnames, filenames in os.walk(sys.argv[1]):
    for name in dirnames:
        count += 1
        path = os.path.join(dirpath, name)
        if os.path.islink(path):
            problems.append(f"refusing symlinked checked-tree directory: {path}")
    dirnames[:] = [d for d in dirnames
                   if not os.path.islink(os.path.join(dirpath, d))]
    for name in filenames:
        check_file(os.path.join(dirpath, name))
    if count > MAX_ENTRIES:
        break
for problem in problems:
    print(f"FAIL: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PY

# --- catalog vs every workspace binary target (exact set) ---
python3 - "$ROOT" "$MANIFEST" <<'PY' || FAIL=1
import os, pathlib, re, stat, sys
def _bounded(path, limit=1048576, head=False):
    # O_NONBLOCK + fstat: a fifo/huge file in the checked tree
    # refuses instead of hanging the validator or loading whole.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        assert stat.S_ISREG(os.fstat(fd).st_mode), \
            f"refusing to read non-regular file: {path}"
        chunks, total = [], 0
        want = limit if head else limit + 1
        while total < want:
            chunk = os.read(fd, min(65536, want - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        assert head or total <= limit, f"file exceeds {limit} bytes: {path}"
        return b"".join(chunks)
    finally:
        os.close(fd)
def _text(path):
    return _bounded(path).decode()
root, manifest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
rows = [l.rstrip("\n").split("\t") for l in _text(manifest).splitlines()
        if l.strip() and not l.startswith("#") and not l.startswith("id\t")]
assert all(len(r) == 13 for r in rows), "catalog rows must have 13 fields"
bins = [r[1] for r in rows]
assert len(bins) == len(set(bins)), "duplicate binaries in catalog"
# Enumerate binary targets the way cargo does: explicit [[bin]] names,
# else src/main.rs -> package name, plus src/bin/*.rs stems.
targets = {}
crates = sorted((root / "crates").iterdir())
assert len(crates) <= 4096, "crates/ listing implausibly large"
for crate in crates:
    toml = crate / "Cargo.toml"
    if not toml.is_file():
        continue
    text = _text(toml)
    pkg = re.search(r'\[package\][^[]*?name = "([^"]+)"', text, re.S).group(1)
    explicit = re.findall(r'\[\[bin\]\]\s*name = "([^"]+)"', text)
    found = set(explicit)
    if (crate / "src/main.rs").is_file() and not explicit:
        found.add(pkg)
    bindir = crate / "src/bin"
    if bindir.is_dir():
        found.update(rs.stem for rs in bindir.glob("*.rs"))
    for b in found:
        targets[b] = pkg
# Non-catalog binaries, mirroring check-suite-catalog.py
# exclusions: the compat guest agent runs inside a VM guest,
# and the installer helper is invoked via polkit on the live
# image (staged by stage-suite.sh, no desktop entry).
excluded = {"crabby-guest-agent", "crabby-installer-helper"}
missing = sorted(set(targets) - set(bins) - excluded)
extra = sorted(set(bins) - set(targets))
assert not missing, f"binaries missing from catalog (left out of ISO): {missing}"
assert not extra, f"catalog binaries with no workspace target: {extra}"
for r in rows:
    assert targets[r[1]] == r[11], \
        f"{r[1]}: catalog package {r[11]} != crate package {targets[r[1]]}"
print(f"catalog: {len(bins)} binaries = every workspace binary target")
PY
BINS=$(awk -F'\t' '$1 !~ /^#/ && $1 != "id" && NF {print $2}' "$MANIFEST" | sort)

# --- mimeapps defaults reference manifest apps, cover claimed types ---
MIME="$CFG/includes.chroot/etc/skel/.config/mimeapps.list"
[ -f "$MIME" ] || err "missing skel mimeapps.list"
if [ -f "$MIME" ]; then
  for id in $(sed -n 's/^[^#=]*=\([a-z0-9-]*\)\.desktop.*/\1/p' "$MIME" | sort -u); do
    printf '%s\n' "$BINS" | grep -qx "$id" \
      || err "mimeapps.list default $id.desktop not in manifest"
  done
  python3 - "$MANIFEST" "$MIME" <<'PY' || FAIL=1
import os, stat, sys
def _bounded(path, limit=1048576, head=False):
    # O_NONBLOCK + fstat: a fifo/huge file in the checked tree
    # refuses instead of hanging the validator or loading whole.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        assert stat.S_ISREG(os.fstat(fd).st_mode), \
            f"refusing to read non-regular file: {path}"
        chunks, total = [], 0
        want = limit if head else limit + 1
        while total < want:
            chunk = os.read(fd, min(65536, want - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        assert head or total <= limit, f"file exceeds {limit} bytes: {path}"
        return b"".join(chunks)
    finally:
        os.close(fd)
def _text(path):
    return _bounded(path).decode()
claimed = set()
for line in _text(sys.argv[1]).splitlines(True):
    if line.strip() and not line.startswith("#") and not line.startswith("id\t"):
        claimed.update(m for m in line.rstrip("\n").split("\t")[8].split(";") if m)
defaults = {l.split("=")[0] for l in _text(sys.argv[2]).splitlines() if "=" in l}
missing = sorted(claimed - defaults)
assert not missing, f"catalog MimeTypes with no mimeapps.list default: {missing}"
print(f"mimeapps: all {len(claimed)} claimed MimeTypes have a suite default")
PY
fi
# Session defaults are Crabby Terminal/Browser: no xterm/Firefox
# sneaking back into the image (README promises neither is shipped).
if grep -Eq '^(xterm|firefox)' "$CFG/package-lists/crabby.list.chroot"; then
  err "package list ships xterm/firefox; Crabby Terminal/Browser are the defaults"
fi

# Driver firmware: non-free-firmware area is enabled in
# build-iso.sh, so the firmware/microcode packages the
# installer's --probe-hardware hints name must actually ship,
# plus the Wi-Fi/Bluetooth/audio userspace they feed. Presence
# only -- function on real hardware is unverified.
# Match the --archive-areas line itself, not any comment
# mentioning non-free-firmware.
grep -Eq -- '--archive-areas[[:space:]]+"[^"]*non-free-firmware' "$DISTRO/build-iso.sh" \
  || err "build-iso.sh lost the non-free-firmware archive area (firmware packages would not resolve)"
for pkg in firmware-linux-free firmware-iwlwifi firmware-realtek \
  firmware-atheros firmware-brcm80211 firmware-amd-graphics \
  firmware-misc-nonfree firmware-sof-signed intel-microcode \
  amd64-microcode wpasupplicant bluez pipewire pipewire-pulse \
  pipewire-alsa wireplumber alsa-utils; do
  grep -qx "$pkg" "$CFG/package-lists/crabby.list.chroot" \
    || err "package list missing $pkg (bound driver would have no firmware/userspace)"
done

# Runtime dependency completeness: tools the suite, installer
# and update paths invoke or stage policy for by name must ship
# in the live image, or the feature dead-ends at runtime (the
# polkit policy was staged with no daemon/pkexec to prompt;
# crabby-update's snapshot gate had no snapshot tool to find;
# quicksettings/diskmgr/settings call pactl/udisksctl/upower/
# rfkill/brightnessctl). Presence only -- real polkit run,
# snapshot configuration and hardware function stay owed.
for pkg in polkitd pkexec cryptsetup efibootmgr grub-efi-amd64 \
  grub-pc systemd-boot-efi dosfstools e2fsprogs btrfs-progs \
  snapper timeshift pulseaudio-utils udisks2 upower rfkill \
  brightnessctl locales keyboard-configuration console-setup \
  tzdata libglib2.0-bin gsettings-desktop-schemas dconf-service \
  x11-xkb-utils xdg-user-dirs power-profiles-daemon cups-client \
  cups libnotify-bin exfatprogs xfsprogs ntfs-3g \
  systemd-timesyncd fonts-noto-color-emoji fonts-noto-cjk; do
  grep -qx "$pkg" "$CFG/package-lists/crabby.list.chroot" \
    || err "package list missing $pkg (invoked/staged tool would dead-end in the live image)"
done
# Core session packages pinned by name: the session the docs
# promise (LightDM + pinned greeter, Openbox, NetworkManager,
# Xorg, live-config, sudo, fonts) and the polkit authentication
# agent without which auth_admin prompts can never appear.
for pkg in lightdm lightdm-gtk-greeter lxpolkit openbox \
  network-manager xserver-xorg-core xserver-xorg-video-all \
  xserver-xorg-input-all x11-xserver-utils dbus-x11 live-boot \
  live-config live-config-systemd sudo libx11-6 libxcb1 \
  fonts-dejavu-core fonts-noto-core; do
  grep -qx "$pkg" "$CFG/package-lists/crabby.list.chroot" \
    || err "package list missing core session package $pkg"
done
# No duplicate package lines (live-build would silently merge
# them; a duplicate usually means a group was pasted twice).
DUP_PKGS=$(grep -E '^[a-z0-9]' "$CFG/package-lists/crabby.list.chroot" \
  | sort | uniq -d)
[ -z "$DUP_PKGS" ] \
  || err "package list has duplicate entries: $DUP_PKGS"

# --- shell pinned apps exist ---
SHELLCFG="$CFG/includes.chroot/etc/skel/.config/crabby-shell/config"
[ -f "$SHELLCFG" ] || err "missing skel crabby-shell config"
if [ -f "$SHELLCFG" ]; then
  PINNED=$(sed -n 's/^pinned=//p' "$SHELLCFG")
  OLDIFS=$IFS; IFS=';'
  for item in $PINNED; do
    exec_cmd=${item#*:}
    case "$exec_cmd" in
      @*) ;; # internal shell view
      *) printf '%s\n' "$BINS" | grep -qx "$exec_cmd" \
           || err "pinned app $exec_cmd not in catalog (launcher would dead-end)" ;;
    esac
  done
  IFS=$OLDIFS
fi

# --- session / autostart / first-boot wiring ---
for f in \
  "$CFG/includes.chroot/usr/share/xsessions/crabby.desktop" \
  "$CFG/includes.chroot/etc/xdg/autostart/crabby-first-boot.desktop" \
  "$CFG/includes.chroot/etc/skel/.config/openbox/autostart" \
  "$CFG/includes.chroot/usr/local/bin/crabby-first-boot" \
  "$CFG/includes.chroot/usr/local/bin/crabby-persistence-setup" \
  "$CFG/includes.chroot/usr/local/bin/crabby-snapshot-setup" \
  "$CFG/includes.chroot/usr/share/applications/crabby-installer-live.desktop" \
  "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary" \
  "$CFG/includes.binary/isolinux/splash.png" \
  "$CFG/includes.binary/boot/grub/themes/crabby/theme.txt" \
  "$CFG/includes.binary/boot/grub/themes/crabby/background.png" \
  "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" \
  "$CFG/includes.chroot/etc/systemd/system/crabby-boot-smoke.service" \
  "$CFG/includes.chroot/etc/systemd/system/crabby-snapshot-setup.service" \
  "$DISTRO/qemu-boot-test.sh" \
  "$DISTRO/qemu-persistence-test.sh" \
  "$DISTRO/check-persistence.py" \
  "$DISTRO/check-doc-drift.py" \
  "$DISTRO/fixtures/persistence/persistence.conf" \
  "$DISTRO/fixtures/boot-menu/grub.cfg" \
  "$DISTRO/fixtures/boot-menu/isolinux-live.cfg" \
  "$DISTRO/PERSISTENCE.md" \
  "$CFG/package-lists/crabby.list.chroot"; do
  [ -f "$f" ] || err "missing $f"
done
grep -q 'autologin-session=crabby' "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  || err "branding hook does not autologin to the crabby session"
grep -q 'crabby-shell' "$CFG/includes.chroot/etc/skel/.config/openbox/autostart" \
  || err "openbox autostart does not start crabby-shell"
grep -q 'crabby-first-boot' "$CFG/includes.chroot/etc/skel/.config/openbox/autostart" \
  || err "openbox autostart does not run the first-boot hook"
# System-wide autostart fallback + polkit agent + recovery
# surface in BOTH autostarts (skel overrides system when present,
# so each must carry the whole session contract).
SYS_AUTOSTART="$CFG/includes.chroot/etc/xdg/openbox/autostart"
[ -f "$SYS_AUTOSTART" ] || err "missing system-wide /etc/xdg/openbox/autostart fallback"
for autostart in "$CFG/includes.chroot/etc/skel/.config/openbox/autostart" \
                 "$SYS_AUTOSTART"; do
  grep -q 'crabby-shell' "$autostart" \
    || err "$autostart does not start crabby-shell"
  grep -q 'crabby-first-boot' "$autostart" \
    || err "$autostart does not run the first-boot hook"
  grep -q 'lxpolkit' "$autostart" \
    || err "$autostart does not start the lxpolkit polkit agent"
  grep -q 'crabby.recovery=1' "$autostart" \
    || err "$autostart does not surface recovery status on recovery boot"
  grep -q 'crabby-recovery-status' "$autostart" \
    || err "$autostart does not run crabby-recovery-status on recovery boot"
done
# Honest session wiring: crabby-login/crabby-lock are previews, not a
# greeter or secure lock, and crabby-wm is not the session WM yet.
# They ship NoDisplay; nothing may wire them as session/lock.
if grep -RqsE 'Exec=(crabby-login|crabby-lock|crabby-wm)( |$)' \
  "$CFG/includes.chroot/usr/share/xsessions" \
  "$CFG/includes.chroot/etc/xdg/autostart"; then
  err "preview login/lock/wm wired as session component (not secure/real yet)"
fi
awk -F'\t' '$2 ~ /^crabby-(login|lock|wm)$/ && $7 != "true" {bad=1} END {exit bad}' \
  "$MANIFEST" || err "crabby-login/lock/wm must stay NoDisplay previews"
# Installer prototype: catalogued NoDisplay (like the agent tools);
# the live session gets a separate visible entry, honestly labelled.
awk -F'\t' '$2 == "crabby-installer" && $7 == "true" {found=1} END {exit !found}' \
  "$MANIFEST" || err "crabby-installer must be a NoDisplay catalog row"
grep -qx 'Exec=crabby-installer' \
  "$CFG/includes.chroot/usr/share/applications/crabby-installer-live.desktop" \
  || err "live installer desktop entry does not Exec crabby-installer"
grep -q 'prototype' \
  "$CFG/includes.chroot/usr/share/applications/crabby-installer-live.desktop" \
  || err "live installer desktop entry must say prototype"
# Gate 1 polkit policy: the destructive step always
# re-authenticates an admin; auth_admin_keep and yes are refused
# shapes (live autologin must not imply install rights).
POLICY="$CFG/includes.chroot/usr/share/polkit-1/actions/org.crabbyfiles.installer.policy"
[ -f "$POLICY" ] || err "missing polkit policy $POLICY"
grep -q 'id="org.crabbyfiles.installer.execute"' "$POLICY" \
  || err "polkit policy lacks org.crabbyfiles.installer.execute action"
grep -q '/usr/local/bin/crabby-installer-helper' "$POLICY" \
  || err "polkit policy does not pin the helper exec path"
for _slot in allow_any allow_inactive allow_active; do
  grep -q "<$_slot>auth_admin</$_slot>" "$POLICY" \
    || err "polkit $_slot must be exactly auth_admin"
done
if grep -qE 'auth_admin_keep|>yes<' "$POLICY"; then
  err "polkit policy grants auth_admin_keep/yes for the destructive step"
fi

# --- shell syntax (glob sweep: every script/hook/wrapper) ---
# Includes qemu-install/powerloss harnesses and every shipped
# wrapper (crabby-update*, crabby-recovery-status, ...): a syntax
# error in any of them must fail here, not in-guest. Read-only.
for f in "$DISTRO"/*.sh \
         "$CFG"/includes.chroot/usr/local/bin/* \
         "$CFG/includes.chroot/etc/skel/.config/openbox/autostart" \
         "$CFG/includes.chroot/etc/xdg/openbox/autostart" \
         "$CFG"/hooks/normal/*.hook.*; do
  sh -n "$f" || err "shell syntax: $f"
done
# Python syntax: every checker + the serial driver, compiled
# in-memory (no __pycache__ written into the tree).
for f in "$DISTRO"/check-*.py "$DISTRO/qemu-serial-driver.py"; do
  python3 -c 'import os,stat,sys; path=sys.argv[1]; fd=os.open(path,os.O_RDONLY|getattr(os,"O_NONBLOCK",0)); st=os.fstat(fd); assert stat.S_ISREG(st.st_mode) and st.st_size<=1048576, "non-regular/oversize"; data=os.read(fd,1048577); os.close(fd); assert len(data)<=1048576; compile(data,path,"exec")' "$f" \
    || err "python syntax: $f"
done
echo "syntax sweep: all distro shell scripts/hooks/wrappers + python checkers parse"

# --- splash dimensions (PNG IHDR width/height, big-endian) ---
python3 - "$CFG/includes.binary/isolinux/splash.png" <<'PY' || FAIL=1
import os, stat, struct, sys
def _bounded(path, limit=1048576, head=False):
    # O_NONBLOCK + fstat: a fifo/huge file in the checked tree
    # refuses instead of hanging the validator or loading whole.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        assert stat.S_ISREG(os.fstat(fd).st_mode), \
            f"refusing to read non-regular file: {path}"
        chunks, total = [], 0
        want = limit if head else limit + 1
        while total < want:
            chunk = os.read(fd, min(65536, want - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        assert head or total <= limit, f"file exceeds {limit} bytes: {path}"
        return b"".join(chunks)
    finally:
        os.close(fd)
def _text(path):
    return _bounded(path).decode()
data = _bounded(sys.argv[1], 24, head=True)
assert data[:8] == b"\x89PNG\r\n\x1a\n", "splash is not a PNG"
w, h = struct.unpack(">II", data[16:24])
assert (w, h) == (640, 480), f"splash is {w}x{h}, isolinux wants 640x480"
print("splash: 640x480 PNG")
PY

# --- dry-run staging (stub binaries through the real stage script) ---
python3 - "$MANIFEST" <<'PY' || FAIL=1
import os, stat, sys
def _bounded(path, limit=1048576, head=False):
    # O_NONBLOCK + fstat: a fifo/huge file in the checked tree
    # refuses instead of hanging the validator or loading whole.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        assert stat.S_ISREG(os.fstat(fd).st_mode), \
            f"refusing to read non-regular file: {path}"
        chunks, total = [], 0
        want = limit if head else limit + 1
        while total < want:
            chunk = os.read(fd, min(65536, want - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        assert head or total <= limit, f"file exceeds {limit} bytes: {path}"
        return b"".join(chunks)
    finally:
        os.close(fd)
def _text(path):
    return _bounded(path).decode()
rows = [l.rstrip("\n").split("\t") for l in _text(sys.argv[1]).splitlines(True)
        if l.strip() and not l.startswith("#") and not l.startswith("id\t")]
for _id, bin_, name, _group, cats, comment, nodisp, generic, mime, kw, args, _pkg, term in rows:
    assert name and generic and comment and cats.endswith(";"), bin_
    assert nodisp in ("true", "false") and term in ("true", "false"), bin_
    assert args in ("", "%F", "%U"), (bin_, args)
print(f"desktop entries: {len(rows)} rows well-formed")
PY
STAGE_TMP=$(mktemp -d)
trap 'rm -rf "$STAGE_TMP"' EXIT INT TERM
mkdir -p "$STAGE_TMP/release" "$STAGE_TMP/includes.chroot"
cp -r "$CFG/includes.chroot/." "$STAGE_TMP/includes.chroot/"
for bin in $BINS crabby-installer-helper; do
  printf '#!/bin/sh\nexit 0\n' > "$STAGE_TMP/release/$bin"
  chmod 755 "$STAGE_TMP/release/$bin"
done
if sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" "$STAGE_TMP/includes.chroot"; then
  python3 - "$MANIFEST" "$STAGE_TMP/includes.chroot" <<'PY' || FAIL=1
import os, pathlib, stat, sys
def _bounded(path, limit=1048576, head=False):
    # O_NONBLOCK + fstat: a fifo/huge file in the checked tree
    # refuses instead of hanging the validator or loading whole.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        assert stat.S_ISREG(os.fstat(fd).st_mode), \
            f"refusing to read non-regular file: {path}"
        chunks, total = [], 0
        want = limit if head else limit + 1
        while total < want:
            chunk = os.read(fd, min(65536, want - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        assert head or total <= limit, f"file exceeds {limit} bytes: {path}"
        return b"".join(chunks)
    finally:
        os.close(fd)
def _text(path):
    return _bounded(path).decode()
rows = [l.rstrip("\n").split("\t") for l in _text(sys.argv[1]).splitlines(True)
        if l.strip() and not l.startswith("#") and not l.startswith("id\t")]
inc = pathlib.Path(sys.argv[2])
for _id, bin_, name, _group, cats, comment, nodisp, generic, mime, kw, args, _pkg, term in rows:
    assert (inc / "usr/local/bin" / bin_).stat().st_mode & 0o111, bin_
    text = _text(inc / "usr/share/applications" / f"{bin_}.desktop")
    kv = dict(l.split("=", 1) for l in text.splitlines() if "=" in l)
    assert kv["Name"] == name and kv["Terminal"] == term, bin_
    assert kv["Exec"] == (f"{bin_} {args}" if args else bin_), bin_
    # crabby-shell is hidden in the ISO (it is the session).
    assert (kv.get("NoDisplay") == "true") == (nodisp == "true" or bin_ == "crabby-shell"), bin_
    assert kv.get("MimeType", "") == mime, bin_
    # Per-app icon parity with linux/install.sh: suite SVG (with the
    # asset-name mapping) staged under the binary name and named in
    # Icon=, else the shared crabbyfiles icon.
    asset = {"crabby-devmgr": "crabby-device-manager",
             "crabby-diskmgr": "crabby-disk-management",
             "crabby-eventviewer": "crabby-event-viewer",
             "crabby-wm": "crabby-window-management"}.get(bin_, bin_)
    root = pathlib.Path(sys.argv[1]).resolve().parents[1]
    if (root / "assets/icons/suite" / f"{asset}.svg").is_file():
        assert kv["Icon"] == bin_, (bin_, kv.get("Icon"))
        staged = (inc / "usr/share/icons/hicolor/scalable/apps"
                  / f"{bin_}.svg")
        assert _bounded(staged, 4194304) == _bounded(
            root / "assets/icons/suite" / f"{asset}.svg", 4194304), bin_
    else:
        assert kv["Icon"] == "crabbyfiles", (bin_, kv.get("Icon"))
skel = _text(inc / "etc/skel/.config/mimeapps.list")
mirror = _text(inc / "usr/share/applications/mimeapps.list")
assert skel == mirror, "system mimeapps.list must mirror skel"
assert (inc / "usr/share/icons/hicolor/256x256/apps/crabbyfiles.png").is_file()
# The polkit helper ships beside the suite, executable, with no
# desktop entry (it is not a launchable app).
helper = inc / "usr/local/bin/crabby-installer-helper"
assert helper.stat().st_mode & 0o111, "helper not staged executable"
assert not (inc / "usr/share/applications/crabby-installer-helper.desktop").exists()
# Suite manifest: every binary/desktop/helper/policy/wrapper the
# boot smoke will verify in-guest, exactly staged modes.
manifest = _text(inc / "usr/share/crabby/suite-manifest")
entries = [l.split(" ", 1) for l in manifest.splitlines()
           if l and not l.startswith("#")]
entry_set = {(k, v) for k, v in entries}
assert len(entries) == len(entry_set), "duplicate suite-manifest entries"
for _id, bin_, *_rest in rows:
    assert ("exec", f"usr/local/bin/{bin_}") in entry_set, bin_
    assert ("file", f"usr/share/applications/{bin_}.desktop") in entry_set, bin_
    mode = (inc / "usr/local/bin" / bin_).stat().st_mode & 0o777
    assert mode == 0o755, (bin_, oct(mode))
for wrapper in ("crabby-boot-smoke", "crabby-first-boot",
                "crabby-persistence-setup", "crabby-recovery-status",
                "crabby-snapshot-setup", "crabby-update",
                "crabby-update-check", "crabby-installer-helper"):
    assert ("exec", f"usr/local/bin/{wrapper}") in entry_set, wrapper
    mode = (inc / "usr/local/bin" / wrapper).stat().st_mode & 0o777
    assert mode == 0o755, (wrapper, oct(mode))
assert ("file", "usr/share/polkit-1/actions/"
        "org.crabbyfiles.installer.policy") in entry_set
assert ("file", "usr/share/xsessions/crabby.desktop") in entry_set
for kind, rel in entries:
    assert kind in ("exec", "file"), (kind, rel)
    assert (inc / rel).is_file() and not (inc / rel).is_symlink(), rel
mmode = (inc / "usr/share/crabby/suite-manifest").stat().st_mode & 0o777
assert mmode == 0o644, oct(mmode)
for autostart in ("etc/skel/.config/openbox/autostart",
                  "etc/xdg/openbox/autostart"):
    mode = (inc / autostart).stat().st_mode & 0o777
    assert mode == 0o755, (autostart, oct(mode))
print(f"dry-run staging: {len(rows)} binaries + desktop entries staged, mimeapps mirrored, suite-manifest whole")
PY
else
  err "dry-run staging via stage-suite.sh failed"
fi
# Symlinked ancestor of the includes dir must refuse before
# staging anything through it.
mkdir -p "$STAGE_TMP/linkparent-real/includes.chroot"
ln -s "$STAGE_TMP/linkparent-real" "$STAGE_TMP/linkparent"
if sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" \
    "$STAGE_TMP/linkparent/includes.chroot" >/dev/null 2>&1; then
  err "stage-suite.sh staged through a symlinked ancestor"
fi
[ ! -e "$STAGE_TMP/linkparent-real/includes.chroot/usr" ] \
  || err "stage-suite.sh wrote through symlinked ancestor"
# Boot-smoke payload fixture: plain mode over the staged root
# (fixture-verify path) passes whole, then a removed manifest
# entry fails closed with the entry named.
printf 'ID=crabby\n' > "$STAGE_TMP/includes.chroot/etc/os-release"
printf 'crabby.smoke=1\n' > "$STAGE_TMP/smoke-cmdline"
SMOKE_FIXTURE_OUT=$(CRABBY_SMOKE_CMDLINE_FILE="$STAGE_TMP/smoke-cmdline" \
  CRABBY_INSTALL_ROOT="$STAGE_TMP/includes.chroot" \
  CRABBY_SMOKE_SERIAL="$STAGE_TMP/smoke-serial" \
  CRABBY_SMOKE_NO_POWEROFF=1 \
  sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null \
  | tail -n 1)
[ "$SMOKE_FIXTURE_OUT" = "CRABBY_BOOT_OK" ] \
  || err "boot-smoke plain fixture over staged root: $SMOKE_FIXTURE_OUT"
rm "$STAGE_TMP/includes.chroot/usr/local/bin/crabby-agent-mcp"
SMOKE_FIXTURE_OUT=$(CRABBY_SMOKE_CMDLINE_FILE="$STAGE_TMP/smoke-cmdline" \
  CRABBY_INSTALL_ROOT="$STAGE_TMP/includes.chroot" \
  CRABBY_SMOKE_SERIAL="$STAGE_TMP/smoke-serial" \
  CRABBY_SMOKE_NO_POWEROFF=1 \
  sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null \
  | tail -n 1)
case "$SMOKE_FIXTURE_OUT" in
  CRABBY_BOOT_FAIL:*suite-manifest-missing:usr/local/bin/crabby-agent-mcp*) ;;
  *) err "boot-smoke missing manifest entry not refused: $SMOKE_FIXTURE_OUT" ;;
esac
echo "boot-smoke fixture: staged payload whole ok, missing manifest entry fails closed"
# Missing-binary staging must fail loudly, never ship a partial suite.
rm "$STAGE_TMP/release/crabby-agent-mcp"
if sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" "$STAGE_TMP/includes.chroot" 2>/dev/null; then
  err "stage-suite.sh succeeded with a missing binary"
fi
# Strict CLI: extra args are usage errors (rc2), never ignored;
# qemu-boot-test env knobs are validated before tool checks.
rc=0; sh "$DISTRO/stage-suite.sh" a b c 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "stage-suite.sh extra arg rc=$rc, want 2"
# Unsafe includes dirs refuse rc2 before mkdir: empty would stage
# into live /usr+/etc; system dirs/children and dot spellings too.
for bad_inc in "" "/" "/usr" "/usr/local" "/etc/skel" "-x" \
               "$STAGE_TMP/../includes.chroot" "$STAGE_TMP//includes.chroot"; do
  rc=0; sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" "$bad_inc" 2>/dev/null || rc=$?
  [ "$rc" = 2 ] || err "stage-suite.sh accepted unsafe includes dir '$bad_inc' rc=$rc"
done
# Symlinks defeat the spelled-path guard: a linked includes dir or
# usr/ component must refuse rc2 with the target untouched, a
# linked release binary counts as missing before anything stages,
# and a linked desktop destination is never written through.
printf '#!/bin/sh\nexit 0\n' > "$STAGE_TMP/release/crabby-agent-mcp"
chmod 755 "$STAGE_TMP/release/crabby-agent-mcp"
mkdir -p "$STAGE_TMP/victim"
ln -s "$STAGE_TMP/victim" "$STAGE_TMP/inc-link"
rc=0; sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" \
  "$STAGE_TMP/inc-link" 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "stage-suite.sh staged through symlinked includes dir rc=$rc"
[ -z "$(ls -A "$STAGE_TMP/victim")" ] \
  || err "stage-suite.sh wrote through symlinked includes dir"
mkdir -p "$STAGE_TMP/inc-usr-link"
ln -s "$STAGE_TMP/victim" "$STAGE_TMP/inc-usr-link/usr"
rc=0; sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" \
  "$STAGE_TMP/inc-usr-link" 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "stage-suite.sh staged through symlinked usr/ rc=$rc"
[ -z "$(ls -A "$STAGE_TMP/victim")" ] \
  || err "stage-suite.sh wrote through symlinked usr/"
mv "$STAGE_TMP/release/crabby-agent" "$STAGE_TMP/crabby-agent.real"
ln -s "$STAGE_TMP/crabby-agent.real" "$STAGE_TMP/release/crabby-agent"
mkdir -p "$STAGE_TMP/inc-bin-link"
rc=0; sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" \
  "$STAGE_TMP/inc-bin-link" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "stage-suite.sh accepted symlinked binary rc=$rc"
[ ! -e "$STAGE_TMP/inc-bin-link/usr" ] \
  || err "stage-suite.sh staged a partial suite before refusing"
rm "$STAGE_TMP/release/crabby-agent"
mv "$STAGE_TMP/crabby-agent.real" "$STAGE_TMP/release/crabby-agent"
mkdir -p "$STAGE_TMP/inc-desk-link/usr/share/applications" \
         "$STAGE_TMP/inc-desk-link/etc/skel/.config"
cp "$CFG/includes.chroot/etc/skel/.config/mimeapps.list" \
   "$STAGE_TMP/inc-desk-link/etc/skel/.config/mimeapps.list"
echo victim > "$STAGE_TMP/victim.desktop"
ln -s "$STAGE_TMP/victim.desktop" \
  "$STAGE_TMP/inc-desk-link/usr/share/applications/crabby-agent.desktop"
rc=0; sh "$DISTRO/stage-suite.sh" "$STAGE_TMP/release" \
  "$STAGE_TMP/inc-desk-link" 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "stage-suite.sh wrote through symlinked desktop rc=$rc"
[ "$(cat "$STAGE_TMP/victim.desktop")" = victim ] \
  || err "stage-suite.sh truncated symlinked desktop target"
# Bounded catalog + staged-source reads: a fifo catalog hangs
# stage-suite.sh/build-iso.sh forever, an oversized one loads
# whole, and a fifo shared icon / skel mimeapps.list hangs the
# install copy after partial staging. All must refuse rc1 under
# timeout with nothing staged/created. Fixture roots copy the
# real scripts so ROOT resolves inside the fixture.
mkdir -p "$STAGE_TMP/fixroot/packaging/distro" \
         "$STAGE_TMP/fixroot/assets/icons" \
         "$STAGE_TMP/fix-inc/etc/skel/.config"
cp "$DISTRO/stage-suite.sh" "$DISTRO/build-iso.sh" \
   "$STAGE_TMP/fixroot/packaging/distro/"
cp "$CFG/includes.chroot/etc/skel/.config/mimeapps.list" \
   "$STAGE_TMP/fix-inc/etc/skel/.config/mimeapps.list"
printf 'png' > "$STAGE_TMP/fixroot/assets/icons/crabbyfiles-256.png"
mkfifo "$STAGE_TMP/fixroot/packaging/suite-apps.tsv"
rc=0; timeout 10 sh "$STAGE_TMP/fixroot/packaging/distro/stage-suite.sh" \
  "$STAGE_TMP/release" "$STAGE_TMP/fix-inc" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "stage-suite.sh fifo catalog rc=$rc, want 1 (no hang)"
[ ! -e "$STAGE_TMP/fix-inc/usr" ] \
  || err "stage-suite.sh staged with a fifo catalog"
rc=0; timeout 10 sh "$STAGE_TMP/fixroot/packaging/distro/build-iso.sh" \
  "$STAGE_TMP/fix-work" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "build-iso.sh fifo catalog rc=$rc, want 1 (no hang)"
[ ! -e "$STAGE_TMP/fix-work" ] \
  || err "build-iso.sh created workdir with a fifo catalog"
rm "$STAGE_TMP/fixroot/packaging/suite-apps.tsv"
python3 -c 'import sys; sys.stdout.write("x" * 262145)' \
  > "$STAGE_TMP/fixroot/packaging/suite-apps.tsv"
rc=0; timeout 10 sh "$STAGE_TMP/fixroot/packaging/distro/stage-suite.sh" \
  "$STAGE_TMP/release" "$STAGE_TMP/fix-inc" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "stage-suite.sh oversized catalog rc=$rc, want 1"
rc=0; timeout 10 sh "$STAGE_TMP/fixroot/packaging/distro/build-iso.sh" \
  "$STAGE_TMP/fix-work" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "build-iso.sh oversized catalog rc=$rc, want 1"
[ ! -e "$STAGE_TMP/fix-work" ] \
  || err "build-iso.sh created workdir with an oversized catalog"
cp "$MANIFEST" "$STAGE_TMP/fixroot/packaging/suite-apps.tsv"
rm "$STAGE_TMP/fix-inc/etc/skel/.config/mimeapps.list"
mkfifo "$STAGE_TMP/fix-inc/etc/skel/.config/mimeapps.list"
rc=0; timeout 10 sh "$STAGE_TMP/fixroot/packaging/distro/stage-suite.sh" \
  "$STAGE_TMP/release" "$STAGE_TMP/fix-inc" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "stage-suite.sh fifo mimeapps rc=$rc, want 1 (no hang)"
[ ! -e "$STAGE_TMP/fix-inc/usr" ] \
  || err "stage-suite.sh staged a partial suite before fifo mimeapps refusal"
rm "$STAGE_TMP/fix-inc/etc/skel/.config/mimeapps.list"
cp "$CFG/includes.chroot/etc/skel/.config/mimeapps.list" \
   "$STAGE_TMP/fix-inc/etc/skel/.config/mimeapps.list"
rm "$STAGE_TMP/fixroot/assets/icons/crabbyfiles-256.png"
mkfifo "$STAGE_TMP/fixroot/assets/icons/crabbyfiles-256.png"
rc=0; timeout 10 sh "$STAGE_TMP/fixroot/packaging/distro/stage-suite.sh" \
  "$STAGE_TMP/release" "$STAGE_TMP/fix-inc" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "stage-suite.sh fifo shared icon rc=$rc, want 1 (no hang)"
[ ! -e "$STAGE_TMP/fix-inc/usr" ] \
  || err "stage-suite.sh staged a partial suite before fifo icon refusal"
rc=0; sh "$DISTRO/qemu-boot-test.sh" a b c 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "qemu-boot-test.sh extra arg rc=$rc, want 2"
rc=0; QEMU_TIMEOUT_SECS=abc sh "$DISTRO/qemu-boot-test.sh" a 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "qemu-boot-test.sh bad timeout rc=$rc, want 2"
rc=0; QEMU_MEMORY_MB=99999999999999999999 sh "$DISTRO/qemu-boot-test.sh" a 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "qemu-boot-test.sh huge memory rc=$rc, want 2"
# Serial-log destination guard: qemu -serial file: truncates the
# log, and a comma would parse as chardev options. A symlinked
# log/parent, comma/control char, system path, non-regular log, or
# missing log directory refuses rc2 before ISO/tool checks.
echo victim > "$STAGE_TMP/log-victim"
ln -s "$STAGE_TMP/log-victim" "$STAGE_TMP/serial-link.log"
rc=0; sh "$DISTRO/qemu-boot-test.sh" a "$STAGE_TMP/serial-link.log" 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "qemu-boot-test.sh symlinked log rc=$rc, want 2"
[ "$(cat "$STAGE_TMP/log-victim")" = victim ] \
  || err "qemu-boot-test.sh wrote through symlinked log"
mkdir -p "$STAGE_TMP/log-realdir"
ln -s "$STAGE_TMP/log-realdir" "$STAGE_TMP/log-linkdir"
for bad_log in "$STAGE_TMP/log-linkdir/serial.log" \
               "$STAGE_TMP/a,b.log" /etc/crabby-serial.log \
               "$STAGE_TMP/log-realdir" \
               "$STAGE_TMP/no-such-dir/serial.log"; do
  rc=0; sh "$DISTRO/qemu-boot-test.sh" a "$bad_log" 2>/dev/null || rc=$?
  [ "$rc" = 2 ] || err "qemu-boot-test.sh accepted unsafe log '$bad_log' rc=$rc"
done
rc=0; sh "$DISTRO/qemu-boot-test.sh" a \
  "$(printf '%s/a\tb.log' "$STAGE_TMP")" 2>/dev/null || rc=$?
[ "$rc" = 2 ] || err "qemu-boot-test.sh control-char log rc=$rc, want 2"
# An existing regular log passes the guard (overwritten by qemu,
# intended): the run then fails on the dummy ISO, rc1.
echo old > "$STAGE_TMP/serial.log"
rc=0; sh "$DISTRO/qemu-boot-test.sh" a "$STAGE_TMP/serial.log" 2>/dev/null || rc=$?
[ "$rc" = 1 ] || err "qemu-boot-test.sh regular log rc=$rc, want 1 (ISO check)"

# --- first-boot hook: once per home, opt-out honored ---
mkdir -p "$STAGE_TMP/home" "$STAGE_TMP/stubbin"
cat > "$STAGE_TMP/stubbin/crabbyfiles" <<'EOS'
#!/bin/sh
echo "wizard=$CRABBY_WIZARD" >> "$HOME/first-boot-runs"
EOS
cat > "$STAGE_TMP/stubbin/crabby-installer" <<'EOS'
#!/bin/sh
echo "installer $*" >> "$HOME/first-boot-runs"
# Simulate a successful Finish apply: the wizard writes the
# done marker itself (the hook must not mark done for it).
case "${XDG_CONFIG_HOME:-}" in
  /*) CFG_HOME=$XDG_CONFIG_HOME ;;
  *) CFG_HOME="$HOME/.config" ;;
esac
mkdir -p "$CFG_HOME/crabby"
: > "$CFG_HOME/crabby/first-boot-done"
EOS
chmod 755 "$STAGE_TMP/stubbin/crabbyfiles" "$STAGE_TMP/stubbin/crabby-installer"
FB="$CFG/includes.chroot/usr/local/bin/crabby-first-boot"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" sh "$FB"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" sh "$FB"
sleep 1
RUNS=$(wc -l < "$STAGE_TMP/home/first-boot-runs" 2>/dev/null || echo 0)
[ "$RUNS" = "1" ] || err "first-boot ran $RUNS times, want exactly 1"
grep -qx 'installer --first-boot' "$STAGE_TMP/home/first-boot-runs" \
  || err "first-boot did not prefer crabby-installer --first-boot"
# Fallback: without the installer binary, the CrabbyFiles wizard runs.
rm "$STAGE_TMP/stubbin/crabby-installer" "$STAGE_TMP/home/first-boot-runs"
rm -rf "$STAGE_TMP/home/.config"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" sh "$FB"
sleep 1
grep -qx 'wizard=1' "$STAGE_TMP/home/first-boot-runs" \
  || err "first-boot fallback did not launch the wizard (CRABBY_WIZARD=1)"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_FIRST_BOOT=0 sh "$FB"
sleep 1
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "CRABBY_FIRST_BOOT=0 opt-out ignored"
# Recovery/smoke boots skip OOBE and must not consume the marker.
rm -rf "$STAGE_TMP/home/.config"
printf 'boot=live crabby.recovery=1 quiet\n' > "$STAGE_TMP/cmdline"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE="$STAGE_TMP/cmdline" sh "$FB"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "recovery boot ran first-boot wizard"
[ ! -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "recovery boot consumed first-boot marker"
# A quoted label carrying the recovery token is not a recovery
# boot: exact-token parsing must still run the wizard.
rm -rf "$STAGE_TMP/home/.config"
printf 'boot=live label="x crabby.recovery=1 y" quiet\n' > "$STAGE_TMP/cmdline"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE="$STAGE_TMP/cmdline" sh "$FB"
grep -qx 'wizard=1' "$STAGE_TMP/home/first-boot-runs" \
  || err "quoted recovery label falsely skipped first-boot wizard"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
# A failing wizard writes no done marker and retries next login.
cat > "$STAGE_TMP/stubbin/crabby-installer" <<'EOS'
#!/bin/sh
echo "installer $*" >> "$HOME/first-boot-runs"
exit 1
EOS
chmod 755 "$STAGE_TMP/stubbin/crabby-installer"
if HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"; then
  err "first-boot hook swallowed wizard failure"
fi
[ ! -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "failed wizard still marked first-boot done"
cat > "$STAGE_TMP/stubbin/crabby-installer" <<'EOS'
#!/bin/sh
echo "installer $*" >> "$HOME/first-boot-runs"
# Simulate a successful Finish apply: the wizard writes the
# done marker itself (the hook must not mark done for it).
case "${XDG_CONFIG_HOME:-}" in
  /*) CFG_HOME=$XDG_CONFIG_HOME ;;
  *) CFG_HOME="$HOME/.config" ;;
esac
mkdir -p "$CFG_HOME/crabby"
: > "$CFG_HOME/crabby/first-boot-done"
EOS
chmod 755 "$STAGE_TMP/stubbin/crabby-installer"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB" \
  || err "first-boot retry after failure did not succeed"
[ -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "successful retry did not mark first-boot done"
RUNS=$(wc -l < "$STAGE_TMP/home/first-boot-runs" 2>/dev/null || echo 0)
[ "$RUNS" = "2" ] || err "first-boot failure+retry ran $RUNS times, want 2"
# A stale lock left by a killed/power-lost run must not skip setup
# forever: a leftover mkdir lock dir is ignored/reclaimed, a live
# flock holder blocks a second caller, and a killed holder frees it.
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
mkdir -p "$STAGE_TMP/home/.config/crabby/.first-boot-lock"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB" \
  || err "first-boot stale lock dir blocked the wizard"
[ -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "first-boot stale lock: no done marker"
RUNS=$(wc -l < "$STAGE_TMP/home/first-boot-runs" 2>/dev/null || echo 0)
[ "$RUNS" = "1" ] || err "first-boot stale lock ran $RUNS times, want 1"
if command -v flock >/dev/null 2>&1; then
  rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs" "$STAGE_TMP/lock-ready"
  mkdir -p "$STAGE_TMP/home/.config/crabby"
  sh -c 'exec 9>>"$1"; flock 9; : > "$2"; exec sleep 30' _ \
    "$STAGE_TMP/home/.config/crabby/.first-boot-lockfile" "$STAGE_TMP/lock-ready" &
  HOLDER=$!
  i=0
  while [ ! -e "$STAGE_TMP/lock-ready" ] && [ "$i" -lt 50 ]; do
    sleep 0.1; i=$((i + 1))
  done
  [ -e "$STAGE_TMP/lock-ready" ] || err "first-boot lock holder never acquired the flock"
  HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
  [ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot ran while the lock was held"
  kill -9 "$HOLDER" 2>/dev/null || true
  wait "$HOLDER" 2>/dev/null || true
  HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB" \
    || err "first-boot did not recover after the lock holder was killed"
  [ -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "first-boot killed holder: no done marker"
fi
# Without flock, the mkdir+pid fallback reclaims a dead owner's lock
# and still blocks while the owner is alive.
mkdir -p "$STAGE_TMP/minbin"
for tool in cat head mkdir rmdir rm sleep sh; do
  ln -sf "$(command -v "$tool")" "$STAGE_TMP/minbin/$tool"
done
cp "$STAGE_TMP/stubbin/crabby-installer" "$STAGE_TMP/minbin/crabby-installer"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
mkdir -p "$STAGE_TMP/home/.config/crabby/.first-boot-lock"
sleep 0 &
DEAD=$!
wait "$DEAD" 2>/dev/null || true
echo "$DEAD" > "$STAGE_TMP/home/.config/crabby/.first-boot-lock/pid"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/minbin" CRABBY_CMDLINE_FILE=/dev/null sh "$FB" \
  || err "first-boot fallback did not reclaim a dead owner's lock"
[ -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "first-boot fallback reclaim: no done marker"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
mkdir -p "$STAGE_TMP/home/.config/crabby/.first-boot-lock"
echo $$ > "$STAGE_TMP/home/.config/crabby/.first-boot-lock/pid"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/minbin" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot fallback ran while the lock owner was alive"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
# Relative XDG_CONFIG_HOME is invalid per the basedir spec and must
# be ignored (marker lands under $HOME/.config, nothing under cwd);
# relative HOME with no absolute XDG skips quietly, creating nothing.
mkdir -p "$STAGE_TMP/fbcwd"
( cd "$STAGE_TMP/fbcwd" && HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="relcfg" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB" ) \
  || err "first-boot relative XDG_CONFIG_HOME run failed"
[ -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "first-boot relative XDG not ignored (no marker under HOME/.config)"
[ ! -e "$STAGE_TMP/fbcwd/relcfg" ] || err "first-boot wrote marker/lock under cwd for relative XDG_CONFIG_HOME"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
( cd "$STAGE_TMP/fbcwd" && HOME="relhome" XDG_CONFIG_HOME="" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB" ) \
  || err "first-boot relative HOME run failed"
[ ! -e "$STAGE_TMP/fbcwd/relhome" ] || err "first-boot wrote under cwd for relative HOME"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot ran wizard with only a relative HOME"
# Symlinked lockfile / lock dir are never written or reclaimed
# through (same rule as the done marker): wizard does not run and
# the link target is untouched.
mkdir -p "$STAGE_TMP/home/.config/crabby" "$STAGE_TMP/fbvictim"
echo keep > "$STAGE_TMP/fbvictim/pid"
ln -s "$STAGE_TMP/fbvictim/lock-target" "$STAGE_TMP/home/.config/crabby/.first-boot-lockfile"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
[ ! -e "$STAGE_TMP/fbvictim/lock-target" ] || err "first-boot created the symlinked lockfile target"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot ran wizard despite symlinked lockfile"
rm "$STAGE_TMP/home/.config/crabby/.first-boot-lockfile"
ln -s "$STAGE_TMP/fbvictim" "$STAGE_TMP/home/.config/crabby/.first-boot-lock"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/minbin" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
grep -qx keep "$STAGE_TMP/fbvictim/pid" || err "first-boot reclaimed through a symlinked lock dir (victim pid gone/changed)"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot ran wizard despite symlinked lock dir"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs" "$STAGE_TMP/fbcwd" "$STAGE_TMP/fbvictim"
# Installer exiting 0 without writing the marker (closed without
# Finish, or apply failed) must not be marked done by the hook:
# the wizard retries on the next login.
cat > "$STAGE_TMP/stubbin/crabby-installer" <<'EOS'
#!/bin/sh
echo "installer $*" >> "$HOME/first-boot-runs"
EOS
chmod 755 "$STAGE_TMP/stubbin/crabby-installer"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
[ ! -e "$STAGE_TMP/home/.config/crabby/first-boot-done" ] || err "hook marked first-boot done without wizard Finish"
RUNS=$(wc -l < "$STAGE_TMP/home/first-boot-runs" 2>/dev/null || echo 0)
[ "$RUNS" = "2" ] || err "first-boot no-Finish retry ran $RUNS times, want 2"
# Symlinked state dir is refused, never written through.
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
mkdir -p "$STAGE_TMP/home/.config" "$STAGE_TMP/fbvictim2"
ln -s "$STAGE_TMP/fbvictim2" "$STAGE_TMP/home/.config/crabby"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot ran wizard despite symlinked state dir"
[ ! -e "$STAGE_TMP/fbvictim2/first-boot-done" ] || err "first-boot wrote marker through symlinked state dir"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs" "$STAGE_TMP/fbvictim2"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/home/first-boot-runs"
mkdir -p "$STAGE_TMP/fbvictim3"
ln -s "$STAGE_TMP/fbvictim3" "$STAGE_TMP/home/.config"
HOME="$STAGE_TMP/home" XDG_CONFIG_HOME="$STAGE_TMP/home/.config" PATH="$STAGE_TMP/stubbin:$PATH" CRABBY_CMDLINE_FILE=/dev/null sh "$FB"
[ ! -e "$STAGE_TMP/home/first-boot-runs" ] || err "first-boot ran wizard despite symlinked .config"
[ ! -e "$STAGE_TMP/fbvictim3/crabby/first-boot-done" ] || err "first-boot wrote marker through symlinked .config"
rm -rf "$STAGE_TMP/home/.config" "$STAGE_TMP/fbvictim3"
echo "first-boot: once per home, installer preferred, fallback + opt-out + recovery skip + failure retry + stale-lock recovery honored"
# Shipped live scripts refuse extra/unknown args (rc2), never ignore them.
PS="$CFG/includes.chroot/usr/local/bin/crabby-persistence-setup"
RS="$CFG/includes.chroot/usr/local/bin/crabby-recovery-status"
for bad in "--plan extra" "--check a b" "--yes"; do
  # shellcheck disable=SC2086
  rc=0; sh "$PS" $bad >/dev/null 2>&1 || rc=$?
  [ "$rc" = "2" ] || err "crabby-persistence-setup $bad rc=$rc, want 2"
done
for bad in "--json extra" "--status --json" "--restore"; do
  # shellcheck disable=SC2086
  rc=0; CRABBY_RECOVERY_BIN= sh "$RS" $bad >/dev/null 2>&1 || rc=$?
  [ "$rc" = "2" ] || err "crabby-recovery-status $bad rc=$rc, want 2"
done
rc=0; HOME="$STAGE_TMP/home" sh "$FB" extra >/dev/null 2>&1 || rc=$?
[ "$rc" = "2" ] || err "crabby-first-boot extra rc=$rc, want 2"
rc=0; HOME="$STAGE_TMP/home" CRABBY_FIRST_BOOT=maybe sh "$FB" >/dev/null 2>&1 || rc=$?
[ "$rc" = "2" ] || err "CRABBY_FIRST_BOOT=maybe rc=$rc, want 2"
rc=0; env -u HOME -u XDG_CONFIG_HOME sh "$FB" >/dev/null 2>&1 || rc=$?
[ "$rc" = "0" ] || err "crabby-first-boot without HOME/XDG rc=$rc, want 0 (quiet skip)"
echo "live scripts: strict args rc2 (persistence-setup, recovery-status, first-boot)"
rc=0; sh "$PS" --check "" >/dev/null 2>&1 || rc=$?
[ "$rc" = "2" ] || err "crabby-persistence-setup --check empty rc=$rc, want 2"
PS_TMP=$(mktemp -d)
printf '#!/bin/sh\nexit 7\n' > "$PS_TMP/crabby-installer"
chmod +x "$PS_TMP/crabby-installer"
rc=0; PATH="$PS_TMP:$PATH" sh "$PS" --plan >/dev/null 2>&1 || rc=$?
[ "$rc" = "7" ] || err "crabby-persistence-setup --plan masked installer rc=$rc, want 7"
printf 'root=abc\rSPOOF crabby.recovery=0\n' > "$PS_TMP/cmdline-cr"
if CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$PS_TMP/cmdline-cr" sh "$RS" --status 2>/dev/null | grep -q "$(printf '\r')"; then
  err "crabby-recovery-status emitted raw CR"
fi
printf 'root=\377\376 crabby.recovery=0\n' > "$PS_TMP/cmdline-utf8"
CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$PS_TMP/cmdline-utf8" sh "$RS" --json > "$PS_TMP/rec.json" 2>/dev/null || true
python3 -c 'import json,os,stat,sys; path=sys.argv[1]; fd=os.open(path,os.O_RDONLY|getattr(os,"O_NONBLOCK",0)); st=os.fstat(fd); assert stat.S_ISREG(st.st_mode) and st.st_size<=1048576, "non-regular/oversize"; data=os.read(fd,1048577); os.close(fd); assert len(data)<=1048576; json.loads(data.decode("utf-8"))' "$PS_TMP/rec.json" \
  || err "crabby-recovery-status --json emitted invalid UTF-8/JSON"
rm -rf "$PS_TMP"
# Branding hook: hostname/banners alongside os-release + autologin.
for needle in '/etc/hostname' '/etc/issue.net' '/etc/motd'; do
  grep -q "$needle" "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
    || err "branding hook missing $needle"
done
echo "branding: os-release, hostname, issue/issue.net, motd, autologin wired"
# Branding hook never writes through symlinks: Debian's /etc/os-release
# is a link to ../usr/lib/os-release, so `cat >` would overwrite
# Debian's own file; a planted link at any destination would redirect
# the root write. Fixture: symlinked destinations are replaced with
# regular files, targets intact; symlinked lightdm conf.d refuses.
BRAND_TMP="$(mktemp -d)"
mkdir -p "$BRAND_TMP/root/etc" "$BRAND_TMP/victim"
printf 'ID=debian\n' > "$BRAND_TMP/victim/os-release"
printf 'victim\n' > "$BRAND_TMP/victim/issue.net"
printf 'victim\n' > "$BRAND_TMP/victim/hostname"
ln -s "$BRAND_TMP/victim/os-release" "$BRAND_TMP/root/etc/os-release"
ln -s "$BRAND_TMP/victim/issue.net" "$BRAND_TMP/root/etc/issue.net"
ln -s "$BRAND_TMP/victim/hostname" "$BRAND_TMP/root/etc/hostname"
printf 'victim\n' > "$BRAND_TMP/victim/motd"
ln "$BRAND_TMP/victim/motd" "$BRAND_TMP/root/etc/motd"
mkdir -p "$BRAND_TMP/root/etc/skel/.config/openbox" "$BRAND_TMP/root/usr/local/bin"
for f in etc/skel/.config/openbox/autostart usr/local/bin/crabby-first-boot \
    usr/local/bin/crabby-boot-smoke usr/local/bin/crabby-persistence-setup \
    usr/local/bin/crabby-recovery-status usr/local/bin/crabby-snapshot-setup \
    usr/local/bin/crabby-update usr/local/bin/crabby-update-check; do
  printf '#!/bin/sh\n' > "$BRAND_TMP/root/$f"
  chmod 644 "$BRAND_TMP/root/$f"
done
CRABBY_BRANDING_ROOT="$BRAND_TMP/root" \
  sh "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  || err "branding hook failed on symlinked-destination fixture"
[ "$(cat "$BRAND_TMP/victim/os-release")" = "ID=debian" ] \
  || err "branding hook wrote through symlinked os-release"
[ "$(cat "$BRAND_TMP/victim/issue.net")" = "victim" ] \
  || err "branding hook wrote through symlinked issue.net"
[ "$(cat "$BRAND_TMP/victim/hostname")" = "victim" ] \
  || err "branding hook wrote through symlinked hostname"
[ "$(cat "$BRAND_TMP/victim/motd")" = "victim" ] \
  || err "branding hook truncated hardlinked motd"
[ ! -L "$BRAND_TMP/root/etc/os-release" ] \
  && grep -q '^ID=crabby$' "$BRAND_TMP/root/etc/os-release" \
  || err "branding hook did not replace os-release link with crabby file"
[ "$(cat "$BRAND_TMP/root/etc/hostname")" = "crabby" ] \
  || err "branding hook hostname wrong on fixture"
grep -q 'autologin-user=crabby' \
  "$BRAND_TMP/root/etc/lightdm/lightdm.conf.d/10-crabby-autologin.conf" \
  || err "branding hook autologin missing on fixture"
[ -x "$BRAND_TMP/root/usr/local/bin/crabby-first-boot" ] \
  && [ -x "$BRAND_TMP/root/usr/local/bin/crabby-update" ] \
  || err "branding hook did not make live scripts executable"
# Missing live script: the hook must fail the build, not shrug.
mkdir -p "$BRAND_TMP/root3/etc"
rc=0; CRABBY_BRANDING_ROOT="$BRAND_TMP/root3" \
  sh "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  >/dev/null 2>&1 || rc=$?
[ "$rc" != "0" ] || err "branding hook accepted missing live scripts"
# Relative fixture root refuses.
rc=0; CRABBY_BRANDING_ROOT="relative/root" \
  sh "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  >/dev/null 2>&1 || rc=$?
[ "$rc" != "0" ] || err "branding hook accepted relative root"
mkdir -p "$BRAND_TMP/root2/etc/lightdm" "$BRAND_TMP/victim/conf.d"
ln -s "$BRAND_TMP/victim/conf.d" "$BRAND_TMP/root2/etc/lightdm/lightdm.conf.d"
rc=0; CRABBY_BRANDING_ROOT="$BRAND_TMP/root2" \
  sh "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  >/dev/null 2>&1 || rc=$?
[ "$rc" != "0" ] || err "branding hook accepted symlinked lightdm conf.d"
[ ! -e "$BRAND_TMP/victim/conf.d/10-crabby-autologin.conf" ] \
  || err "branding hook wrote autologin through symlinked conf.d"
# Symlinked etc/ component: writes must not leave the fixture.
mkdir -p "$BRAND_TMP/root4" "$BRAND_TMP/victim/etc"
ln -s "$BRAND_TMP/victim/etc" "$BRAND_TMP/root4/etc"
rc=0; CRABBY_BRANDING_ROOT="$BRAND_TMP/root4" \
  sh "$CFG/hooks/normal/0900-crabby-branding.hook.chroot" \
  >/dev/null 2>&1 || rc=$?
[ "$rc" != "0" ] || err "branding hook accepted symlinked etc component"
[ ! -e "$BRAND_TMP/victim/etc/os-release" ] \
  || err "branding hook wrote through symlinked etc component"
rm -rf "$BRAND_TMP"
echo "branding hook: symlinked destinations replaced, conf.d/etc links refused, hardlinks intact, live scripts required executable"

# --- GRUB theme + boot-menu hook (fixture, idempotent) ---
python3 - "$CFG/includes.binary/boot/grub/themes/crabby" <<'PYEOF' || FAIL=1
import os, pathlib, re, stat, struct, sys
def _bounded(path, limit=1048576, head=False):
    # O_NONBLOCK + fstat: a fifo/huge file in the checked tree
    # refuses instead of hanging the validator or loading whole.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        assert stat.S_ISREG(os.fstat(fd).st_mode), \
            f"refusing to read non-regular file: {path}"
        chunks, total = [], 0
        want = limit if head else limit + 1
        while total < want:
            chunk = os.read(fd, min(65536, want - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        assert head or total <= limit, f"file exceeds {limit} bytes: {path}"
        return b"".join(chunks)
    finally:
        os.close(fd)
def _text(path):
    return _bounded(path).decode()
theme_dir = pathlib.Path(sys.argv[1])
text = _text(theme_dir / "theme.txt")
assert text.count("{") == text.count("}"), "theme.txt braces unbalanced"
assert 'desktop-image: "background.png"' in text, "theme has no background"
assert "Crabby Linux (prototype, based on Debian)" in text, "theme title dishonest/missing"
for ref in re.findall(r'"([A-Za-z0-9_.-]+\.png)"', text):
    assert (theme_dir / ref).is_file(), f"theme references missing {ref}"
data = _bounded(theme_dir / "background.png", 24, head=True)
assert data[:8] == b"\x89PNG\r\n\x1a\n", "GRUB background is not a PNG"
w, h = struct.unpack(">II", data[16:24])
assert (w, h) == (1024, 768), f"GRUB background is {w}x{h}, want 1024x768"
print("grub theme: theme.txt balanced, background 1024x768 PNG, refs present")
PYEOF
GRUB_TMP=$(mktemp -d)
mkdir -p "$GRUB_TMP/boot/grub/themes/crabby" "$GRUB_TMP/isolinux"
cp "$CFG/includes.binary/boot/grub/themes/crabby/theme.txt" \
   "$GRUB_TMP/boot/grub/themes/crabby/"
cp "$DISTRO/fixtures/boot-menu/grub.cfg" "$GRUB_TMP/boot/grub/grub.cfg"
cp "$DISTRO/fixtures/boot-menu/isolinux-live.cfg" "$GRUB_TMP/isolinux/live.cfg"
(cd "$GRUB_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary" \
  && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
grep -qx 'set theme=/boot/grub/themes/crabby/theme.txt' "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "boot-menu hook did not wire GRUB theme"
[ "$(grep -c 'themes/crabby/theme.txt' "$GRUB_TMP/boot/grub/grub.cfg")" = "1" ] \
  || err "boot-menu hook is not idempotent (theme wired twice)"
grep -q 'Crabby Linux (prototype, based on Debian) live' "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "boot-menu hook did not rebrand GRUB menu entry"
# Opt-in persistent entry: exactly one, LUKS + home-only wording,
# derived kernel line; the default entry stays non-persistent.
grep -qx 'menuentry "Crabby Linux (persistent, home-only, LUKS)" {' "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "boot-menu hook did not add the persistent GRUB entry"
[ "$(grep -c 'Crabby Linux (persistent' "$GRUB_TMP/boot/grub/grub.cfg")" = "1" ] \
  || err "persistent GRUB entry duplicated (hook not idempotent)"
grep -q 'linux /live/vmlinuz boot=live components hostname=crabby username=crabby persistence persistence-encryption=luks' \
  "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "persistent GRUB entry lacks persistence LUKS params"
[ "$(grep -E '^[[:space:]]*linux[[:space:]]' "$GRUB_TMP/boot/grub/grub.cfg" \
    | grep -Ec '(^|[[:space:]])persistence([[:space:]]|$)')" = "1" ] \
  || err "persistence leaked onto the default GRUB entry"
grep -qx 'label crabby-persistent' "$GRUB_TMP/isolinux/live.cfg" \
  || err "boot-menu hook did not add the persistent isolinux label"
[ "$(grep -c 'label crabby-persistent' "$GRUB_TMP/isolinux/live.cfg")" = "1" ] \
  || err "persistent isolinux label duplicated (hook not idempotent)"
# Recovery entry: exactly one per bootloader, crabby.recovery=1,
# and never any persistent-storage params on the rescue line.
grep -qx 'menuentry "Crabby Linux (recovery, prototype)" {' "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "boot-menu hook did not add the recovery GRUB entry"
[ "$(grep -c 'Crabby Linux (recovery' "$GRUB_TMP/boot/grub/grub.cfg")" = "1" ] \
  || err "recovery GRUB entry duplicated (hook not idempotent)"
grep -q 'crabby.recovery=1' "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "recovery GRUB entry lacks crabby.recovery=1"
if grep 'crabby.recovery=1' "$GRUB_TMP/boot/grub/grub.cfg" | grep -Eq '(^|[[:space:]])persistence'; then
  err "recovery GRUB entry carries persistence params (rescue must not mount persistent volume)"
fi
grep -qx 'label crabby-recovery' "$GRUB_TMP/isolinux/live.cfg" \
  || err "boot-menu hook did not add the recovery isolinux label"
[ "$(grep -c 'label crabby-recovery' "$GRUB_TMP/isolinux/live.cfg")" = "1" ] \
  || err "recovery isolinux label duplicated (hook not idempotent)"
if grep 'crabby.recovery=1' "$GRUB_TMP/isolinux/live.cfg" | grep -Eq '(^|[[:space:]])persistence'; then
  err "recovery isolinux label carries persistence params"
fi
# Without the theme file the hook must be a harmless no-op.
rm -rf "$GRUB_TMP/boot/grub/themes"
printf 'menuentry "Debian GNU/Linux live" { }\n' > "$GRUB_TMP/boot/grub/grub.cfg"
(cd "$GRUB_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
if grep -q 'set theme=' "$GRUB_TMP/boot/grub/grub.cfg"; then
  err "boot-menu hook wired a theme that does not exist"
fi
if grep -q 'persistent' "$GRUB_TMP/boot/grub/grub.cfg"; then
  err "boot-menu hook added persistence without a live entry to derive from"
fi
# Symlinked tmp/config are never written through: a planted
# grub.cfg.crabby-tmp symlink must not be truncated, mv-ed over
# grub.cfg, or receive the derived-entry appends; a symlinked
# grub.cfg/isolinux cfg is skipped entirely.
mkdir -p "$GRUB_TMP/boot/grub/themes/crabby"
cp "$CFG/includes.binary/boot/grub/themes/crabby/theme.txt" \
   "$GRUB_TMP/boot/grub/themes/crabby/"
cp "$DISTRO/fixtures/boot-menu/grub.cfg" "$GRUB_TMP/boot/grub/grub.cfg"
echo victim > "$GRUB_TMP/tmp-victim"
ln -s "$GRUB_TMP/tmp-victim" "$GRUB_TMP/boot/grub/grub.cfg.crabby-tmp"
(cd "$GRUB_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
[ "$(cat "$GRUB_TMP/tmp-victim")" = victim ] \
  || err "boot-menu hook wrote through symlinked crabby-tmp"
[ ! -L "$GRUB_TMP/boot/grub/grub.cfg" ] \
  || err "boot-menu hook replaced grub.cfg with the tmp symlink"
if grep -q 'set theme=' "$GRUB_TMP/boot/grub/grub.cfg"; then
  err "boot-menu hook wired theme despite symlinked crabby-tmp"
fi
rm "$GRUB_TMP/boot/grub/grub.cfg" "$GRUB_TMP/boot/grub/grub.cfg.crabby-tmp" \
  "$GRUB_TMP/isolinux/live.cfg"
echo victim > "$GRUB_TMP/cfg-victim"
ln -s "$GRUB_TMP/cfg-victim" "$GRUB_TMP/boot/grub/grub.cfg"
ln -s "$GRUB_TMP/cfg-victim" "$GRUB_TMP/isolinux/live.cfg"
(cd "$GRUB_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
[ "$(cat "$GRUB_TMP/cfg-victim")" = victim ] \
  || err "boot-menu hook edited/appended through a symlinked config"
[ -L "$GRUB_TMP/boot/grub/grub.cfg" ] \
  || err "boot-menu hook replaced a symlinked grub.cfg"
# A comment mentioning the derived entries must not suppress them.
rm "$GRUB_TMP/boot/grub/grub.cfg" "$GRUB_TMP/isolinux/live.cfg"
cp "$DISTRO/fixtures/boot-menu/grub.cfg" "$GRUB_TMP/boot/grub/grub.cfg"
cp "$DISTRO/fixtures/boot-menu/isolinux-live.cfg" "$GRUB_TMP/isolinux/live.cfg"
printf '# Crabby Linux (persistent mentioned in a comment\n# Crabby Linux (recovery mentioned\n' >> "$GRUB_TMP/boot/grub/grub.cfg"
printf '# label crabby-persistent mentioned\n# label crabby-recovery mentioned\n' >> "$GRUB_TMP/isolinux/live.cfg"
(cd "$GRUB_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
grep -qx 'menuentry "Crabby Linux (persistent, home-only, LUKS)" {' "$GRUB_TMP/boot/grub/grub.cfg" \
  || err "boot-menu comment suppressed persistent GRUB entry"
grep -qx 'label crabby-recovery' "$GRUB_TMP/isolinux/live.cfg" \
  || err "boot-menu comment suppressed recovery isolinux label"
rm -rf "$GRUB_TMP"
echo "grub hook: wires theme once, rebrands, opt-in persistent + recovery entries once, no-op without theme/live entry"

# Derived-entry token safety: a default line carrying persistence
# params must not leak them into recovery (rescue never mounts the
# persistent volume), and a default nopersistence must not block
# the opt-in persistent entry. Inherited crabby.recovery=0 /
# crabby.smoke are stripped whole-token; re-run is idempotent.
DERIVE_TMP=$(mktemp -d)
mkdir -p "$DERIVE_TMP/boot/grub" "$DERIVE_TMP/isolinux"
printf '%s\n' 'menuentry "Debian GNU/Linux live" {' \
  '  linux /live/vmlinuz boot=live components persistence persistence-encryption=luks crabby.smoke=1' \
  '  initrd /live/initrd.img' '}' > "$DERIVE_TMP/boot/grub/grub.cfg"
printf '%s\n' 'label live' '  kernel /live/vmlinuz' \
  '  append boot=live components persistence persistence-encryption=luks crabby.smoke=1' \
  > "$DERIVE_TMP/isolinux/live.cfg"
(cd "$DERIVE_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary" \
  && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
[ "$(grep -c 'Crabby Linux (persistent' "$DERIVE_TMP/boot/grub/grub.cfg")" = "1" ] \
  || err "persistent entry missing/duplicated when default already persistent"
if grep 'crabby.recovery=1' "$DERIVE_TMP/boot/grub/grub.cfg" | grep -Eq '(^|[[:space:]])persistence|crabby\.smoke'; then
  err "recovery GRUB entry inherited persistence/smoke tokens from default"
fi
grep 'crabby.recovery=1' "$DERIVE_TMP/boot/grub/grub.cfg" | grep -q ' nopersistence ' \
  || err "recovery GRUB entry lacks explicit nopersistence"
if grep 'crabby.recovery=1' "$DERIVE_TMP/isolinux/live.cfg" | grep -Eq '(^|[[:space:]])persistence|crabby\.smoke'; then
  err "recovery isolinux label inherited persistence/smoke tokens from default"
fi
rm -rf "$DERIVE_TMP"
DERIVE_TMP=$(mktemp -d)
mkdir -p "$DERIVE_TMP/boot/grub" "$DERIVE_TMP/isolinux"
printf '%s\n' 'menuentry "Debian GNU/Linux live" {' \
  '  linux /live/vmlinuz boot=live components nopersistence crabby.recovery=0' \
  '  initrd /live/initrd.img' '}' > "$DERIVE_TMP/boot/grub/grub.cfg"
printf '%s\n' 'label live' '  kernel /live/vmlinuz' \
  '  append boot=live components nopersistence crabby.recovery=0' \
  > "$DERIVE_TMP/isolinux/live.cfg"
(cd "$DERIVE_TMP" && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary" \
  && sh "$CFG/hooks/normal/0910-crabby-boot-menu.hook.binary")
grep -q 'label crabby-persistent' "$DERIVE_TMP/isolinux/live.cfg" \
  || err "default nopersistence blocked the persistent isolinux label"
if grep 'persistence persistence-encryption=luks' "$DERIVE_TMP/boot/grub/grub.cfg" \
    | grep -Eq 'nopersistence|crabby\.recovery'; then
  err "persistent GRUB entry inherited nopersistence/recovery tokens"
fi
if grep 'persistence persistence-encryption=luks' "$DERIVE_TMP/isolinux/live.cfg" \
    | grep -Eq 'nopersistence|crabby\.recovery'; then
  err "persistent isolinux label inherited nopersistence/recovery tokens"
fi
[ "$(grep -c 'crabby.recovery=1' "$DERIVE_TMP/boot/grub/grub.cfg")" = "1" ] \
  || err "recovery GRUB entry missing/duplicated over default crabby.recovery=0"
if grep 'crabby.recovery=1' "$DERIVE_TMP/boot/grub/grub.cfg" | grep -q 'crabby.recovery=0'; then
  err "recovery GRUB entry kept inherited crabby.recovery=0"
fi
rm -rf "$DERIVE_TMP"
echo "grub hook: derived entries strip inherited mode tokens, nopersistence does not block opt-in"

# --- boot smoke: gated, wired, never on the normal boot line ---
grep -qx 'ConditionKernelCommandLine=crabby.smoke=1' \
  "$CFG/includes.chroot/etc/systemd/system/crabby-boot-smoke.service" \
  || err "boot-smoke unit is not gated on crabby.smoke=1"
[ -L "$CFG/includes.chroot/etc/systemd/system/multi-user.target.wants/crabby-boot-smoke.service" ] \
  || err "boot-smoke unit not enabled (multi-user.target.wants symlink missing)"
grep -q 'CRABBY_BOOT_OK' "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" \
  || err "boot-smoke script has no CRABBY_BOOT_OK marker"
grep -q 'CRABBY_BOOT_OK' "$DISTRO/qemu-boot-test.sh" \
  || err "qemu-boot-test.sh does not assert CRABBY_BOOT_OK"
# The smoke script itself must no-op without the flag (it powers off!).
SMOKE_OUT=$(sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>&1)
case "$SMOKE_OUT" in
  *"no-op"*) ;;
  *) err "boot-smoke script did not no-op without crabby.smoke=1: $SMOKE_OUT" ;;
esac
if grep -q 'crabby.smoke' "$DISTRO/build-iso.sh"; then
  err "build-iso.sh puts crabby.smoke on the normal boot line"
fi
if grep -Eq 'bootappend-live.*persistence' "$DISTRO/build-iso.sh"; then
  err "build-iso.sh enables persistence by default (design is opt-in only)"
fi
# Exact default bootappend tokens: username/hostname/boot=live/
# components and NOTHING else (no persistence, no smoke, no
# recovery) -- the opt-in entries are derived by the hook.
grep -qx '  --bootappend-live "boot=live components hostname=crabby username=crabby"' \
  "$DISTRO/build-iso.sh" \
  || err "build-iso.sh --bootappend-live is not exactly 'boot=live components hostname=crabby username=crabby'"
# Key lb config flags pinned against docs/apt sources: trixie,
# amd64, iso-hybrid, no debian-installer, Debian mirrors and
# archive areas matching the shipped apt sources components.
for flag in '--mode debian' '--distribution trixie' \
            '--architectures amd64' '--binary-images iso-hybrid' \
            '--debian-installer none' '--security true' \
            '--mirror-bootstrap http://deb.debian.org/debian' \
            '--mirror-binary http://deb.debian.org/debian' \
            '--archive-areas "main contrib non-free-firmware"'; do
  grep -qF -- "$flag" "$DISTRO/build-iso.sh" \
    || err "build-iso.sh lost lb flag: $flag"
done
APT_SRC="$CFG/includes.chroot/etc/apt/sources.list.d/crabby-debian.sources"
grep -qx 'URIs: http://deb.debian.org/debian' "$APT_SRC" \
  || err "apt sources URI does not match build-iso.sh mirrors"
grep -qx 'Components: main contrib non-free-firmware' "$APT_SRC" \
  || err "apt sources components do not match build-iso.sh archive areas"
grep -q 'Suites: trixie' "$APT_SRC" \
  || err "apt sources suite does not match build-iso.sh distribution trixie"
echo "boot smoke: gated on crabby.smoke=1, enabled, normal boot untouched; bootappend + lb flags pinned"
# Marker contract pinned harness<->probe both sides (like the
# persistence markers in check-doc-drift): every marker a
# harness asserts must be emitted by crabby-boot-smoke, and the
# install harness must expect STARTED (preconditions), never a
# completion marker nobody emits yet.
SMOKE_SRC="$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke"
for marker in CRABBY_BOOT_OK CRABBY_BOOT_FAIL \
              CRABBY_PERSIST_WRITE_OK CRABBY_PERSIST_CHECK_OK \
              CRABBY_PERSIST_ABSENT_OK CRABBY_PERSIST_FAIL \
              CRABBY_INSTALL_STARTED CRABBY_INSTALLED_BOOT_OK \
              CRABBY_INSTALL_FAIL CRABBY_RECOVERY_FAIL \
              CRABBY_RECOVERY_RESUME \
              CRABBY_RECOVERY_MANUAL_DESTRUCTIVE \
              CRABBY_RECOVERY_NOT_STARTED \
              CRABBY_RECOVERY_COMPLETED CRABBY_RECOVERY_CORRUPT; do
  grep -q "$marker" "$SMOKE_SRC" \
    || err "boot-smoke does not emit $marker (harness contract)"
done
grep -q 'CRABBY_INSTALL_STARTED' "$DISTRO/qemu-install-test.sh" \
  || err "install harness does not expect CRABBY_INSTALL_STARTED"
grep -q 'CRABBY_INSTALLED_BOOT_OK' "$DISTRO/qemu-install-test.sh" \
  || err "install harness does not expect CRABBY_INSTALLED_BOOT_OK"
grep -q 'expect_install=CRABBY_INSTALL_STARTED' "$DISTRO/qemu-install-test.sh" \
  || err "install manifest does not record expect_install=CRABBY_INSTALL_STARTED"
if grep -q 'expect_install=CRABBY_INSTALL_OK' "$DISTRO/qemu-install-test.sh"; then
  err "install harness expects CRABBY_INSTALL_OK, which no guest code emits (execute_real owed)"
fi
for marker in CRABBY_RECOVERY_RESUME CRABBY_RECOVERY_MANUAL_DESTRUCTIVE \
              CRABBY_RECOVERY_NOT_STARTED CRABBY_RECOVERY_COMPLETED \
              CRABBY_RECOVERY_CORRUPT CRABBY_RECOVERY_FAIL \
              CRABBY_INSTALL_STARTED; do
  grep -q "$marker" "$DISTRO/qemu-powerloss-test.sh" \
    || grep -q 'CRABBY_RECOVERY_%s' "$DISTRO/qemu-powerloss-test.sh" \
    || err "powerloss harness does not assert $marker"
done
echo "marker contract: harness expectations pinned to boot-smoke emissions"

# --- persistence checker over checked-in fixtures (read-only) ---
python3 "$DISTRO/check-persistence.py" >/dev/null \
  || err "persistence template rejected by its own checker"
python3 "$DISTRO/check-persistence.py" \
  "$DISTRO/fixtures/persistence/persistence.conf" >/dev/null \
  || err "persistence checker rejected the fixture home-only conf"
for bad in root-union bind outside-home duplicate malformed empty traversal mixed; do
  if python3 "$DISTRO/check-persistence.py" \
      "$DISTRO/fixtures/persistence/$bad.conf" >/dev/null 2>&1; then
    err "persistence checker accepted fixtures/persistence/$bad.conf"
  fi
done
grep -q 'setup still refused' "$DISTRO/PERSISTENCE.md" \
  || err "PERSISTENCE.md must state destructive setup is still refused"
PERSIST_SETUP="$CFG/includes.chroot/usr/local/bin/crabby-persistence-setup"
sh "$PERSIST_SETUP" --plan | grep -q 'REFUSED' \
  || err "persistence setup wrapper does not refuse the destructive step"
if sh "$PERSIST_SETUP" --yes >/dev/null 2>&1; then
  err "persistence setup wrapper accepted --yes (must not exist)"
fi
# Full-union scope: explicit flag accepts exactly '/ union',
# rejects the home-only conf and the mixed conf.
python3 "$DISTRO/check-persistence.py" --full-union \
  "$DISTRO/fixtures/persistence/root-union.conf" >/dev/null \
  || err "full-union checker rejected '/ union'"
if python3 "$DISTRO/check-persistence.py" --full-union \
    "$DISTRO/fixtures/persistence/persistence.conf" >/dev/null 2>&1; then
  err "full-union checker accepted the home-only conf"
fi
if python3 "$DISTRO/check-persistence.py" --full-union \
    "$DISTRO/fixtures/persistence/mixed.conf" >/dev/null 2>&1; then
  err "full-union checker accepted the mixed conf"
fi
# Strict CLI/input handling: unknown/repeated flags are rc2,
# non-UTF-8 and oversized confs are listed problems, never
# tracebacks or unbounded reads.
PERSIST_TMP=$(mktemp -d)
printf '\377\376/home/crabby union\n' > "$PERSIST_TMP/bad.conf"
python3 -c "open('$PERSIST_TMP/big.conf','w').write('/home/crabby union\n#' + 'x' * 100000)"
for bad_args in "--bogus" "--full-union --full-union"; do
  rc=0
  # shellcheck disable=SC2086
  python3 "$DISTRO/check-persistence.py" $bad_args >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 2 ] || err "persistence checker accepted bad args: $bad_args"
done
mkfifo "$PERSIST_TMP/fifo.conf"
ln -s "$DISTRO/fixtures/persistence/persistence.conf" "$PERSIST_TMP/link.conf"
for bad_file in bad.conf big.conf missing.conf fifo.conf link.conf; do
  rc=0
  out=$(timeout 10 python3 "$DISTRO/check-persistence.py" "$PERSIST_TMP/$bad_file" 2>&1) || rc=$?
  [ "$rc" -eq 1 ] || err "persistence checker rc != 1 for $bad_file"
  case "$out" in *Traceback*) err "persistence checker tracebacked on $bad_file";; esac
done
# Non-ASCII whitespace must not act as the field separator the
# live-boot consumer would not split on (false-ready conf).
printf '/home/crabby\302\240union\n' > "$PERSIST_TMP/nbsp.conf"
if python3 "$DISTRO/check-persistence.py" "$PERSIST_TMP/nbsp.conf" >/dev/null 2>&1; then
  err "persistence checker accepted NBSP-separated conf"
fi
rm -rf "$PERSIST_TMP"
echo "persistence: fixture conf ok, 8 bad fixtures rejected, full-union scope gated, setup refused (dry-run)"

# --- guest persistence probe (fixture home, no poweroff) ---
# Exercises the exact script the QEMU harness drives in-guest:
# absent on a fresh home, write, check with the same token, and
# the three refusal shapes (wrong token, persistence param on
# the absent boot, missing persistence param on write). The
# smoke flag alone must never enable persistence.
PROBE_TMP=$(mktemp -d)
mkdir -p "$PROBE_TMP/home"
probe() { # cmdline -> stdout marker
  printf '%s\n' "$1" > "$PROBE_TMP/cmdline"
  CRABBY_SMOKE_CMDLINE_FILE="$PROBE_TMP/cmdline" \
  CRABBY_PERSIST_HOME="$PROBE_TMP/home" \
  CRABBY_SMOKE_SERIAL="$PROBE_TMP/serial" \
  CRABBY_SMOKE_NO_POWEROFF=1 \
    sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null
}
BASE="boot=live components hostname=crabby username=crabby crabby.smoke=1"
[ "$(probe "$BASE crabby.persistprobe=absent crabby.persisttoken=tok-1")" \
    = "CRABBY_PERSIST_ABSENT_OK" ] \
  || err "probe absent on fresh home did not report ABSENT_OK"
[ "$(probe "$BASE crabby.persistprobe=write crabby.persisttoken=tok-1 persistence persistence-encryption=none")" \
    = "CRABBY_PERSIST_WRITE_OK" ] \
  || err "probe write did not report WRITE_OK"
[ "$(cat "$PROBE_TMP/home/.crabby-persistence-probe")" = "tok-1" ] \
  || err "probe write left no token marker in home"
[ -e "$PROBE_TMP/home/.config/crabby/first-boot-done" ] \
  || err "probe write left no first-boot-done marker"
[ "$(probe "$BASE crabby.persistprobe=check crabby.persisttoken=tok-1 persistence persistence-encryption=none")" \
    = "CRABBY_PERSIST_CHECK_OK" ] \
  || err "probe check did not report CHECK_OK"
case "$(probe "$BASE crabby.persistprobe=check crabby.persisttoken=wrong persistence")" in
  CRABBY_PERSIST_FAIL:*) ;;
  *) err "probe check accepted a wrong token" ;;
esac
case "$(probe "$BASE crabby.persistprobe=absent crabby.persisttoken=tok-1 persistence")" in
  CRABBY_PERSIST_FAIL:*) ;;
  *) err "probe absent accepted the persistence param" ;;
esac
case "$(probe "$BASE crabby.persistprobe=write crabby.persisttoken=tok-1")" in
  CRABBY_PERSIST_FAIL:*) ;;
  *) err "probe write accepted a boot without the persistence param" ;;
esac
# Quote-aware exact tokens: a quoted label must not arm the root
# probe, satisfy the persistence gate, or hide behind duplicates.
case "$(probe 'boot=live label="x crabby.smoke=1 y" persistence crabby.persistprobe=write crabby.persisttoken=tok-1')" in
  *no-op*) ;;
  *) err "quoted smoke label armed the boot-smoke probe" ;;
esac
case "$(probe "$BASE crabby.persistprobe=write crabby.persisttoken=tok-1 label=\"x persistence y\"")" in
  CRABBY_PERSIST_FAIL:*persistence-param-missing*) ;;
  *) err "quoted persistence label satisfied the persistence gate" ;;
esac
case "$(probe "$BASE crabby.smoke=0 crabby.persistprobe=write crabby.persisttoken=tok-1 persistence")" in
  *no-op*) ;;
  *) err "conflicting crabby.smoke=0/1 still armed the probe" ;;
esac
case "$(probe "$BASE crabby.persistprobe=write crabby.persistprobe=absent crabby.persisttoken=tok-1 persistence")" in
  CRABBY_PERSIST_FAIL:*bad-mode:conflict*) ;;
  *) err "conflicting persistprobe modes did not fail closed" ;;
esac
case "$(probe "$BASE crabby.persistprobe=absent crabby.persisttoken=tok-1 persistence nopersistence")" in
  CRABBY_PERSIST_FAIL:*persistence-param-ambiguous*) ;;
  *) err "persistence+nopersistence did not fail closed" ;;
esac
# Symlink safety: the probe runs as root against a
# user-controlled persisted home, so a planted symlink at the
# marker, the done file, or a .config component must be
# refused, never followed -- and a dangling marker link counts
# as present on the absent boot.
probe_in() { # home cmdline -> stdout marker
  printf '%s\n' "$2" > "$PROBE_TMP/cmdline"
  CRABBY_SMOKE_CMDLINE_FILE="$PROBE_TMP/cmdline" \
  CRABBY_PERSIST_HOME="$1" \
  CRABBY_SMOKE_SERIAL="$PROBE_TMP/serial" \
  CRABBY_SMOKE_NO_POWEROFF=1 \
    sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null
}
mkdir -p "$PROBE_TMP/linkhome" "$PROBE_TMP/outside"
printf 'victim\n' > "$PROBE_TMP/outside/victim"
ln -s "$PROBE_TMP/outside/victim" "$PROBE_TMP/linkhome/.crabby-persistence-probe"
case "$(probe_in "$PROBE_TMP/linkhome" "$BASE crabby.persistprobe=write crabby.persisttoken=tok-1 persistence")" in
  CRABBY_PERSIST_FAIL:*symlinked-probe-path*) ;;
  *) err "probe write followed a symlinked marker" ;;
esac
[ "$(cat "$PROBE_TMP/outside/victim")" = "victim" ] \
  || err "probe write overwrote the marker symlink target"
mkdir -p "$PROBE_TMP/linkhome2/.config/crabby"
printf 'victim\n' > "$PROBE_TMP/outside/victim2"
ln -s "$PROBE_TMP/outside/victim2" \
  "$PROBE_TMP/linkhome2/.config/crabby/first-boot-done"
case "$(probe_in "$PROBE_TMP/linkhome2" "$BASE crabby.persistprobe=write crabby.persisttoken=tok-1 persistence")" in
  CRABBY_PERSIST_FAIL:*symlinked-probe-path*) ;;
  *) err "probe write followed a symlinked first-boot-done" ;;
esac
[ "$(cat "$PROBE_TMP/outside/victim2")" = "victim" ] \
  || err "probe write truncated the first-boot-done symlink target"
mkdir -p "$PROBE_TMP/linkhome3" "$PROBE_TMP/outside/config"
ln -s "$PROBE_TMP/outside/config" "$PROBE_TMP/linkhome3/.config"
case "$(probe_in "$PROBE_TMP/linkhome3" "$BASE crabby.persistprobe=write crabby.persisttoken=tok-1 persistence")" in
  CRABBY_PERSIST_FAIL:*symlinked-probe-path*) ;;
  *) err "probe write followed a symlinked .config" ;;
esac
[ ! -e "$PROBE_TMP/outside/config/crabby" ] \
  || err "probe write created directories through the .config symlink"
mkdir -p "$PROBE_TMP/linkhome4"
ln -s "$PROBE_TMP/outside/no-such-target" \
  "$PROBE_TMP/linkhome4/.crabby-persistence-probe"
case "$(probe_in "$PROBE_TMP/linkhome4" "$BASE crabby.persistprobe=absent crabby.persisttoken=tok-1")" in
  CRABBY_PERSIST_FAIL:*) ;;
  *) err "probe absent missed a dangling marker symlink" ;;
esac
# Non-regular/huge marker: a fifo in the user-controlled home
# must fail the probe, never hang the root service; a huge
# marker is read bounded and mismatches.
mkdir -p "$PROBE_TMP/fifohome/.config/crabby"
mkfifo "$PROBE_TMP/fifohome/.crabby-persistence-probe"
touch "$PROBE_TMP/fifohome/.config/crabby/first-boot-done"
for mode in check write; do
  printf '%s\n' "$BASE crabby.persistprobe=$mode crabby.persisttoken=tok-1 persistence" \
    > "$PROBE_TMP/cmdline"
  OUT=$(timeout 10 env CRABBY_SMOKE_CMDLINE_FILE="$PROBE_TMP/cmdline" \
    CRABBY_PERSIST_HOME="$PROBE_TMP/fifohome" \
    CRABBY_SMOKE_SERIAL="$PROBE_TMP/serial" CRABBY_SMOKE_NO_POWEROFF=1 \
    sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null)
  case "$OUT" in
    CRABBY_PERSIST_FAIL:*non-regular-probe-path*) ;;
    *) err "probe $mode did not refuse a fifo marker: $OUT" ;;
  esac
done
mkdir -p "$PROBE_TMP/hugehome/.config/crabby"
{ printf 'tok-1\n'; head -c 65536 /dev/zero | tr '\0' 'x'; } \
  > "$PROBE_TMP/hugehome/.crabby-persistence-probe"
touch "$PROBE_TMP/hugehome/.config/crabby/first-boot-done"
case "$(probe_in "$PROBE_TMP/hugehome" "$BASE crabby.persistprobe=check crabby.persisttoken=tok-1 persistence")" in
  CRABBY_PERSIST_FAIL:*) ;;
  *) err "probe check accepted a huge padded marker" ;;
esac
rm -rf "$PROBE_TMP"
echo "persistence probe: absent/write/check ok, wrong-token and param misuse refused, symlinked/non-regular probe paths refused"

# --- QEMU persistence harness: dry-run image construction ---
# Proves the labelled ext4 fixture image builds and reads back
# (label + conf) without root; it does NOT prove a built ISO
# persists -- that is the harness's three-boot run, manual/CI
# opt-in (see PERSISTENCE.md). LUKS mode without an ISO must
# refuse with usage, never fake a pass.
HARNESS_TMP=$(mktemp -d)
if sh "$DISTRO/qemu-persistence-test.sh" --dry-run "$HARNESS_TMP" \
    > "$HARNESS_TMP/dry-run.log" 2>&1; then
  grep -q 'DRY-RUN OK' "$HARNESS_TMP/dry-run.log" \
    || err "persistence harness dry-run did not report DRY-RUN OK"
  [ -s "$HARNESS_TMP/persistence.img" ] \
    || err "persistence harness dry-run built no image"
else
  err "persistence harness --dry-run failed: $(cat "$HARNESS_TMP/dry-run.log")"
fi
if sh "$DISTRO/qemu-persistence-test.sh" --luks >"$HARNESS_TMP/luks-noiso.log" 2>&1; then
  err "persistence harness --luks without ISO succeeded"
fi
grep -q 'usage: qemu-persistence-test.sh \[--luks\]' "$HARNESS_TMP/luks-noiso.log" \
  || err "persistence harness --luks refusal lacks usage"
if sh "$DISTRO/qemu-persistence-test.sh" --luks "$HARNESS_TMP/no.iso" >/dev/null 2>&1; then
  err "persistence harness --luks accepted a missing ISO"
fi
# Serial passphrase driver fixture: a fake guest console that
# prompts, accepts only the right passphrase, and re-prompts on
# a wrong one. Correct entry must reach the marker, wrong entry
# must fail closed (marker absent), and the passphrase must
# never land in the serial log.
cat > "$HARNESS_TMP/fake-guest.sh" <<'FAKE'
#!/bin/sh
printf 'Please unlock disk sda1: '
read -r pass
if [ "$pass" = "fixture-pass" ]; then echo; echo CRABBY_PERSIST_CHECK_OK; exit 0; fi
printf '\nNo key available with this passphrase.\nPlease unlock disk sda1: '
read -r pass
echo; echo CRABBY_PERSIST_FAIL; exit 0
FAKE
printf 'fixture-pass\n' | python3 "$DISTRO/qemu-serial-driver.py" \
    --log "$HARNESS_TMP/driver-ok.log" --timeout 30 \
    --expect CRABBY_PERSIST_CHECK_OK \
    --expect-absent CRABBY_PERSIST_FAIL --passphrase-fd 3 \
    -- /bin/sh "$HARNESS_TMP/fake-guest.sh" 3<&0 >/dev/null \
  || err "serial driver correct-passphrase fixture failed"
printf 'wrong-pass\n' | python3 "$DISTRO/qemu-serial-driver.py" \
    --log "$HARNESS_TMP/driver-wrong.log" --timeout 30 \
    --fail-closed --expect-absent CRABBY_PERSIST_CHECK_OK \
    --passphrase-fd 3 \
    -- /bin/sh "$HARNESS_TMP/fake-guest.sh" 3<&0 >/dev/null \
  || err "serial driver wrong-passphrase fixture did not fail closed"
if grep -q 'fixture-pass' "$HARNESS_TMP/driver-ok.log"; then
  err "serial driver leaked passphrase into log"
fi
# Echoing guest: console echo of the typed passphrase must be
# redacted from the log, not recorded verbatim.
cat > "$HARNESS_TMP/echo-guest.sh" <<'ECHO'
#!/bin/sh
printf 'Please unlock disk sda1: '
read -r pass
printf '%s\nCRABBY_PERSIST_CHECK_OK\n' "$pass"
ECHO
printf 'fixture-pass\n' | python3 "$DISTRO/qemu-serial-driver.py" \
    --log "$HARNESS_TMP/driver-echo.log" --timeout 30 \
    --expect CRABBY_PERSIST_CHECK_OK --passphrase-fd 3 \
    -- /bin/sh "$HARNESS_TMP/echo-guest.sh" 3<&0 >/dev/null \
  || err "serial driver echoing-guest fixture failed"
if grep -q 'fixture-pass' "$HARNESS_TMP/driver-echo.log"; then
  err "serial driver leaked echoed passphrase into log"
fi
grep -q '\[redacted\]' "$HARNESS_TMP/driver-echo.log" \
  || err "serial driver echo redaction missing from log"
# Argument validation: fd 0/1/2, non-positive timeout/prompts.
# set +e around the loop: under set -e the first rc2 refusal
# exits the validator before the $? check can run.
set +e
for bad in "--passphrase-fd 0" "--passphrase-fd 2" "--timeout -5" \
           "--timeout inf" "--timeout 99999" "--max-prompts 0" \
           "--log $HARNESS_TMP/dup.log" "--expect Y" \
           "--fail-closed"; do
  # shellcheck disable=SC2086
  python3 "$DISTRO/qemu-serial-driver.py" \
      --log "$HARNESS_TMP/driver-bad.log" --expect X $bad \
      -- true >/dev/null 2>&1
  [ "$?" = "2" ] || err "serial driver bad args not rc2: $bad"
done
set -e
# Passphrase with leading/trailing spaces must not be mangled
# by strip(): the fake guest expects the exact spaced value.
cat > "$HARNESS_TMP/space-guest.sh" <<'SPACE'
#!/bin/sh
printf 'Please unlock disk sda1: '
IFS= read -r pass
if [ "$pass" = " fixture pass " ]; then echo; echo CRABBY_PERSIST_CHECK_OK; exit 0; fi
echo; echo CRABBY_PERSIST_FAIL; exit 0
SPACE
printf ' fixture pass \n' | python3 "$DISTRO/qemu-serial-driver.py" \
    --log "$HARNESS_TMP/driver-space.log" --timeout 30 \
    --expect CRABBY_PERSIST_CHECK_OK --passphrase-fd 3 \
    -- /bin/sh "$HARNESS_TMP/space-guest.sh" 3<&0 >/dev/null \
  || err "serial driver mangled a spaced passphrase"
# Log destination guard: the driver truncates --log for the
# whole boot, so a symlinked log/parent, a non-regular log, and
# a system path must refuse rc2 with the victim intact (same
# class as the qemu-boot-test.sh serial-log guard).
printf 'victim\n' > "$HARNESS_TMP/driver-victim.txt"
ln -s driver-victim.txt "$HARNESS_TMP/driver-link.log"
ln "$HARNESS_TMP/driver-victim.txt" "$HARNESS_TMP/driver-hardlink.log"
mkdir "$HARNESS_TMP/driver-realdir"
ln -s driver-realdir "$HARNESS_TMP/driver-linkdir"
mkfifo "$HARNESS_TMP/driver-fifo.log"
set +e
for badlog in "$HARNESS_TMP/driver-link.log" \
              "$HARNESS_TMP/driver-hardlink.log" \
              "$HARNESS_TMP/driver-linkdir/x.log" \
              "$HARNESS_TMP/driver-fifo.log" \
              "/etc/crabby-driver.log" \
              "$HARNESS_TMP/no-such-dir/x.log"; do
  printf 'fixture-pass\n' | python3 "$DISTRO/qemu-serial-driver.py" \
      --log "$badlog" --expect X --passphrase-fd 3 \
      -- true 3<&0 >/dev/null 2>&1
  [ "$?" = "2" ] || err "serial driver bad log not rc2: $badlog"
done
set -e
grep -q '^victim$' "$HARNESS_TMP/driver-victim.txt" \
  || err "serial driver wrote through symlinked log"
[ ! -e "$HARNESS_TMP/driver-realdir/x.log" ] \
  || err "serial driver wrote through symlinked log directory"
rm -rf "$HARNESS_TMP"
echo "persistence harness: dry-run image ok, --luks refuses without ISO, serial driver fixture ok"

# --- QEMU install harness groundwork + LUKS dry-run plan ---
# Plan checker over good/bad fixtures, dry-run virtual-disk
# construction, clear refusal without ISO/qemu/guest-probe ack,
# LUKS plan-only dry-run. None of this proves an install or an
# encrypted boot; green ISO runs stay owed (TESTING_BACKLOG).
python3 "$DISTRO/check-install-plan.py" \
  "$DISTRO/fixtures/install/plan.conf" \
  "$DISTRO/fixtures/install/plan-luks.conf" >/dev/null \
  || err "install plan checker rejected good fixtures"
for bad in device-target tiny-disk bad-layout bad-token unknown-key negative-size path-name underscore-int; do
  if python3 "$DISTRO/check-install-plan.py" \
      "$DISTRO/fixtures/install/$bad.conf" >/dev/null 2>&1; then
    err "install plan checker accepted fixtures/install/$bad.conf"
  fi
done
# Oversized and huge-digit plans are listed problems, never a
# full-file load or an int-conversion traceback.
PLAN_TMP=$(mktemp -d)
python3 -c 'import sys; sys.stdout.write("x" * 70000)' > "$PLAN_TMP/oversized.conf"
sed "s/^disk_size_gib=.*/disk_size_gib=$(python3 -c 'print("9" * 5000)')/" \
  "$DISTRO/fixtures/install/plan.conf" > "$PLAN_TMP/huge-digits.conf"
# root_fs xfs is not an installer root choice (ext4/btrfs only,
# even though xfsprogs ships for the disk manager); strict CLI
# flags/duplicates are rc2; symlinked/fifo plans refuse.
sed 's/^root_fs=.*/root_fs=xfs/' "$DISTRO/fixtures/install/plan.conf" \
  > "$PLAN_TMP/xfs-root.conf"
if python3 "$DISTRO/check-install-plan.py" "$PLAN_TMP/xfs-root.conf" >/dev/null 2>&1; then
  err "install plan checker accepted root_fs=xfs"
fi
# Layout must leave home the rest of the disk; reserved username.
sed 's/home:rest/home:1024/' "$DISTRO/fixtures/install/plan.conf" \
  > "$PLAN_TMP/no-home-rest.conf"
sed 's/^username=.*/username=root/' "$DISTRO/fixtures/install/plan.conf" \
  > "$PLAN_TMP/root-user.conf"
for bad_plan in no-home-rest root-user; do
  if python3 "$DISTRO/check-install-plan.py" "$PLAN_TMP/$bad_plan.conf" >/dev/null 2>&1; then
    err "install plan checker accepted $bad_plan plan"
  fi
done
# Canonical key=value only: the harness reads plans back with
# sed 's/^key=//p', so spellings a lenient checker stripped
# into validity (leading/trailing space, spaces around '=',
# CRLF) read back empty/different there — checker-OK,
# harness-broken. They must refuse here.
sed 's/^disk_size_gib=/ disk_size_gib=/' "$DISTRO/fixtures/install/plan.conf" \
  > "$PLAN_TMP/leading-space.conf"
sed 's/^disk_size_gib=/disk_size_gib =/' "$DISTRO/fixtures/install/plan.conf" \
  > "$PLAN_TMP/space-eq.conf"
sed 's/^disk_size_gib=16$/disk_size_gib=16 /' "$DISTRO/fixtures/install/plan.conf" \
  > "$PLAN_TMP/trailing-space.conf"
awk '{ printf "%s\r\n", $0 }' \
  "$DISTRO/fixtures/install/plan.conf" > "$PLAN_TMP/crlf.conf"
for bad_plan in leading-space space-eq trailing-space crlf; do
  if python3 "$DISTRO/check-install-plan.py" "$PLAN_TMP/$bad_plan.conf" >/dev/null 2>&1; then
    err "install plan checker accepted non-canonical $bad_plan plan"
  fi
done
ln -s "$DISTRO/fixtures/install/plan.conf" "$PLAN_TMP/link.conf"
mkfifo "$PLAN_TMP/fifo.conf"
for bad_plan in "$PLAN_TMP/link.conf" "$PLAN_TMP/fifo.conf"; do
  rc=0; timeout 10 python3 "$DISTRO/check-install-plan.py" "$bad_plan" >/dev/null 2>&1 || rc=$?
  [ "$rc" = 1 ] || err "install plan checker $bad_plan rc=$rc, want 1"
done
set +e
python3 "$DISTRO/check-install-plan.py" --bogus >/dev/null 2>&1
[ "$?" = 2 ] || err "install plan checker accepted a flag (want rc2)"
python3 "$DISTRO/check-install-plan.py" "$DISTRO/fixtures/install/plan.conf" \
  "$DISTRO/fixtures/install/plan.conf" >/dev/null 2>&1
[ "$?" = 2 ] || err "install plan checker accepted duplicate plans (want rc2)"
set -e
for bad in oversized huge-digits; do
  if python3 "$DISTRO/check-install-plan.py" \
      "$PLAN_TMP/$bad.conf" >"$PLAN_TMP/$bad.log" 2>&1; then
    err "install plan checker accepted $bad plan"
  fi
  if grep -q Traceback "$PLAN_TMP/$bad.log"; then
    err "install plan checker tracebacked on $bad plan"
  fi
done
rm -rf "$PLAN_TMP"
INSTALL_TMP=$(mktemp -d)
if sh "$DISTRO/qemu-install-test.sh" --dry-run "$INSTALL_TMP" \
    > "$INSTALL_TMP/dry-run.log" 2>&1; then
  grep -q 'DRY-RUN OK' "$INSTALL_TMP/dry-run.log" \
    || err "install harness dry-run did not report DRY-RUN OK"
  [ -f "$INSTALL_TMP/install-disk.img" ] \
    || err "install harness dry-run built no virtual disk"
  grep -q 'guest_probe=install+verify-modes' "$INSTALL_TMP/install-manifest.txt" \
    || err "install manifest does not state guest probe install+verify modes"
  grep -qx 'expect_install=CRABBY_INSTALL_STARTED' "$INSTALL_TMP/install-manifest.txt" \
    || err "install manifest expect_install is not CRABBY_INSTALL_STARTED"
  grep -qx 'expect_boot=CRABBY_INSTALLED_BOOT_OK' "$INSTALL_TMP/install-manifest.txt" \
    || err "install manifest expect_boot is not CRABBY_INSTALLED_BOOT_OK"
  grep -q 'token_marker=/var/lib/crabby/install-probe-token' "$INSTALL_TMP/install-manifest.txt" \
    || err "install manifest does not state token marker path"
  grep -q 'execute_real=owed' "$INSTALL_TMP/install-manifest.txt" \
    || err "install manifest does not state execute_real owed"
else
  err "install harness --dry-run failed: $(cat "$INSTALL_TMP/dry-run.log")"
fi
if sh "$DISTRO/qemu-install-test.sh" "$INSTALL_TMP/no.iso" >/dev/null 2>&1; then
  err "install harness accepted a missing ISO"
fi
# Fixture-verify: probe/token contract offline. Before the guest
# probe lands in-tree it must refuse (exit 2), never fake green;
# once present it must report FIXTURE-VERIFY OK on the fixture.
if grep -q 'crabby.installprobe' \
    "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null; then
  sh "$DISTRO/qemu-install-test.sh" --fixture-verify "$INSTALL_TMP/fx" \
      > "$INSTALL_TMP/fx.log" 2>&1 \
    || err "fixture-verify failed: $(cat "$INSTALL_TMP/fx.log")"
  grep -q 'FIXTURE-VERIFY OK' "$INSTALL_TMP/fx.log" \
    || err "fixture-verify did not report FIXTURE-VERIFY OK"
else
  if sh "$DISTRO/qemu-install-test.sh" --fixture-verify "$INSTALL_TMP/fx" \
      > "$INSTALL_TMP/fx.log" 2>&1; then
    err "fixture-verify claimed green without guest probe in tree"
  fi
  grep -q 'not in this tree yet' "$INSTALL_TMP/fx.log" \
    || err "fixture-verify refusal does not state probe owed"
fi
# Install-harness destinations: the virtual disk is truncated
# to plan size and the manifest/fixture files are written by
# redirection, so existing disks and symlinked destinations
# must refuse with the victim intact.
mkdir -p "$INSTALL_TMP/victim" "$INSTALL_TMP/linkwork" \
  "$INSTALL_TMP/fxlink/fixture-root/etc"
printf 'keep\n' > "$INSTALL_TMP/victim/keep.txt"
if sh "$DISTRO/qemu-install-test.sh" --dry-run "$INSTALL_TMP" \
    >/dev/null 2>&1; then
  err "install harness dry-run overwrote an existing virtual disk"
fi
grep -q 'guest_probe=install+verify-modes' "$INSTALL_TMP/install-manifest.txt" \
  || err "install harness dry-run re-run clobbered the manifest"
ln -s ../victim/keep.txt "$INSTALL_TMP/linkwork/install-manifest.txt"
if sh "$DISTRO/qemu-install-test.sh" --dry-run "$INSTALL_TMP/linkwork" \
    >/dev/null 2>&1; then
  err "install harness dry-run followed symlinked manifest"
fi
[ "$(cat "$INSTALL_TMP/victim/keep.txt")" = "keep" ] \
  || err "install harness dry-run overwrote manifest symlink target"
ln -s ../../../victim/keep.txt \
  "$INSTALL_TMP/fxlink/fixture-root/etc/os-release"
if sh "$DISTRO/qemu-install-test.sh" --fixture-verify \
    "$INSTALL_TMP/fxlink" >/dev/null 2>&1; then
  err "install harness fixture-verify followed symlinked os-release"
fi
[ "$(cat "$INSTALL_TMP/victim/keep.txt")" = "keep" ] \
  || err "install harness fixture-verify overwrote symlink target"
if sh "$DISTRO/qemu-persistence-test.sh" --luks-dry-run "$INSTALL_TMP/luks" \
    > "$INSTALL_TMP/luks.log" 2>&1; then
  grep -q 'LUKS DRY-RUN OK' "$INSTALL_TMP/luks.log" \
    || err "LUKS dry-run did not report LUKS DRY-RUN OK"
  grep -q 'green ISO run owed' "$INSTALL_TMP/luks/luks-plan.txt" \
    || err "LUKS plan does not state green ISO run owed"
else
  err "LUKS --luks-dry-run failed: $(cat "$INSTALL_TMP/luks.log")"
fi
# Image destinations are truncated+formatted, so existing,
# symlinked, and symlinked-parent targets must refuse with the
# victim intact (make_image mirrors make_luks_image); the LUKS
# plan must not be written through a symlink either.
mkdir -p "$INSTALL_TMP/victim" "$INSTALL_TMP/linkwork" \
  "$INSTALL_TMP/planwork"
printf 'keep\n' > "$INSTALL_TMP/victim/keep.txt"
ln -s ../victim/keep.txt "$INSTALL_TMP/linkwork/persistence.img"
if PERSIST_IMAGE_MB=64 sh "$DISTRO/qemu-persistence-test.sh" \
    --dry-run "$INSTALL_TMP/linkwork" >/dev/null 2>&1; then
  err "persistence harness dry-run followed symlinked persistence.img"
fi
[ "$(cat "$INSTALL_TMP/victim/keep.txt")" = "keep" ] \
  || err "persistence harness dry-run overwrote symlink target"
if PERSIST_IMAGE_MB=64 sh "$DISTRO/qemu-persistence-test.sh" \
    --make-image "$INSTALL_TMP/victim/keep.txt" >/dev/null 2>&1; then
  err "persistence harness --make-image overwrote an existing file"
fi
[ "$(cat "$INSTALL_TMP/victim/keep.txt")" = "keep" ] \
  || err "persistence harness --make-image destroyed existing file"
ln -s victim "$INSTALL_TMP/linkdir"
if PERSIST_IMAGE_MB=64 sh "$DISTRO/qemu-persistence-test.sh" \
    --make-image "$INSTALL_TMP/linkdir/new.img" >/dev/null 2>&1; then
  err "persistence harness --make-image followed symlinked parent"
fi
[ ! -e "$INSTALL_TMP/victim/new.img" ] \
  || err "persistence harness --make-image wrote through symlinked parent"
printf 'plan-keep\n' > "$INSTALL_TMP/victim/plan.txt"
ln -s ../victim/plan.txt "$INSTALL_TMP/planwork/luks-plan.txt"
if PERSIST_IMAGE_MB=64 sh "$DISTRO/qemu-persistence-test.sh" \
    --luks-dry-run "$INSTALL_TMP/planwork" >/dev/null 2>&1; then
  err "LUKS dry-run wrote plan through a symlink"
fi
[ "$(cat "$INSTALL_TMP/victim/plan.txt")" = "plan-keep" ] \
  || err "LUKS dry-run overwrote plan symlink target"
rm -rf "$INSTALL_TMP"
echo "install harness: plan fixtures ok, dry-run disk ok, missing ISO refused; LUKS dry-run plan ok"

# --- QEMU power-loss harness fixtures (gate 3 groundwork) ---
# Scenario journal fixtures + manifest in --dry-run, strict
# args/env, overwrite/symlink refusal, and --fixture-classify
# plumbing. None of this boots QEMU or cuts power: execute_real,
# guest journal writing and a green power-loss run stay owed
# (docs/DISTRO_HELPER.md, TESTING_BACKLOG).
if [ -f "$DISTRO/qemu-powerloss-test.sh" ]; then
  PL_TMP=$(mktemp -d)
  for scenario in resume manual-destructive not-started completed corrupt; do
    set +e
    env -u CRABBY_INSTALLER_BIN -u CRABBY_POWERLOSS_HARNESS_ACK \
        QEMU_TIMEOUT_SECS=420 QEMU_MEMORY_MB=2048 KEEP_WORK=0 \
      sh "$DISTRO/qemu-powerloss-test.sh" --dry-run \
        "$PL_TMP/$scenario" "$scenario" \
        > "$PL_TMP/$scenario.log" 2>&1
    rc=$?
    set -e
    [ "$rc" = "0" ] \
      || err "powerloss dry-run $scenario rc=$rc: $(cat "$PL_TMP/$scenario.log")"
    [ -f "$PL_TMP/$scenario/install-journal.txt" ] \
      && [ ! -L "$PL_TMP/$scenario/install-journal.txt" ] \
      || err "powerloss dry-run $scenario wrote no journal fixture"
    [ -f "$PL_TMP/$scenario/powerloss-manifest.txt" ] \
      && [ ! -L "$PL_TMP/$scenario/powerloss-manifest.txt" ] \
      || err "powerloss dry-run $scenario wrote no manifest"
    grep -q 'DRY-RUN OK' "$PL_TMP/$scenario.log" \
      || err "powerloss dry-run $scenario did not report DRY-RUN OK"
    grep -q "$scenario" "$PL_TMP/$scenario.log" \
      || err "powerloss dry-run $scenario output does not name the scenario"
    grep -qx "scenario=$scenario" \
        "$PL_TMP/$scenario/powerloss-manifest.txt" 2>/dev/null \
      || err "powerloss manifest does not record scenario=$scenario"
    grep -q 'execute_real=owed' \
        "$PL_TMP/$scenario/powerloss-manifest.txt" 2>/dev/null \
      || err "powerloss manifest $scenario does not state execute_real owed"
  done
  # Strict scenario/args/env: a typo must refuse rc2 before
  # any fixture is written, never run a default scenario.
  set +e
  sh "$DISTRO/qemu-powerloss-test.sh" --dry-run \
      "$PL_TMP/unknown" bogus >/dev/null 2>&1
  [ "$?" = "2" ] || err "powerloss dry-run accepted an unknown scenario"
  sh "$DISTRO/qemu-powerloss-test.sh" --dry-run \
      "$PL_TMP/extra" resume extra >/dev/null 2>&1
  [ "$?" = "2" ] || err "powerloss dry-run accepted extra arguments"
  sh "$DISTRO/qemu-powerloss-test.sh" --fixture-classify \
      "$PL_TMP/fx-extra" extra >/dev/null 2>&1
  [ "$?" = "2" ] || err "powerloss fixture-classify accepted extra arguments"
  QEMU_TIMEOUT_SECS=abc sh "$DISTRO/qemu-powerloss-test.sh" \
      --dry-run "$PL_TMP/bad-timeout" resume >/dev/null 2>&1
  [ "$?" = "2" ] || err "powerloss harness accepted QEMU_TIMEOUT_SECS=abc"
  QEMU_MEMORY_MB=abc sh "$DISTRO/qemu-powerloss-test.sh" \
      --dry-run "$PL_TMP/bad-memory" resume >/dev/null 2>&1
  [ "$?" = "2" ] || err "powerloss harness accepted QEMU_MEMORY_MB=abc"
  KEEP_WORK=yes sh "$DISTRO/qemu-powerloss-test.sh" \
      --dry-run "$PL_TMP/bad-keep" resume >/dev/null 2>&1
  [ "$?" = "2" ] || err "powerloss harness accepted KEEP_WORK=yes"
  set -e
  # Re-running into the same dir must refuse rather than
  # overwrite the journal fixture (recovery evidence is never
  # silently replaced); the first journal stays byte-identical.
  if [ -f "$PL_TMP/resume/install-journal.txt" ]; then
    PL_JOURNAL_BEFORE=$(cat "$PL_TMP/resume/install-journal.txt")
    set +e
    sh "$DISTRO/qemu-powerloss-test.sh" --dry-run \
        "$PL_TMP/resume" resume >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" != "0" ] \
      || err "powerloss dry-run overwrote an existing journal fixture"
    [ "$(cat "$PL_TMP/resume/install-journal.txt")" = "$PL_JOURNAL_BEFORE" ] \
      || err "powerloss dry-run re-run clobbered the journal fixture"
  fi
  # A symlinked work dir must refuse with the target untouched:
  # fixtures land where the spelled path says, never through
  # a link planted in a work dir.
  mkdir "$PL_TMP/link-target"
  printf 'keep\n' > "$PL_TMP/link-target/keep.txt"
  ln -s "$PL_TMP/link-target" "$PL_TMP/link-work"
  set +e
  sh "$DISTRO/qemu-powerloss-test.sh" --dry-run \
      "$PL_TMP/link-work" resume >/dev/null 2>&1
  rc=$?
  set -e
  [ "$rc" != "0" ] \
    || err "powerloss dry-run accepted a symlinked work dir"
  [ "$(cat "$PL_TMP/link-target/keep.txt")" = "keep" ] \
    || err "powerloss dry-run wrote through symlinked work dir"
  [ ! -e "$PL_TMP/link-target/install-journal.txt" ] \
    && [ ! -e "$PL_TMP/link-target/powerloss-manifest.txt" ] \
    || err "powerloss dry-run left fixtures in the symlink target"
  # Fixture-classify without a real installer binary refuses
  # rc2, never a fake green; a missing or symlinked binary
  # refuses the same way.
  set +e
  env -u CRABBY_INSTALLER_BIN \
    sh "$DISTRO/qemu-powerloss-test.sh" --fixture-classify \
      "$PL_TMP/fx-unset" >/dev/null 2>&1
  [ "$?" = "2" ] \
    || err "powerloss fixture-classify without CRABBY_INSTALLER_BIN not rc2"
  CRABBY_INSTALLER_BIN=/nonexistent \
    sh "$DISTRO/qemu-powerloss-test.sh" --fixture-classify \
      "$PL_TMP/fx-missing" >/dev/null 2>&1
  [ "$?" = "2" ] \
    || err "powerloss fixture-classify with missing installer not rc2"
  set -e
  # Stub installer: canned verdict lines keyed by the scenario
  # dir name in the journal path, rc1 with no verdict line for
  # corrupt (the --journal-status load-refusal shape). This
  # proves the harness plumbing against the classifier
  # contract only -- it is NOT the real classifier, and a green
  # here says nothing about classify() itself; that proof is
  # the same mode run with the real crabby-installer binary.
  cat > "$PL_TMP/fake-crabby-installer" <<'EOF'
#!/bin/sh
[ "${1:-}" = "--journal-status" ] && [ "$#" = 2 ] || exit 2
case "$2" in
  */manual-destructive/*)
    echo 'verdict: manual intervention required: destructive-job-interrupted: job partition was Started when the install stopped; the disk may be half-rewritten' ;;
  */not-started/*)
    echo 'verdict: not started: nothing destructive happened; the install may start from the beginning' ;;
  */completed/*)
    echo 'verdict: completed: the install already finished' ;;
  */corrupt/*)
    echo "crabby-installer: cannot read install journal $2: corrupt fixture" >&2
    exit 1 ;;
  */resume/*)
    echo 'verdict: resume: continue the install from job 1' ;;
  *)
    echo "fake installer: unknown scenario journal path: $2" >&2
    exit 1 ;;
esac
EOF
  chmod +x "$PL_TMP/fake-crabby-installer"
  ln -s "$PL_TMP/fake-crabby-installer" "$PL_TMP/linked-installer"
  set +e
  CRABBY_INSTALLER_BIN="$PL_TMP/linked-installer" \
    sh "$DISTRO/qemu-powerloss-test.sh" --fixture-classify \
      "$PL_TMP/fx-linked" >/dev/null 2>&1
  [ "$?" = "2" ] \
    || err "powerloss fixture-classify accepted a symlinked installer"
  set -e
  if CRABBY_INSTALLER_BIN="$PL_TMP/fake-crabby-installer" \
      sh "$DISTRO/qemu-powerloss-test.sh" --fixture-classify \
        "$PL_TMP/fx" > "$PL_TMP/fx.log" 2>&1; then
    grep -q 'FIXTURE-CLASSIFY OK' "$PL_TMP/fx.log" \
      || err "powerloss fixture-classify did not report FIXTURE-CLASSIFY OK"
  else
    err "powerloss fixture-classify (stub installer) failed: $(cat "$PL_TMP/fx.log")"
  fi
  # Real mode: a missing ISO refuses rc1; a present dummy ISO
  # without the ack refuses before any boot -- rc1 where
  # qemu/xorriso are absent, rc2 (execute_real owed) where
  # they are present. Either way it must not pass, and the
  # output must say why. No qemu boot is attempted here.
  set +e
  env -u CRABBY_POWERLOSS_HARNESS_ACK \
    sh "$DISTRO/qemu-powerloss-test.sh" "$PL_TMP/no.iso" \
      > "$PL_TMP/real-missing.log" 2>&1
  rc=$?
  set -e
  [ "$rc" = "1" ] \
    || err "powerloss real mode missing ISO rc=$rc, want 1"
  printf 'not an iso\n' > "$PL_TMP/dummy.iso"
  set +e
  env -u CRABBY_POWERLOSS_HARNESS_ACK \
    sh "$DISTRO/qemu-powerloss-test.sh" "$PL_TMP/dummy.iso" \
      "$PL_TMP/real-log" resume > "$PL_TMP/real-noack.log" 2>&1
  rc=$?
  set -e
  case "$rc" in
    1|2) ;;
    *) err "powerloss real mode without ack rc=$rc, want 1 (tools absent) or 2 (owed)" ;;
  esac
  grep -qi 'owed\|not installed' "$PL_TMP/real-noack.log" \
    || err "powerloss real mode refusal does not mention owed/not installed: $(cat "$PL_TMP/real-noack.log")"
  rm -rf "$PL_TMP"
  echo "powerloss harness: five scenario dry-runs ok, strict args/env + overwrite/symlink refused, fixture-classify plumbing ok (stub installer), real mode refuses without ack; green power-loss run owed"
else
  echo "powerloss harness: qemu-powerloss-test.sh not in this tree yet (fixtures skipped; harness + green power-loss run owed)"
fi
# --- guest install probe (fixture installed root, no poweroff) ---
# Fail-closed: only a non-live boot whose root UUID matches
# fstab, with the harness token marker and whole suite payload,
# reports CRABBY_INSTALLED_BOOT_OK. Live params, overlay root,
# UUID mismatch, and wrong token must all fail. Install mode
# reports CRABBY_INSTALL_STARTED on preconditions only; recovery
# mode reports CRABBY_RECOVERY_<SCENARIO> only on a matching
# classifier verdict.
IP_TMP=$(mktemp -d)
mkdir -p "$IP_TMP/root/etc" "$IP_TMP/root/var/lib/crabby" \
  "$IP_TMP/root/usr/local/bin"
printf 'ID=crabby\n' > "$IP_TMP/root/etc/os-release"
printf 'UUID=1111-2222 / ext4 defaults 0 1\n' > "$IP_TMP/root/etc/fstab"
printf 'tok-9\n' > "$IP_TMP/root/var/lib/crabby/install-probe-token"
mkdir -p "$IP_TMP/root/usr/share/crabby" \
  "$IP_TMP/root/usr/share/polkit-1/actions" \
  "$IP_TMP/root/var/lib/crabby-installer"
printf 'policy\n' > "$IP_TMP/root/usr/share/polkit-1/actions/org.crabbyfiles.installer.policy"
for b in crabbyfiles crabby-shell crabby-installer-helper \
         crabby-recovery-status; do
  printf '#!/bin/sh\n' > "$IP_TMP/root/usr/local/bin/$b"
  chmod +x "$IP_TMP/root/usr/local/bin/$b"
done
# Stub installer: canned --journal-status verdicts keyed by a
# scenario word in the journal (classifier contract only).
cat > "$IP_TMP/root/usr/local/bin/crabby-installer" <<'STUB'
#!/bin/sh
[ "$1" = "--journal-status" ] || exit 2
case "$(cat "$2")" in
  *resume*) echo 'verdict: resume: continue the install from job 1' ;;
  *manual*) echo 'verdict: manual intervention required: x' ;;
  *not-started*) echo 'verdict: not started: x' ;;
  *completed*) echo 'verdict: completed: x' ;;
  *exit99*) exit 99 ;;
  *exit0*) exit 0 ;;
  *) echo 'cannot read journal' >&2; exit 1 ;;
esac
STUB
chmod +x "$IP_TMP/root/usr/local/bin/crabby-installer"
printf '%s\n' 'exec usr/local/bin/crabbyfiles' \
  'exec usr/local/bin/crabby-shell' \
  'exec usr/local/bin/crabby-installer' \
  'exec usr/local/bin/crabby-installer-helper' \
  'file usr/share/polkit-1/actions/org.crabbyfiles.installer.policy' \
  > "$IP_TMP/root/usr/share/crabby/suite-manifest"
printf '/dev/vda2 / ext4 rw 0 0\n' > "$IP_TMP/mounts"
iprobe() { # cmdline [mounts] -> stdout marker
  printf '%s\n' "$1" > "$IP_TMP/cmdline"
  CRABBY_SMOKE_CMDLINE_FILE="$IP_TMP/cmdline" \
  CRABBY_INSTALL_ROOT="$IP_TMP/root" \
  CRABBY_SMOKE_MOUNTS_FILE="${2:-$IP_TMP/mounts}" \
  CRABBY_SMOKE_SERIAL="$IP_TMP/serial" \
  CRABBY_SMOKE_NO_POWEROFF=1 \
    sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null
}
IBASE="root=UUID=1111-2222 ro crabby.smoke=1 crabby.installprobe=verify crabby.installtoken=tok-9"
[ "$(iprobe "$IBASE")" = "CRABBY_INSTALLED_BOOT_OK" ] \
  || err "install probe on good fixture did not report INSTALLED_BOOT_OK"
# Install mode: live-boot preconditions -> STARTED (never OK);
# non-live or persistence params fail closed.
[ "$(iprobe "boot=live components crabby.smoke=1 crabby.installprobe=install crabby.installtoken=tok-9")" \
    = "CRABBY_INSTALL_STARTED" ] \
  || err "install probe install mode did not report INSTALL_STARTED"
case "$(iprobe "crabby.smoke=1 crabby.installprobe=install crabby.installtoken=tok-9")" in
  CRABBY_INSTALL_FAIL:*not-live-boot*) ;;
  *) err "install probe install mode accepted a non-live boot" ;;
esac
case "$(iprobe "boot=live persistence crabby.smoke=1 crabby.installprobe=install crabby.installtoken=tok-9")" in
  CRABBY_INSTALL_FAIL:*persistence-param*) ;;
  *) err "install probe install mode accepted persistence param" ;;
esac
# Recovery mode: matching verdict -> scenario marker; missing
# journal and verdict/scenario mismatch fail closed.
printf 'resume journal\n' > "$IP_TMP/root/var/lib/crabby-installer/install-journal.txt"
[ "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=recovery crabby.installtoken=tok-9 crabby.powerlossscenario=resume")" \
    = "CRABBY_RECOVERY_RESUME" ] \
  || err "recovery probe resume fixture did not report RECOVERY_RESUME"
case "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=recovery crabby.installtoken=tok-9 crabby.powerlossscenario=completed")" in
  CRABBY_RECOVERY_FAIL:*verdict-mismatch*) ;;
  *) err "recovery probe accepted a verdict/scenario mismatch" ;;
esac
printf 'garbage\n' > "$IP_TMP/root/var/lib/crabby-installer/install-journal.txt"
[ "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=recovery crabby.installtoken=tok-9 crabby.powerlossscenario=corrupt")" \
    = "CRABBY_RECOVERY_CORRUPT" ] \
  || err "recovery probe corrupt fixture did not report RECOVERY_CORRUPT"
rm "$IP_TMP/root/var/lib/crabby-installer/install-journal.txt"
case "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=recovery crabby.installtoken=tok-9 crabby.powerlossscenario=resume")" in
  CRABBY_RECOVERY_FAIL:*journal-missing*) ;;
  *) err "recovery probe accepted a missing journal" ;;
esac
case "$(iprobe "boot=live $IBASE")" in
  CRABBY_INSTALL_FAIL:*live-boot-param*) ;;
  *) err "install probe accepted a live boot" ;;
esac
case "$(iprobe "$IBASE persistence")" in
  CRABBY_INSTALL_FAIL:*persistence-param*) ;;
  *) err "install probe accepted the persistence param" ;;
esac
printf '/dev/vda2 / ext4 rw 0 0\noverlay / overlay rw 0 0\n' > "$IP_TMP/mounts-stacked"
case "$(iprobe "$IBASE" "$IP_TMP/mounts-stacked")" in
  CRABBY_INSTALL_FAIL:*root-fs:overlay*) ;;
  *) err "install probe read first root mount, not effective overmount" ;;
esac
case "$(iprobe "boot=live \"persistence\" crabby.smoke=1 crabby.installprobe=install crabby.installtoken=tok-9")" in
  CRABBY_INSTALL_FAIL:*persistence-param*) ;;
  *) err "install probe ignored quoted persistence token" ;;
esac
FILLER=$(printf ' filler%.0s' $(seq 1 600))
case "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=install crabby.installtoken=tok-9$FILLER persistence")" in
  CRABBY_INSTALL_FAIL:*cmdline-ambiguous*) ;;
  *) err "install probe dropped late persistence past token cap" ;;
esac
printf 'exit99 journal\n' > "$IP_TMP/root/var/lib/crabby-installer/install-journal.txt"
case "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=recovery crabby.installtoken=tok-9 crabby.powerlossscenario=corrupt")" in
  CRABBY_RECOVERY_FAIL:*corrupt-journal-rc:99*) ;;
  *) err "recovery probe accepted installer exit 99 as corrupt" ;;
esac
printf 'exit0 journal\n' > "$IP_TMP/root/var/lib/crabby-installer/install-journal.txt"
case "$(iprobe "boot=live crabby.smoke=1 crabby.installprobe=recovery crabby.installtoken=tok-9 crabby.powerlossscenario=corrupt")" in
  CRABBY_RECOVERY_FAIL:*corrupt-journal-rc:0*) ;;
  *) err "recovery probe accepted silent installer exit 0 as corrupt" ;;
esac
printf 'overlay / overlay rw 0 0\n' > "$IP_TMP/mounts-overlay"
case "$(iprobe "$IBASE" "$IP_TMP/mounts-overlay")" in
  CRABBY_INSTALL_FAIL:*root-fs:overlay*) ;;
  *) err "install probe accepted an overlay root" ;;
esac
case "$(iprobe "root=UUID=9999-0000 ro crabby.smoke=1 crabby.installprobe=verify crabby.installtoken=tok-9")" in
  CRABBY_INSTALL_FAIL:*fstab-root-uuid-mismatch*) ;;
  *) err "install probe accepted a fstab/root UUID mismatch" ;;
esac
case "$(iprobe "root=UUID=1111-2222 ro crabby.smoke=1 crabby.installprobe=verify crabby.installtoken=wrong")" in
  CRABBY_INSTALL_FAIL:*install-token-marker-mismatch*) ;;
  *) err "install probe accepted a wrong install token" ;;
esac
case "$(iprobe "ro crabby.smoke=1 crabby.installprobe=verify crabby.installtoken=tok-9")" in
  CRABBY_INSTALL_FAIL:*bad-or-missing-root-uuid*) ;;
  *) err "install probe accepted a boot without root=UUID" ;;
esac
# A fifo install-token marker must fail, never hang.
rm "$IP_TMP/root/var/lib/crabby/install-probe-token"
mkfifo "$IP_TMP/root/var/lib/crabby/install-probe-token"
printf '%s\n' "$IBASE" > "$IP_TMP/cmdline"
OUT=$(timeout 10 env CRABBY_SMOKE_CMDLINE_FILE="$IP_TMP/cmdline" \
  CRABBY_INSTALL_ROOT="$IP_TMP/root" \
  CRABBY_SMOKE_MOUNTS_FILE="$IP_TMP/mounts" \
  CRABBY_SMOKE_SERIAL="$IP_TMP/serial" CRABBY_SMOKE_NO_POWEROFF=1 \
  sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null)
case "$OUT" in
  CRABBY_INSTALL_FAIL:*install-token-marker-mismatch*) ;;
  *) err "install probe did not refuse a fifo token marker: $OUT" ;;
esac
# Fifo/oversized probe inputs must fail closed, never hang the
# root service or parse a truncated prefix as verified.
rm "$IP_TMP/root/var/lib/crabby/install-probe-token"
printf 'tok-9\n' > "$IP_TMP/root/var/lib/crabby/install-probe-token"
mkfifo "$IP_TMP/mounts-fifo"
printf '%s\n' "$IBASE" > "$IP_TMP/cmdline"
OUT=$(timeout 10 env CRABBY_SMOKE_CMDLINE_FILE="$IP_TMP/cmdline" \
  CRABBY_INSTALL_ROOT="$IP_TMP/root" \
  CRABBY_SMOKE_MOUNTS_FILE="$IP_TMP/mounts-fifo" \
  CRABBY_SMOKE_SERIAL="$IP_TMP/serial" CRABBY_SMOKE_NO_POWEROFF=1 \
  sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null)
case "$OUT" in
  CRABBY_INSTALL_FAIL:*mounts-unreadable*) ;;
  *) err "install probe did not refuse a fifo mounts file: $OUT" ;;
esac
{ printf '/dev/vda2 / ext4 rw 0 0\n'; head -c 1048576 /dev/zero | tr '\0' 'x'; } \
  > "$IP_TMP/mounts-huge"
case "$(iprobe "$IBASE" "$IP_TMP/mounts-huge")" in
  CRABBY_INSTALL_FAIL:*mounts-unreadable*) ;;
  *) err "install probe parsed an oversized mounts file" ;;
esac
rm "$IP_TMP/root/etc/os-release"
mkfifo "$IP_TMP/root/etc/os-release"
OUT=$(timeout 10 env CRABBY_SMOKE_CMDLINE_FILE="$IP_TMP/cmdline" \
  CRABBY_INSTALL_ROOT="$IP_TMP/root" \
  CRABBY_SMOKE_MOUNTS_FILE="$IP_TMP/mounts" \
  CRABBY_SMOKE_SERIAL="$IP_TMP/serial" CRABBY_SMOKE_NO_POWEROFF=1 \
  sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null)
case "$OUT" in
  CRABBY_INSTALL_FAIL:*os-release*) ;;
  *) err "install probe did not refuse a fifo os-release: $OUT" ;;
esac
rm "$IP_TMP/root/etc/os-release"
printf 'ID=crabby\n' > "$IP_TMP/root/etc/os-release"
rm "$IP_TMP/root/etc/fstab"
mkfifo "$IP_TMP/root/etc/fstab"
OUT=$(timeout 10 env CRABBY_SMOKE_CMDLINE_FILE="$IP_TMP/cmdline" \
  CRABBY_INSTALL_ROOT="$IP_TMP/root" \
  CRABBY_SMOKE_MOUNTS_FILE="$IP_TMP/mounts" \
  CRABBY_SMOKE_SERIAL="$IP_TMP/serial" CRABBY_SMOKE_NO_POWEROFF=1 \
  sh "$CFG/includes.chroot/usr/local/bin/crabby-boot-smoke" 2>/dev/null)
case "$OUT" in
  CRABBY_INSTALL_FAIL:*fstab-root-uuid-mismatch*) ;;
  *) err "install probe did not refuse a fifo fstab: $OUT" ;;
esac
rm -rf "$IP_TMP"
echo "install probe: verify/install/recovery modes ok, live/persistence/overlay/uuid/token/journal refusals fail closed, fifo/oversized probe inputs refused"

# --- update channel wiring (Debian base only, Crabby channel gated) ---
APT_SOURCES="$CFG/includes.chroot/etc/apt/sources.list.d/crabby-debian.sources"
[ -f "$APT_SOURCES" ] || err "missing crabby-debian.sources apt sources"
for needle in 'Suites: trixie trixie-updates' 'Suites: trixie-security' \
  'deb.debian.org/debian-security' 'debian-archive-keyring.gpg'; do
  grep -q "$needle" "$APT_SOURCES" || err "apt sources missing: $needle"
done
if grep -qi 'crabbyfiles.com.*apt\|trusted=yes' "$APT_SOURCES"; then
  err "apt sources point at a Crabby/unsigned repo (signing is Roshan-gated)"
fi
grep -q -- '--security true' "$DISTRO/build-iso.sh" \
  || err "build-iso.sh does not enable the Debian security suite"
UPDATE_CHECK="$CFG/includes.chroot/usr/local/bin/crabby-update-check"
UC_TMP=$(mktemp -d)
printf -- '-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n' > "$UC_TMP/keyring.gpg"
sed "s|Signed-By: .*|Signed-By: $UC_TMP/keyring.gpg|" "$APT_SOURCES" > "$UC_TMP/shipped.sources"
CRABBY_APT_SOURCES="$UC_TMP/shipped.sources" sh "$UPDATE_CHECK" --status \
  | grep -q 'debian base channel: configured' \
  || err "crabby-update-check does not report Debian channel configured"
CRABBY_APT_SOURCES="$UC_TMP/shipped.sources" sh "$UPDATE_CHECK" --status \
  | grep -q 'crabby suite channel: none' \
  || err "crabby-update-check must honestly report no Crabby channel"
if sh "$UPDATE_CHECK" --apply >/dev/null 2>&1; then
  err "crabby-update-check accepted --apply (must refuse in prototype)"
fi
# --status must parse deb822 stanzas, not substring-grep: a comment
# mentioning trixie-security is not a configured security suite.
printf '# trixie-security in a comment only\nTypes: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/comment.sources"
if CRABBY_APT_SOURCES="$UC_TMP/comment.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted comment-only trixie-security"
fi
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\n' > "$UC_TMP/unsigned.sources"
if CRABBY_APT_SOURCES="$UC_TMP/unsigned.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted unsigned stanza"
fi
printf 'Types: deb\nURIs: http://example.invalid/debian\nSuites: trixie trixie-updates trixie-security\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/foreign.sources"
if CRABBY_APT_SOURCES="$UC_TMP/foreign.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted non-Debian URI"
fi
# An empty Signed-By value is not a signature: the bare field name
# must not satisfy the check by itself.
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By:\n' > "$UC_TMP/empty-signed.sources"
if CRABBY_APT_SOURCES="$UC_TMP/empty-signed.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted empty Signed-By"
fi
# A disabled stanza configures nothing, however complete it looks.
printf 'Types: deb\nEnabled: no\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/disabled.sources"
if CRABBY_APT_SOURCES="$UC_TMP/disabled.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted Enabled: no stanza"
fi
# Trusted: yes bypasses signature verification; refused by policy
# even alongside a Signed-By.
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\nTrusted: yes\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/trusted.sources"
if CRABBY_APT_SOURCES="$UC_TMP/trusted.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted Trusted: yes"
fi
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: contrib\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/nomain.sources"
if CRABBY_APT_SOURCES="$UC_TMP/nomain.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted stanza without main"
fi
printf 'Types: deb\nTypes: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/duplicate.sources"
if CRABBY_APT_SOURCES="$UC_TMP/duplicate.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted duplicate field"
fi
# Extra arguments are refused, never ignored: --status --apply must
# not silently run as a plain status.
if sh "$UPDATE_CHECK" --status --apply >/dev/null 2>&1; then
  err "crabby-update-check accepted extra argument"
fi
# deb822 as apt parses it: field names are case-insensitive and a
# continuation line extends the previous field.
printf 'types: deb\nuris: http://deb.debian.org/debian\nsuites: trixie\n trixie-updates trixie-security\ncomponents: main\nsigned-by: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/lowercase.sources"
CRABBY_APT_SOURCES="$UC_TMP/lowercase.sources" sh "$UPDATE_CHECK" --status \
  | grep -q 'debian base channel: configured' \
  || err "crabby-update-check --status rejected lowercase/continuation deb822"
# Continuations apply to booleans too, garbage booleans fail
# closed, and a whitespace-only line separates stanzas.
printf 'Types: deb\nEnabled:\n no\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/enabled-cont.sources"
if CRABBY_APT_SOURCES="$UC_TMP/enabled-cont.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted Enabled continuation no"
fi
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\nTrusted:\n yes\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/trusted-cont.sources"
if CRABBY_APT_SOURCES="$UC_TMP/trusted-cont.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted Trusted continuation yes"
fi
printf 'Types: deb\nEnabled: maybe\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/enabled-maybe.sources"
if CRABBY_APT_SOURCES="$UC_TMP/enabled-maybe.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check --status accepted garbage Enabled value"
fi
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\nSigned-By: %s\n   \nTypes: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" "$UC_TMP/keyring.gpg" > "$UC_TMP/ws-sep.sources"
CRABBY_APT_SOURCES="$UC_TMP/ws-sep.sources" sh "$UPDATE_CHECK" --status \
  | grep -q 'debian base channel: configured' \
  || err "crabby-update-check --status rejected whitespace-separated stanzas"
# A fifo sources path must refuse, never hang awk; an oversized
# sources file must refuse rather than parse a truncated prefix
# (a later unsigned stanza past the cap must not disappear).
mkfifo "$UC_TMP/fifo.sources"
set +e
timeout 10 env CRABBY_APT_SOURCES="$UC_TMP/fifo.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update-check fifo sources rc=$rc, want 3 (no hang)"
{ printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n#'
  head -c 300000 /dev/zero | tr '\0' 'x'
  printf '\nTypes: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\n'
} > "$UC_TMP/oversized.sources"
set +e
timeout 10 env CRABBY_APT_SOURCES="$UC_TMP/oversized.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update-check oversized sources rc=$rc, want 3"
# A foreign second URI must not hide behind a Debian first URI
# (IFS=newline stanza loop word-split trap), Allow-Insecure is a
# Trusted-equivalent bypass, and Signed-By must name a keyring.
printf 'Types: deb\nURIs: http://deb.debian.org/debian http://evil.example/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/multi-uri.sources"
if CRABBY_APT_SOURCES="$UC_TMP/multi-uri.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check accepted foreign second URI"
fi
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\nAllow-Insecure: yes\n' "$UC_TMP/keyring.gpg" > "$UC_TMP/allow-insecure.sources"
if CRABBY_APT_SOURCES="$UC_TMP/allow-insecure.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check accepted Allow-Insecure: yes"
fi
printf 'notakey\n' > "$UC_TMP/notakey.gpg"
printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates trixie-security\nComponents: main\nSigned-By: %s\n' "$UC_TMP/notakey.gpg" > "$UC_TMP/bogus-keyring.sources"
if CRABBY_APT_SOURCES="$UC_TMP/bogus-keyring.sources" sh "$UPDATE_CHECK" --status >/dev/null 2>&1; then
  err "crabby-update-check accepted non-keyring Signed-By file"
fi
echo "update channel: Debian trixie+updates+security wired, Crabby channel honestly absent, apply refused"

# --- update apply flow (crabby-update: plan/download/apply gated) ---
UPDATE_TOOL="$CFG/includes.chroot/usr/local/bin/crabby-update"
[ -x "$UPDATE_TOOL" ] || err "missing executable crabby-update tool"
UP_TMP=$(mktemp -d)
mkdir "$UP_TMP/boot"
touch "$UP_TMP/boot/vmlinuz-6.12.38"
printf 'root=UUID=x quiet\n' > "$UP_TMP/cmdline"
printf '#!/bin/sh\necho "FAKE-APT $@"\n' > "$UP_TMP/apt-get"
chmod +x "$UP_TMP/apt-get"
up_env() {
  env CRABBY_UPDATE_CHECK_BIN="$UPDATE_CHECK" CRABBY_APT_SOURCES="$UC_TMP/shipped.sources" \
    CRABBY_CMDLINE_FILE="$UP_TMP/cmdline" CRABBY_BOOT_DIR="$UP_TMP/boot" \
    CRABBY_APT_GET="$UP_TMP/apt-get" CRABBY_APT_SIM_FILE="$UP_TMP/sim.txt" "$@"
}
printf 'Inst openssl [3.5.0-1] (3.5.1-1 Debian:13/stable [amd64])\nInst linux-image-6.12.41+deb13-amd64 (6.12.41-1 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
up_env CRABBY_SNAPSHOT_STATE=none sh "$UPDATE_TOOL" --plan \
  | grep -q 'update plan: 1 upgrade(s), 1 new install(s), 0 removals, 0 downgrades' \
  || err "crabby-update --plan did not report the gated transaction"
set +e
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=none sh "$UPDATE_TOOL" --apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update --apply without snapshot rc=$rc, want 3"
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state-apply" sh "$UPDATE_TOOL" --apply --i-understand-no-snapshot \
  | grep -q 'FAKE-APT -y -o Dir::Etc::sourcelist=.*-o Dir::Etc::sourceparts=- .*install --no-install-recommends openssl=3.5.1-1' \
  || err "crabby-update --apply did not exec the gated pinned apt install"
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=snapper CRABBY_UPDATE_STATE_DIR="$UP_TMP/state-apply" sh "$UPDATE_TOOL" --download \
  | grep -q 'FAKE-APT -y --download-only -o Dir::Etc::sourcelist=' \
  || err "crabby-update --download did not exec download-only apt"
set +e
up_env CRABBY_UID=1000 CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --download >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "1" ] || err "crabby-update --download as non-root rc=$rc, want 1"
printf 'boot=live quiet\n' > "$UP_TMP/cmdline"
set +e
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update --apply in live session rc=$rc, want 3"
printf 'root=UUID=x quiet\n' > "$UP_TMP/cmdline"
printf 'Inst openssl [3.5.1-1] (3.5.0-1 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
set +e
up_env CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --plan >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update --plan accepted a downgrade rc=$rc, want 3"
printf 'Remv crabby-shell [0.2.0]\n' > "$UP_TMP/sim.txt"
set +e
up_env CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --plan >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update --plan accepted a removal rc=$rc, want 3"
printf 'WARNING: The following packages cannot be authenticated!\nInst x [1] (2 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
set +e
up_env CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --plan >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update --plan accepted unauthenticated rc=$rc, want 3"
printf 'Inst linux-image-6.12.41+deb13-amd64 (6.12.41-1 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
rm "$UP_TMP/boot/vmlinuz-6.12.38"
set +e
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update kernel apply without fallback rc=$rc, want 3"
mkfifo "$UP_TMP/sim-fifo.txt"
set +e
timeout 10 env CRABBY_UPDATE_CHECK_BIN="$UPDATE_CHECK" CRABBY_APT_SOURCES="$UC_TMP/shipped.sources" \
  CRABBY_APT_SIM_FILE="$UP_TMP/sim-fifo.txt" CRABBY_SNAPSHOT_STATE=snapper \
  sh "$UPDATE_TOOL" --plan >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update fifo simulation rc=$rc, want 3 (no hang)"
if sh "$UPDATE_TOOL" --plan --apply >/dev/null 2>&1; then
  err "crabby-update accepted extra argument"
fi
# --- update status / rollback-plan / apply journal ---
printf 'Inst openssl [3.5.0-1] (3.5.1-1 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
touch "$UP_TMP/boot/vmlinuz-6.12.38"
up_env CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --status | grep -q 'last apply journal: none recorded' \
  || err "crabby-update --status did not report absent journal"
set +e
up_env CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --rollback-plan >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update --rollback-plan without snapshot rc=$rc, want 3"
up_env CRABBY_SNAPSHOT_STATE=snapper CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --rollback-plan | grep -q 'snapper -c root rollback' \
  || err "crabby-update --rollback-plan snapper steps missing"
up_env CRABBY_SNAPSHOT_STATE=timeshift CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --rollback-plan | grep -q 'timeshift --restore' \
  || err "crabby-update --rollback-plan timeshift steps missing"
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --apply --i-understand-no-snapshot >/dev/null \
  || err "crabby-update --apply with journal failed"
grep -q 'upgrades: 1' "$UP_TMP/state/last-apply.txt" \
  || err "crabby-update journal did not record the transaction"
up_env CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --status | grep -q 'apply started (apt exit not recorded)' \
  || err "crabby-update --status did not print the journal"
printf 'victim\n' > "$UP_TMP/victim.txt"
rm "$UP_TMP/state/last-apply.txt"
ln -s "$UP_TMP/victim.txt" "$UP_TMP/state/last-apply.txt"
set +e
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state" \
  sh "$UPDATE_TOOL" --apply --i-understand-no-snapshot >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update symlinked journal rc=$rc, want 3"
grep -qx 'victim' "$UP_TMP/victim.txt" \
  || err "crabby-update journal symlink overwrote the victim"
printf 'Inst --allow-unauthenticated [1] (2 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
set +e
up_env CRABBY_SNAPSHOT_STATE=snapper sh "$UPDATE_TOOL" --plan >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update accepted option-shaped package name rc=$rc, want 3"
printf 'Inst openssl [3.5.0-1] (3.5.1-1 Debian:13/stable [amd64])\n' > "$UP_TMP/sim.txt"
mkdir -p "$UP_TMP/state-pins"
printf 'victim\n' > "$UP_TMP/pins-victim.txt"
ln -s "$UP_TMP/pins-victim.txt" "$UP_TMP/state-pins/downloaded-pins.txt"
set +e
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=none CRABBY_UPDATE_STATE_DIR="$UP_TMP/state-pins" sh "$UPDATE_TOOL" --apply --i-understand-no-snapshot >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "3" ] || err "crabby-update symlinked pins rc=$rc, want 3"
grep -qx 'victim' "$UP_TMP/pins-victim.txt" || err "crabby-update pins symlink overwrote victim"
printf '#!/bin/sh\nexit 9\n' > "$UP_TMP/apt-fail"
chmod +x "$UP_TMP/apt-fail"
set +e
up_env CRABBY_UID=0 CRABBY_SNAPSHOT_STATE=snapper CRABBY_UPDATE_STATE_DIR="$UP_TMP/state-dl" CRABBY_APT_GET="$UP_TMP/apt-fail" sh "$UPDATE_TOOL" --download >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = "9" ] || err "crabby-update failing download rc=$rc, want 9"
[ ! -e "$UP_TMP/state-dl/downloaded-pins.txt" ] || err "crabby-update recorded pins after failed download"
rm -rf "$UP_TMP" "$UC_TMP"
echo "update apply: plan/download/apply gated (downgrade/removal/unauthenticated/live/no-snapshot/no-kernel-fallback refused); status/rollback-plan/journal guarded"

# --- snapshot setup staging (crabby-snapshot-setup) ---
# Fixture-only evidence: a fake prefix, snapper/timeshift/btrfs
# binaries and mounts/cmdline files prove the status/plan/apply
# gates, the /.snapshots subvolume creation/conversion shapes
# and the refusal shapes. A real btrfs subvolume, a first real
# snapper run and a real snapshot/rollback are still owed
# (docs/TESTING_BACKLOG.md), never claimed here.
SNAP_TOOL="$CFG/includes.chroot/usr/local/bin/crabby-snapshot-setup"
[ -x "$SNAP_TOOL" ] || err "missing executable crabby-snapshot-setup tool"
SNAP_TMP=$(mktemp -d)
printf '#!/bin/sh\necho "snapper fixture"\n' > "$SNAP_TMP/snapper"
printf '#!/bin/sh\necho "timeshift fixture"\n' > "$SNAP_TMP/timeshift"
# Fake btrfs: `subvolume show PATH` exits 0 iff the marker file
# "$PATH.crabby-subvolume-marker" exists (a sibling of PATH, so
# a staged .snapshots dir itself stays empty); `subvolume
# create PATH` mkdirs PATH and touches the marker. The failing
# variant shows the same way but its create always exits 1.
cat > "$SNAP_TMP/btrfs" <<'SNAP_BTRFS_EOF'
#!/bin/sh
for arg in "$@"; do path=$arg; done
case "$1 $2" in
  "subvolume show") [ -f "$path.crabby-subvolume-marker" ] ;;
  "subvolume create")
    mkdir "$path" && : > "$path.crabby-subvolume-marker" ;;
  *) exit 1 ;;
esac
SNAP_BTRFS_EOF
cat > "$SNAP_TMP/btrfs-failing" <<'SNAP_BTRFS_EOF'
#!/bin/sh
for arg in "$@"; do path=$arg; done
case "$1 $2" in
  "subvolume show") [ -f "$path.crabby-subvolume-marker" ] ;;
  "subvolume create") exit 1 ;;
  *) exit 1 ;;
esac
SNAP_BTRFS_EOF
chmod +x "$SNAP_TMP/snapper" "$SNAP_TMP/timeshift" \
  "$SNAP_TMP/btrfs" "$SNAP_TMP/btrfs-failing"
printf 'root=UUID=fixture quiet\n' > "$SNAP_TMP/cmdline-installed"
printf 'boot=live quiet\n' > "$SNAP_TMP/cmdline-live"
printf 'proc /proc proc rw 0 0\n/dev/vda2 / ext4 rw,relatime 0 0\n' \
  > "$SNAP_TMP/mounts-ext4"
printf 'proc /proc proc rw 0 0\n/dev/vda2 / btrfs rw,relatime,subvol=/@ 0 0\n' \
  > "$SNAP_TMP/mounts-btrfs"
snap_defaults() {
  SNAP_FSTYPE=btrfs; SNAP_UID=0
  SNAP_MOUNTS="$SNAP_TMP/mounts-btrfs"
  SNAP_CMDLINE="$SNAP_TMP/cmdline-installed"
  SNAP_SNAPPER="$SNAP_TMP/snapper"; SNAP_TIMESHIFT="$SNAP_TMP/timeshift"
  # btrfs absent by default: the harness does not isolate PATH,
  # so an unset seam would PATH-lookup a real btrfs on the test
  # machine and make the plain-dir fixtures machine-dependent.
  # Subvolume fixtures opt in with the fake binaries above.
  SNAP_BTRFS=""
}
snap_prefix() {
  SNAP_PREFIX="$SNAP_TMP/$1"; mkdir -p "$SNAP_PREFIX"; snap_defaults
}
snap_env() {
  env CRABBY_ROOT_PREFIX="$SNAP_PREFIX" CRABBY_ROOT_FSTYPE="$SNAP_FSTYPE" \
    CRABBY_UID="$SNAP_UID" CRABBY_MOUNTS_FILE="$SNAP_MOUNTS" \
    CRABBY_CMDLINE_FILE="$SNAP_CMDLINE" CRABBY_SNAPPER_BIN="$SNAP_SNAPPER" \
    CRABBY_TIMESHIFT_BIN="$SNAP_TIMESHIFT" CRABBY_BTRFS_BIN="$SNAP_BTRFS" "$@"
}
snap_run() {
  set +e
  SNAP_OUT=$(snap_env sh "$SNAP_TOOL" "$@" 2>&1)
  SNAP_RC=$?
  set -e
}
snap_rc() {
  [ "$SNAP_RC" = "$1" ] \
    || err "crabby-snapshot-setup $2 rc=$SNAP_RC, want $1"
}
snap_line() {
  printf '%s\n' "$SNAP_OUT" | grep -qi "$1" \
    || err "crabby-snapshot-setup $2: missing: $1"
}
snap_unwritten() {
  if [ -e "$SNAP_PREFIX/etc/snapper/configs/root" ] \
     || [ -e "$SNAP_PREFIX/.snapshots" ]; then
    err "crabby-snapshot-setup $1 wrote config/.snapshots"
  fi
}
# Exact-substring variants for the contract output lines, where
# a regex match would let wording drift pass unnoticed.
snap_fixed() {
  printf '%s\n' "$SNAP_OUT" | grep -qF "$1" \
    || err "crabby-snapshot-setup $2: missing exact: $1"
}
snap_no_fixed() {
  if printf '%s\n' "$SNAP_OUT" | grep -qF "$1"; then
    err "crabby-snapshot-setup $2: unexpected exact: $1"
  fi
}
snap_mode() {
  [ "$(stat -c %a "$1" 2>/dev/null)" = "$2" ] \
    || err "crabby-snapshot-setup $3: $1 mode is not 0$2"
}
snap_marker() {
  [ -f "$SNAP_PREFIX/.snapshots.crabby-subvolume-marker" ] \
    || err "crabby-snapshot-setup $1 created no subvolume (marker missing)"
}
snap_no_marker() {
  [ ! -e "$SNAP_PREFIX/.snapshots.crabby-subvolume-marker" ] \
    || err "crabby-snapshot-setup $1 created a subvolume (marker present)"
}
# Stage an already-configured snapper root, with or without an
# empty plain .snapshots dir, for the conversion fixtures.
snap_stage_config() {
  mkdir -p "$SNAP_PREFIX/etc/snapper/configs"
  printf 'SUBVOLUME="/"\nFSTYPE="btrfs"\n' \
    > "$SNAP_PREFIX/etc/snapper/configs/root"
}
snap_stage_empty() {
  snap_stage_config
  mkdir -p "$SNAP_PREFIX/.snapshots"
  chmod 0750 "$SNAP_PREFIX/.snapshots"
}
# ext4 root: status (and the no-arg default) not configured,
# plan would-refuse, apply refused; nothing written by any.
snap_prefix root-ext4
SNAP_FSTYPE=ext4; SNAP_MOUNTS="$SNAP_TMP/mounts-ext4"
snap_run --status
snap_rc 3 "status ext4"
snap_line 'snapshot setup: root fstype: ext4' "status ext4"
snap_line 'snapper: installed, not configured' "status ext4"
snap_line 'timeshift: installed, not configured (backup device choice required)' \
  "status ext4"
snap_line 'snapshot setup: not configured' "status ext4"
snap_run
snap_rc 3 "status default ext4"
snap_run --plan
snap_rc 3 "plan ext4"
snap_unwritten "plan ext4"
snap_run --apply
snap_rc 3 "apply ext4"
snap_line 'REFUSED' "apply ext4"
snap_unwritten "apply ext4"
# btrfs root, btrfs binary absent (pinned empty above, never a
# PATH lookup): plan would-proceed writing nothing; apply
# stages the snapper root config (0644) and a plain
# /.snapshots dir (0750) and states the subvolume conversion
# still owed.
SNAP_FSTYPE=btrfs; SNAP_MOUNTS="$SNAP_TMP/mounts-btrfs"
snap_run --plan
snap_rc 0 "plan btrfs"
snap_unwritten "plan btrfs"
snap_run --apply
snap_rc 0 "apply btrfs"
snap_line 'subvolume' "apply btrfs"
snap_line 'owed' "apply btrfs"
snap_no_marker "apply btrfs without btrfs binary"
SNAP_CONFIG="$SNAP_PREFIX/etc/snapper/configs/root"
[ -f "$SNAP_CONFIG" ] \
  || err "crabby-snapshot-setup apply btrfs wrote no snapper root config"
if [ -f "$SNAP_CONFIG" ]; then
  grep -qx 'SUBVOLUME="/"' "$SNAP_CONFIG" \
    || err "snapper root config lacks SUBVOLUME=\"/\""
  grep -qx 'FSTYPE="btrfs"' "$SNAP_CONFIG" \
    || err "snapper root config lacks FSTYPE=\"btrfs\""
  grep -qx 'TIMELINE_CREATE="yes"' "$SNAP_CONFIG" \
    || err "snapper root config lacks TIMELINE_CREATE=\"yes\""
  [ "$(stat -c %a "$SNAP_CONFIG")" = "644" ] \
    || err "snapper root config mode is not 0644"
fi
[ -d "$SNAP_PREFIX/.snapshots" ] \
  || err "crabby-snapshot-setup apply btrfs created no .snapshots dir"
[ "$(stat -c %a "$SNAP_PREFIX/.snapshots" 2>/dev/null)" = "750" ] \
  || err "crabby-snapshot-setup .snapshots mode is not 0750"
snap_run --status
snap_rc 0 "status after apply"
snap_line 'snapper: configured (root)' "status after apply"
snap_fixed 'snapper: .snapshots is a plain directory (subvolume conversion owed)' \
  "status after apply"
snap_line 'snapshot setup: ready (snapper)' "status after apply"
# A second apply refuses on the existing config, bytes unchanged.
if [ -f "$SNAP_CONFIG" ]; then
  cp "$SNAP_CONFIG" "$SNAP_TMP/config-before"
  snap_run --apply
  snap_rc 3 "second apply"
  snap_line 'REFUSED' "second apply"
  cmp -s "$SNAP_CONFIG" "$SNAP_TMP/config-before" \
    || err "crabby-snapshot-setup second apply changed the existing config"
fi
# Config without /.snapshots is not ready, never reported ready.
if [ -d "$SNAP_PREFIX/.snapshots" ]; then
  rmdir "$SNAP_PREFIX/.snapshots"
  snap_run --status
  snap_rc 3 "status config without .snapshots"
  snap_line 'snapper: config present, .snapshots missing (not ready)' \
    "status config without .snapshots"
fi
# Symlinked configs dir: refused, victim intact, nothing written.
snap_prefix root-symlink
mkdir -p "$SNAP_PREFIX/etc/snapper" "$SNAP_TMP/victim"
ln -s "$SNAP_TMP/victim" "$SNAP_PREFIX/etc/snapper/configs"
snap_run --apply
snap_rc 3 "apply symlinked configs dir"
snap_line 'REFUSED' "apply symlinked configs dir"
[ -z "$(ls -A "$SNAP_TMP/victim")" ] \
  || err "crabby-snapshot-setup wrote through a symlinked configs dir"
[ ! -e "$SNAP_PREFIX/.snapshots" ] \
  || err "crabby-snapshot-setup symlinked-configs apply created .snapshots"
# Live session, non-root and absent snapper all refuse unwritten.
snap_prefix root-live
SNAP_CMDLINE="$SNAP_TMP/cmdline-live"
snap_run --apply
snap_rc 3 "apply live session"
snap_line 'REFUSED' "apply live session"
snap_unwritten "apply live session"
snap_prefix root-nonroot
SNAP_UID=1000
snap_run --apply
snap_rc 1 "apply non-root"
snap_unwritten "apply non-root"
snap_prefix root-nosnapper
SNAP_SNAPPER="$SNAP_TMP/no-snapper"
snap_run --status
snap_rc 3 "status snapper absent"
snap_line 'snapper: not installed' "status snapper absent"
snap_run --apply
snap_rc 3 "apply snapper absent"
snap_line 'REFUSED' "apply snapper absent"
snap_unwritten "apply snapper absent"
# An existing timeshift config is ready (timeshift); the tool
# never invents the backup-device choice itself.
snap_prefix root-timeshift
mkdir -p "$SNAP_PREFIX/etc/timeshift"
printf '{"backup_device_uuid": "fixture-uuid"}\n' \
  > "$SNAP_PREFIX/etc/timeshift/timeshift.json"
snap_run --status
snap_rc 0 "status timeshift configured"
snap_line 'snapshot setup: ready (timeshift)' "status timeshift configured"
# A fifo mounts file reports unknown fstype, never hangs (the
# fstype seam is deliberately unset so mounts is really read).
snap_prefix root-fifo
mkfifo "$SNAP_TMP/mounts-fifo"
set +e
SNAP_OUT=$(timeout 10 env CRABBY_ROOT_PREFIX="$SNAP_PREFIX" CRABBY_UID=0 \
  CRABBY_MOUNTS_FILE="$SNAP_TMP/mounts-fifo" \
  CRABBY_CMDLINE_FILE="$SNAP_TMP/cmdline-installed" \
  CRABBY_SNAPPER_BIN="$SNAP_TMP/snapper" \
  CRABBY_TIMESHIFT_BIN="$SNAP_TMP/timeshift" CRABBY_BTRFS_BIN= \
  sh "$SNAP_TOOL" --status 2>&1)
SNAP_RC=$?
set -e
snap_rc 3 "status fifo mounts"
snap_line 'snapshot setup: root fstype: unknown' "status fifo mounts"
# Strict args: unknown, extra and repeated modes are rc2.
for bad_args in "--bogus" "--status extra" "--status --status" \
    "--plan --apply"; do
  set +e
  # shellcheck disable=SC2086
  snap_env sh "$SNAP_TOOL" $bad_args >/dev/null 2>&1
  SNAP_RC=$?
  set -e
  snap_rc 2 "args [$bad_args]"
done
# Boot wiring: the systemd oneshot is enabled, gated off
# recovery/smoke boots, and runs --boot-apply, which skips
# (rc0, unwritten) where staging does not apply instead of
# failing every ext4/live boot, stages once on an installed
# btrfs root (creating .snapshots as a subvolume when the
# btrfs binary is present), is idempotent, and repairs an
# interrupted staging (config present, .snapshots missing,
# recreated as a subvolume) without touching the existing
# config bytes.
SNAP_UNIT="$CFG/includes.chroot/etc/systemd/system/crabby-snapshot-setup.service"
grep -qx 'ExecStart=/usr/local/bin/crabby-snapshot-setup --boot-apply' \
  "$SNAP_UNIT" || err "snapshot-setup unit does not run --boot-apply"
grep -qx 'ConditionKernelCommandLine=!crabby.recovery=1' "$SNAP_UNIT" \
  || err "snapshot-setup unit not gated off recovery boots"
grep -qx 'ConditionKernelCommandLine=!crabby.smoke=1' "$SNAP_UNIT" \
  || err "snapshot-setup unit not gated off smoke boots"
grep -qx 'WantedBy=multi-user.target' "$SNAP_UNIT" \
  || err "snapshot-setup unit not wanted by multi-user.target"
[ -L "$CFG/includes.chroot/etc/systemd/system/multi-user.target.wants/crabby-snapshot-setup.service" ] \
  || err "snapshot-setup unit not enabled (multi-user.target.wants symlink missing)"
snap_prefix root-boot-ext4
SNAP_FSTYPE=ext4; SNAP_MOUNTS="$SNAP_TMP/mounts-ext4"
snap_run --boot-apply
snap_rc 0 "boot-apply ext4 skip"
snap_line 'boot: skipped' "boot-apply ext4 skip"
snap_unwritten "boot-apply ext4 skip"
snap_prefix root-boot-live
SNAP_CMDLINE="$SNAP_TMP/cmdline-live"
snap_run --boot-apply
snap_rc 0 "boot-apply live skip"
snap_line 'boot: skipped' "boot-apply live skip"
snap_unwritten "boot-apply live skip"
printf 'root=UUID=fixture crabby.recovery=1 quiet\n' \
  > "$SNAP_TMP/cmdline-recovery"
snap_prefix root-boot-recovery
SNAP_CMDLINE="$SNAP_TMP/cmdline-recovery"
snap_run --boot-apply
snap_rc 0 "boot-apply recovery skip"
snap_line 'boot: skipped (recovery/smoke boot)' "boot-apply recovery skip"
snap_unwritten "boot-apply recovery skip"
snap_prefix root-boot-btrfs
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_run --boot-apply
snap_rc 0 "boot-apply btrfs stages"
snap_line 'boot: staging' "boot-apply btrfs stages"
[ -f "$SNAP_PREFIX/etc/snapper/configs/root" ] \
  || err "boot-apply btrfs wrote no snapper root config"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  || err "boot-apply btrfs created no .snapshots dir"
snap_marker "boot-apply btrfs stages"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "boot-apply btrfs stages"
cp "$SNAP_PREFIX/etc/snapper/configs/root" "$SNAP_TMP/boot-config-before"
snap_run --boot-apply
snap_rc 0 "boot-apply second boot idempotent"
snap_line 'boot: already ready (snapper)' "boot-apply second boot"
cmp -s "$SNAP_PREFIX/etc/snapper/configs/root" \
  "$SNAP_TMP/boot-config-before" \
  || err "boot-apply second boot changed the existing config"
rmdir "$SNAP_PREFIX/.snapshots"
rm -f "$SNAP_PREFIX/.snapshots.crabby-subvolume-marker"
snap_run --boot-apply
snap_rc 0 "boot-apply repairs interrupted staging"
snap_line 'boot: repaired interrupted staging' "boot-apply repair"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  || err "boot-apply repair created no .snapshots dir"
snap_marker "boot-apply repair"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "boot-apply repair"
cmp -s "$SNAP_PREFIX/etc/snapper/configs/root" \
  "$SNAP_TMP/boot-config-before" \
  || err "boot-apply repair changed the existing config"
snap_prefix root-boot-timeshift
mkdir -p "$SNAP_PREFIX/etc/timeshift"
printf '{"backup_device_uuid": "fixture-uuid"}\n' \
  > "$SNAP_PREFIX/etc/timeshift/timeshift.json"
snap_run --boot-apply
snap_rc 0 "boot-apply timeshift already ready"
snap_line 'boot: already ready (timeshift)' "boot-apply timeshift"
snap_unwritten "boot-apply timeshift"
snap_prefix root-boot-nonroot
SNAP_UID=1000
snap_run --boot-apply
snap_rc 1 "boot-apply non-root fails"
snap_unwritten "boot-apply non-root"
# Subvolume creation/conversion (--convert-subvolume, plus the
# apply/boot-apply/status integration): fake btrfs only, so
# this proves the call shapes and refusal semantics, never a
# real subvolume. A non-empty plain .snapshots is never moved
# or emptied; converting snapshot data stays manual.
# --apply with btrfs present creates .snapshots as a subvolume
# directly (plan first: state-aware, writes nothing).
snap_prefix root-subvol-apply
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_run --plan
snap_rc 0 "plan subvolume creation"
snap_line 'subvolume' "plan subvolume creation"
snap_unwritten "plan subvolume creation"
snap_no_marker "plan subvolume creation"
snap_run --apply
snap_rc 0 "apply creates subvolume"
snap_fixed "snapshot setup: created .snapshots as a btrfs subvolume: $SNAP_PREFIX/.snapshots (0750)" \
  "apply creates subvolume"
snap_marker "apply creates subvolume"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "apply creates subvolume"
[ -f "$SNAP_PREFIX/etc/snapper/configs/root" ] \
  || err "apply creates subvolume wrote no snapper root config"
snap_run --status
snap_rc 0 "status subvolume after apply"
snap_fixed 'snapper: .snapshots is a btrfs subvolume' \
  "status subvolume after apply"
# --apply with a failing btrfs create falls back to a plain
# dir plus the owed note; apply still succeeds.
snap_prefix root-subvol-apply-failing
SNAP_BTRFS="$SNAP_TMP/btrfs-failing"
snap_run --apply
snap_rc 0 "apply failing btrfs falls back"
snap_line 'owed' "apply failing btrfs falls back"
snap_no_fixed 'created .snapshots as a btrfs subvolume' \
  "apply failing btrfs falls back"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  || err "apply failing btrfs created no plain .snapshots dir"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "apply failing btrfs falls back"
snap_no_marker "apply failing btrfs falls back"
[ -f "$SNAP_PREFIX/etc/snapper/configs/root" ] \
  || err "apply failing btrfs wrote no snapper root config"
# --convert-subvolume converts a staged empty plain dir
# (0755 here, so the 0750 chmod is proven, not inherited);
# converting again reports already-a-subvolume at rc0.
snap_prefix root-subvol-convert
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
chmod 0755 "$SNAP_PREFIX/.snapshots"
snap_run --convert-subvolume
snap_rc 0 "convert empty plain dir"
snap_fixed "snapshot setup: converted .snapshots to a btrfs subvolume: $SNAP_PREFIX/.snapshots (0750)" \
  "convert empty plain dir"
snap_marker "convert empty plain dir"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "convert empty plain dir"
snap_run --convert-subvolume
snap_rc 0 "convert already subvolume"
snap_fixed "snapshot setup: .snapshots is already a btrfs subvolume: $SNAP_PREFIX/.snapshots" \
  "convert already subvolume"
snap_marker "convert already subvolume"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "convert already subvolume"
# Non-empty plain dir: refused rc3, contents intact, snapshot
# data never moved.
snap_prefix root-subvol-nonempty
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
printf 'keep\n' > "$SNAP_PREFIX/.snapshots/keep.txt"
snap_run --convert-subvolume
snap_rc 3 "convert non-empty plain dir"
snap_line 'REFUSED' "convert non-empty plain dir"
grep -qx 'keep' "$SNAP_PREFIX/.snapshots/keep.txt" \
  || err "convert non-empty plain dir lost its contents"
snap_no_marker "convert non-empty plain dir"
# btrfs absent (pinned empty): refused rc3, dir intact.
snap_prefix root-subvol-absent
snap_stage_empty
snap_run --convert-subvolume
snap_rc 3 "convert btrfs absent"
snap_line 'REFUSED' "convert btrfs absent"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  && [ -z "$(ls -A "$SNAP_PREFIX/.snapshots")" ] \
  || err "convert btrfs absent disturbed the plain dir"
snap_mode "$SNAP_PREFIX/.snapshots" 750 "convert btrfs absent"
snap_no_marker "convert btrfs absent"
# No snapper config: refused rc3, nothing written.
snap_prefix root-subvol-noconfig
SNAP_BTRFS="$SNAP_TMP/btrfs"
mkdir -p "$SNAP_PREFIX/.snapshots"
chmod 0750 "$SNAP_PREFIX/.snapshots"
snap_run --convert-subvolume
snap_rc 3 "convert without config"
snap_line 'REFUSED' "convert without config"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  && [ -z "$(ls -A "$SNAP_PREFIX/.snapshots")" ] \
  || err "convert without config disturbed the plain dir"
[ ! -e "$SNAP_PREFIX/etc/snapper/configs/root" ] \
  || err "convert without config wrote a snapper config"
snap_no_marker "convert without config"
# Symlinked .snapshots: refused rc3, victim intact.
snap_prefix root-subvol-symlink
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_config
mkdir -p "$SNAP_TMP/victim-subvol"
printf 'keep\n' > "$SNAP_TMP/victim-subvol/keep.txt"
ln -s "$SNAP_TMP/victim-subvol" "$SNAP_PREFIX/.snapshots"
snap_run --convert-subvolume
snap_rc 3 "convert symlinked .snapshots"
snap_line 'REFUSED' "convert symlinked .snapshots"
[ -L "$SNAP_PREFIX/.snapshots" ] \
  || err "convert symlinked .snapshots replaced the symlink"
grep -qx 'keep' "$SNAP_TMP/victim-subvol/keep.txt" \
  || err "convert symlinked .snapshots disturbed the victim"
snap_no_marker "convert symlinked .snapshots"
# Missing .snapshots and a regular file in its place refuse
# rc3 unwritten; non-root refuses rc1.
snap_prefix root-subvol-missing
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_config
snap_run --convert-subvolume
snap_rc 3 "convert missing .snapshots"
snap_line 'REFUSED' "convert missing .snapshots"
[ ! -e "$SNAP_PREFIX/.snapshots" ] \
  || err "convert missing .snapshots created it anyway"
snap_no_marker "convert missing .snapshots"
snap_prefix root-subvol-file
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_config
printf 'keep\n' > "$SNAP_PREFIX/.snapshots"
snap_run --convert-subvolume
snap_rc 3 "convert .snapshots regular file"
snap_line 'REFUSED' "convert .snapshots regular file"
grep -qx 'keep' "$SNAP_PREFIX/.snapshots" \
  || err "convert .snapshots regular file disturbed the file"
snap_no_marker "convert .snapshots regular file"
snap_prefix root-subvol-nonroot
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
SNAP_UID=1000
snap_run --convert-subvolume
snap_rc 1 "convert non-root"
snap_line 'REFUSED' "convert non-root"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  && [ -z "$(ls -A "$SNAP_PREFIX/.snapshots")" ] \
  || err "convert non-root disturbed the plain dir"
snap_no_marker "convert non-root"
# Create failure after the rmdir restores a plain 0750 dir
# (0755 staged, so the restore mode is proven) and exits 1.
snap_prefix root-subvol-create-fails
SNAP_BTRFS="$SNAP_TMP/btrfs-failing"
snap_stage_empty
chmod 0755 "$SNAP_PREFIX/.snapshots"
snap_run --convert-subvolume
snap_rc 1 "convert create failure restores plain dir"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  && [ -z "$(ls -A "$SNAP_PREFIX/.snapshots")" ] \
  || err "convert create failure did not restore an empty plain dir"
snap_mode "$SNAP_PREFIX/.snapshots" 750 \
  "convert create failure restores plain dir"
snap_no_marker "convert create failure restores plain dir"
# --boot-apply converts a staged empty plain dir on an
# already-ready system; the next boot is plain already-ready.
snap_prefix root-subvol-boot
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
snap_run --boot-apply
snap_rc 0 "boot-apply converts empty plain dir"
snap_fixed 'snapshot setup: boot: converted .snapshots to a btrfs subvolume' \
  "boot-apply converts empty plain dir"
snap_marker "boot-apply converts empty plain dir"
snap_mode "$SNAP_PREFIX/.snapshots" 750 \
  "boot-apply converts empty plain dir"
snap_run --boot-apply
snap_rc 0 "boot-apply after conversion idempotent"
snap_line 'boot: already ready (snapper)' \
  "boot-apply after conversion"
# --boot-apply never fails the boot over conversion: a
# non-empty plain dir and an absent btrfs binary both log the
# conversion still owed at rc0, contents/dir intact.
snap_prefix root-subvol-boot-nonempty
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
printf 'keep\n' > "$SNAP_PREFIX/.snapshots/keep.txt"
snap_run --boot-apply
snap_rc 0 "boot-apply non-empty logs owed"
snap_line 'owed' "boot-apply non-empty logs owed"
grep -qx 'keep' "$SNAP_PREFIX/.snapshots/keep.txt" \
  || err "boot-apply non-empty lost its contents"
snap_no_marker "boot-apply non-empty logs owed"
snap_prefix root-subvol-boot-absent
snap_stage_empty
snap_run --boot-apply
snap_rc 0 "boot-apply btrfs absent logs owed"
snap_line 'owed' "boot-apply btrfs absent logs owed"
[ -d "$SNAP_PREFIX/.snapshots" ] \
  && [ -z "$(ls -A "$SNAP_PREFIX/.snapshots")" ] \
  || err "boot-apply btrfs absent disturbed the plain dir"
snap_no_marker "boot-apply btrfs absent logs owed"
# --status names the .snapshots state (subvolume / empty
# plain / non-empty plain) without changing ready semantics.
snap_prefix root-subvol-status
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
: > "$SNAP_PREFIX/.snapshots.crabby-subvolume-marker"
snap_run --status
snap_rc 0 "status subvolume"
snap_fixed 'snapper: .snapshots is a btrfs subvolume' "status subvolume"
snap_line 'snapshot setup: ready (snapper)' "status subvolume"
snap_prefix root-plain-status
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
snap_run --status
snap_rc 0 "status plain directory"
snap_fixed 'snapper: .snapshots is a plain directory (subvolume conversion owed)' \
  "status plain directory"
snap_line 'snapshot setup: ready (snapper)' "status plain directory"
snap_prefix root-nonempty-status
SNAP_BTRFS="$SNAP_TMP/btrfs"
snap_stage_empty
printf 'keep\n' > "$SNAP_PREFIX/.snapshots/keep.txt"
snap_run --status
snap_rc 0 "status non-empty plain directory"
snap_fixed 'snapper: .snapshots is a non-empty plain directory (subvolume conversion owed; manual conversion required)' \
  "status non-empty plain directory"
snap_line 'snapshot setup: ready (snapper)' \
  "status non-empty plain directory"
# Strict args: --convert-subvolume takes no extra argument.
for bad_args in "--convert-subvolume extra" \
    "--convert-subvolume --status"; do
  set +e
  # shellcheck disable=SC2086
  snap_env sh "$SNAP_TOOL" $bad_args >/dev/null 2>&1
  SNAP_RC=$?
  set -e
  snap_rc 2 "args [$bad_args]"
done
rm -rf "$SNAP_TMP"
echo "snapshot setup: status/plan/apply staging gated (ext4/live/non-root/absent/existing-config/symlink refused unwritten, btrfs config+.snapshots staged, timeshift ready, fifo/strict-args safe); boot unit wired (--boot-apply skips rc0 ext4/live/recovery, stages once, idempotent, repairs interrupted staging); subvolume creation/conversion fixture-tested with fake btrfs (apply creates or falls back owed, --convert-subvolume converts/refuses non-empty/absent/no-config/symlink/missing/file/non-root, create failure restores plain 0750, boot-apply converts or logs owed rc0, status names subvolume/plain/non-empty)"

# --- recovery boot status (read-only probe, plan + refusals) ---
REC_STATUS="$CFG/includes.chroot/usr/local/bin/crabby-recovery-status"
[ -x "$REC_STATUS" ] || err "missing executable crabby-recovery-status wrapper"
REC_TMP=$(mktemp -d)
rec_case() { # $1 cmdline, $2 want exit, $3 want mode line
  printf '%s\n' "$1" > "$REC_TMP/cmdline"
  set +e
  OUT=$(CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$REC_TMP/cmdline" sh "$REC_STATUS" --status 2>&1)
  RC=$?
  set -e
  [ "$RC" = "$2" ] || err "recovery-status [$1] exit $RC, want $2"
  printf '%s' "$OUT" | grep -qx "boot mode: $3" \
    || err "recovery-status [$1] did not report mode $3"
}
rec_case 'boot=live quiet' 0 normal
rec_case 'boot=live crabby.recovery=1 quiet' 0 recovery
rec_case 'boot=live persistence persistence-encryption=luks crabby.recovery=1' 3 inconsistent
rec_case 'crabby.recovery=1 crabby.recovery=0' 3 inconsistent
rec_case 'crabby.recovery=true' 3 inconsistent
rec_case 'crabby.recovery=1 crabby.smoke=1' 3 inconsistent
rec_case 'root=UUID=a root=UUID=b' 3 inconsistent
# Fallback parity with the Rust parser: persistence keys count bare
# or with any value, quotes group/strip, empty root= still conflicts.
rec_case 'boot=live crabby.recovery=1 persistence=1' 3 inconsistent
rec_case 'boot=live crabby.recovery=1 persistence-encryption' 3 inconsistent
rec_case 'boot=live crabby.recovery="1"' 0 recovery
rec_case 'boot=live label="x crabby.recovery=1 y"' 0 normal
rec_case 'root= root=UUID=a crabby.recovery=1' 3 inconsistent
rec_case 'boot="live" crabby.recovery=1' 0 recovery
printf 'boot=live crabby.recovery=1\n' > "$REC_TMP/cmdline"
CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$REC_TMP/cmdline" sh "$REC_STATUS" --status \
  | grep -q 'recovery plan (plan only, nothing executed)' \
  || err "recovery-status recovery boot lacks the safe plan"
CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$REC_TMP/cmdline" sh "$REC_STATUS" --json \
  | grep -q '"mode":"recovery"' \
  || err "recovery-status --json did not report recovery"
set +e
CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$REC_TMP/missing" sh "$REC_STATUS" --status >/dev/null 2>&1
[ "$?" = "3" ] || err "recovery-status unreadable cmdline must exit 3 (unknown)"
# A fifo cmdline path must report unknown, never hang the fallback.
mkfifo "$REC_TMP/cmdline.fifo"
timeout 10 env CRABBY_RECOVERY_BIN= CRABBY_CMDLINE_FILE="$REC_TMP/cmdline.fifo" sh "$REC_STATUS" --status >/dev/null 2>&1
[ "$?" = "3" ] || err "recovery-status fifo cmdline must exit 3 (unknown, no hang)"
CRABBY_RECOVERY_BIN= sh "$REC_STATUS" --restore >/dev/null 2>&1
[ "$?" = "2" ] || err "recovery-status accepted --restore (must refuse)"
set -e
# Delegation: a present crabby-recovery binary is preferred.
printf '#!/bin/sh\necho "delegated $*"\n' > "$REC_TMP/crabby-recovery"
chmod +x "$REC_TMP/crabby-recovery"
CRABBY_RECOVERY_BIN="$REC_TMP/crabby-recovery" CRABBY_CMDLINE_FILE="$REC_TMP/cmdline" \
  sh "$REC_STATUS" --status | grep -q 'delegated --boot-status --cmdline-file' \
  || err "recovery-status does not delegate to crabby-recovery --boot-status"
rm -rf "$REC_TMP"
echo "recovery status: normal/recovery/inconsistent/unknown verdicts, plan + refusals, delegation"

# --- strict args: validator + shipped wrappers refuse extras ---
# A typoed flag must not silently run the default action.
BIN_DIR="$CFG/includes.chroot/usr/local/bin"
set +e
sh "$DISTRO/validate-distro.sh" --bogus >/dev/null 2>&1
[ "$?" = "2" ] || err "validate-distro.sh accepted an argument"
sh "$BIN_DIR/crabby-persistence-setup" --plan extra >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-persistence-setup --plan accepted an extra argument"
sh "$BIN_DIR/crabby-persistence-setup" --check a b >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-persistence-setup --check accepted extra arguments"
CRABBY_RECOVERY_BIN= sh "$BIN_DIR/crabby-recovery-status" --json extra >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-recovery-status accepted an extra argument"
sh "$BIN_DIR/crabby-first-boot" --bogus >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-first-boot accepted an argument"
sh "$BIN_DIR/crabby-boot-smoke" --bogus >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-boot-smoke accepted an argument"
sh "$BIN_DIR/crabby-update" --bogus >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-update accepted an argument"
sh "$BIN_DIR/crabby-update" --download --i-understand-no-snapshot >/dev/null 2>&1
[ "$?" = "2" ] || err "crabby-update accepted no-snapshot flag outside --apply"
set -e
echo "strict args: validate-distro + shipped wrappers refuse extra/unknown arguments (rc2)"
# --- qemu install/persistence harness strict args/env ---
set +e
sh "$DISTRO/qemu-install-test.sh" --check-plan "$DISTRO/fixtures/install/plan.conf" extra >/dev/null 2>&1
[ "$?" = "2" ] || err "qemu-install-test.sh accepted extra --check-plan args"
QEMU_TIMEOUT_SECS=abc sh "$DISTRO/qemu-install-test.sh" --dry-run >/dev/null 2>&1
[ "$?" = "2" ] || err "qemu-install-test.sh accepted QEMU_TIMEOUT_SECS=abc"
KEEP_WORK=yes sh "$DISTRO/qemu-install-test.sh" --dry-run >/dev/null 2>&1
[ "$?" = "2" ] || err "qemu-install-test.sh accepted KEEP_WORK=yes"
sh "$DISTRO/qemu-persistence-test.sh" --dry-run x extra >/dev/null 2>&1
[ "$?" = "2" ] || err "qemu-persistence-test.sh accepted extra --dry-run args"
PERSIST_IMAGE_MB=999999999 sh "$DISTRO/qemu-persistence-test.sh" --dry-run >/dev/null 2>&1
[ "$?" = "2" ] || err "qemu-persistence-test.sh accepted huge PERSIST_IMAGE_MB"
sh "$DISTRO/qemu-persistence-test.sh" --luks --luks x.iso >/dev/null 2>&1
[ "$?" = "2" ] || err "qemu-persistence-test.sh accepted repeated --luks"
# ISO path injection: comma/leading-dash refused rc2 in every
# harness before tool checks; symlinked log dirs refused in
# install/persistence (mirror powerloss); root UUID charset
# checked before cmdline interpolation.
for harness in qemu-boot-test.sh qemu-install-test.sh \
               qemu-persistence-test.sh qemu-powerloss-test.sh; do
  sh "$DISTRO/$harness" 'a,b.iso' >/dev/null 2>&1
  [ "$?" = 2 ] || err "$harness accepted a comma ISO path"
  sh "$DISTRO/$harness" -- '-x.iso' >/dev/null 2>&1
  [ "$?" = 2 ] || err "$harness accepted a leading-dash ISO path"
done
GUARD_TMP=$(mktemp -d)
mkdir -p "$GUARD_TMP/real-log"
ln -s "$GUARD_TMP/real-log" "$GUARD_TMP/link-log"
printf 'iso\n' > "$GUARD_TMP/dummy.iso"
sh "$DISTRO/qemu-install-test.sh" "$GUARD_TMP/dummy.iso" "$GUARD_TMP/link-log" >/dev/null 2>&1
[ "$?" = 2 ] || err "qemu-install-test.sh accepted a symlinked log dir"
sh "$DISTRO/qemu-persistence-test.sh" "$GUARD_TMP/dummy.iso" "$GUARD_TMP/link-log" >/dev/null 2>&1
[ "$?" = 2 ] || err "qemu-persistence-test.sh accepted a symlinked log dir"
CRABBY_INSTALL_ROOT_UUID='x crabby.smoke=0' \
  sh "$DISTRO/qemu-install-test.sh" "$GUARD_TMP/dummy.iso" >/dev/null 2>&1
[ "$?" = 2 ] || err "qemu-install-test.sh accepted a smuggled root UUID"
rm -rf "$GUARD_TMP"
set -e
echo "qemu harness strict: extra args/bad env/repeated --luks/ISO injection/log-dir symlink/root-UUID charset refused rc2"
# --- build-iso.sh strict args/env/workdir ---
set +e
sh "$DISTRO/build-iso.sh" a b >/dev/null 2>&1
[ "$?" = "2" ] || err "build-iso.sh accepted extra positional args"
sh "$DISTRO/build-iso.sh" /etc >/dev/null 2>&1
[ "$?" = "2" ] || err "build-iso.sh accepted a system dir as workdir"
SKIP_CARGO=yes sh "$DISTRO/build-iso.sh" >/dev/null 2>&1
[ "$?" = "2" ] || err "build-iso.sh accepted SKIP_CARGO=yes"
# Workdir spelling/symlink guard: the system-dir check must not
# be spelled or linked past — mkdir/cp/lb run inside the
# workdir as root in CI, so a symlinked component would stage
# the profile into the link target. All refusals are rc2 before
# any mkdir; victims must stay untouched.
ISO_TMP=$(mktemp -d)
mkdir -p "$ISO_TMP/victim" "$ISO_TMP/real"
ln -s "$ISO_TMP/victim" "$ISO_TMP/linkwork"
ln -s "$ISO_TMP/victim" "$ISO_TMP/real/linkparent"
mkdir -p "$ISO_TMP/cfgwork"
ln -s "$ISO_TMP/victim" "$ISO_TMP/cfgwork/config"
for bad_work in "//etc/crabby-build" "/tmp/../etc/crabby-build" \
    "$ISO_TMP/./work" "$ISO_TMP/linkwork" \
    "$ISO_TMP/real/linkparent/work" "$ISO_TMP/cfgwork"; do
  sh "$DISTRO/build-iso.sh" "$bad_work" >/dev/null 2>&1
  [ "$?" = "2" ] || err "build-iso.sh accepted workdir: $bad_work"
done
[ ! -e "$ISO_TMP/victim/config" ] \
  || err "build-iso.sh staged the profile through a symlinked workdir"
# Stale workdir config: a payload file removed from the profile
# must not keep shipping from a merged $WORK/config. Fixture
# root + stub lb + stub release binaries; SKIP_CARGO=1.
mkdir -p "$ISO_TMP/fixroot/packaging/distro/live-build" \
         "$ISO_TMP/fixroot/assets/icons" "$ISO_TMP/fixroot/target/release" \
         "$ISO_TMP/stubbin" "$ISO_TMP/work/config/includes.chroot/stale"
cp "$DISTRO/build-iso.sh" "$DISTRO/stage-suite.sh" \
   "$ISO_TMP/fixroot/packaging/distro/"
cp "$MANIFEST" "$ISO_TMP/fixroot/packaging/suite-apps.tsv"
cp -r "$CFG" "$ISO_TMP/fixroot/packaging/distro/live-build/config"
printf 'png' > "$ISO_TMP/fixroot/assets/icons/crabbyfiles-256.png"
cp -r "$ROOT/assets/icons/suite" "$ISO_TMP/fixroot/assets/icons/suite" 2>/dev/null || true
for bin in $BINS crabby-installer-helper; do
  printf '#!/bin/sh\nexit 0\n' > "$ISO_TMP/fixroot/target/release/$bin"
  chmod 755 "$ISO_TMP/fixroot/target/release/$bin"
done
cat > "$ISO_TMP/stubbin/lb" <<'LB'
#!/bin/sh
if [ "$1" = build ]; then printf 'iso' > crabby.iso; fi
exit 0
LB
chmod +x "$ISO_TMP/stubbin/lb"
printf 'stale payload\n' > "$ISO_TMP/work/config/includes.chroot/stale/removed.bin"
if PATH="$ISO_TMP/stubbin:$PATH" SKIP_CARGO=1 \
    sh "$ISO_TMP/fixroot/packaging/distro/build-iso.sh" "$ISO_TMP/work" \
    > "$ISO_TMP/build.log" 2>&1; then
  [ ! -e "$ISO_TMP/work/config/includes.chroot/stale/removed.bin" ] \
    || err "build-iso.sh shipped stale workdir config payload"
  [ -f "$ISO_TMP/work/config/includes.chroot/usr/share/crabby/suite-manifest" ] \
    || err "build-iso.sh staged no suite-manifest"
else
  err "build-iso.sh stale-config fixture failed: $(cat "$ISO_TMP/build.log")"
fi
rm -rf "$ISO_TMP"
set -e
echo "build-iso strict: extra args/system workdir/bad SKIP_CARGO/spelled+symlinked workdir refused rc2; stale config swapped fresh"

# --- prose drift (current-state docs vs tree) ---
python3 "$DISTRO/check-doc-drift.py" || FAIL=1
python3 "$DISTRO/check-doc-drift.py" --self-test || FAIL=1
# Strict CLI: unknown/extra/repeated flags and a valueless
# --root are rc2, never silently ignored or a traceback.
for bad_args in "--bogus" "extra" "--root" "--self-test --self-test"; do
  rc=0
  # shellcheck disable=SC2086
  python3 "$DISTRO/check-doc-drift.py" $bad_args >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 2 ] || err "check-doc-drift.py accepted bad args: $bad_args"
done

if [ "$FAIL" != 0 ]; then echo "validate-distro: FAILED" >&2; exit 1; fi
echo "validate-distro: OK"
