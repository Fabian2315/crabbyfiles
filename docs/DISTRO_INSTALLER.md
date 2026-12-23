# Crabby Linux installer, persistence enable, first-boot wizard

Status: **prototype, dry-run only** (2026-12-16). Nothing here
installs, partitions, formats or writes a disk. The GUI probes
disks/requirements/hardware read-only by default and labels the
data source in the UI; demo data is the labelled fallback
(`--demo`, and screenshot renders unless `--probed`). Gates
before any real install are at the bottom; until they pass,
`execute_real` refuses in code, not just in prose.

<!-- current-state:start -->
Current state: the catalog (`packaging/suite-apps.tsv`) holds
40 binaries including `crabby-installer`; the persistence
three-boot QEMU harness
(`packaging/distro/qemu-persistence-test.sh`) is implemented
with validator-tested guest probe and fixture image, but a
green runs against a built ISO (plain and the implemented
LUKS variant) and real-USB proof are still owed. This block and the counts below are
checked against the tree by
`packaging/distro/check-doc-drift.py`.
<!-- current-state:end -->

## Why not Calamares itself

`docs/DISTRO.md` planned Calamares (Debian archive package). This
prototype is **Calamares-style**, not Calamares: the same step
flow and job vocabulary, implemented in pure Rust on the Crabby
UI engine (`crates/crabby-installer`, own platform/render/text,
no Qt, no C, no new dependencies) per the dependency policy.
That keeps one UI engine across suite/shell/installer, identical
Light/Dark/Glass rendering, and a testable model. If a real
Calamares config is preferred later, the model here (steps,
validation, job list) maps onto its modules one-to-one.

## Installer (`crabby-installer`)

Steps, Calamares order: **Welcome** (language + requirement
checks: RAM/disk hard gates, firmware, network, power) →
**Location** (time zone) → **Keyboard** (layout + test field) →
**Partitions** → **Users** → **Summary** → **Install** →
**Finished**. Sidebar shows progress; Back is disabled once
installing starts (Calamares rule).

Partitions:

- Modes: erase disk, install alongside (shrink, size picker),
  manual (choose root/EFI partitions).
- Layout computation: 1 GiB EFI, root ext4/btrfs, optional
  separate `/home`, optional 4 GiB swap, optional LUKS root;
  layout bar (minimum visible segment for EFI/swap, exact sizes
  in the legend) and per-partition format flags.
- Refusals: the live boot medium as target, disks under 16 GiB,
  alongside sizes that cannot shrink, manual root under 16 GiB,
  UEFI without an EFI partition, root == EFI.
- Optional live-persistence plan (below) joins the same summary
  and job plan.

Users: name, username (derived from name, validated; `root` and
the live user `crabby` refused), computer name, password +
confirm (strength meter, common-password floor, autologin with
a weak password refused), administrator/autologin toggles. The
password never appears in the summary, plan, JSON or log
(test-asserted).

Summary requires the erase acknowledgement for erase-disk mode.
The job plan uses Calamares module names — `partition`,
`mount`, `unpackfs`, `machineid`, `fstab`, `locale`,
`keyboard`, `users`, `displaymanager`, `grub`, `umount` (plus
`luks`/`persistence` when chosen) — with destructive jobs
flagged and weights driving the Install progress simulation.

CLI (no GUI, scriptable; distro modes dry-run/read-only unless
noted — `--app-install` really installs the suite into a
directory, `--sandbox-image` writes inert metadata into a
pre-sized regular file, `--write-install-probe-token` writes
the guest marker into a mounted installed root):

```sh
crabby-installer --dry-run-plan [--json]
crabby-installer --persistence-plan
crabby-installer --persistence-status   (read-only status probe)
crabby-installer --check-persistence [persistence.conf]
crabby-installer --first-boot-plan
crabby-installer --config-bundle
crabby-installer --install-manifest [--json]
crabby-installer --preflight
crabby-installer --probe-disks [--json]
crabby-installer --probe-requirements
crabby-installer --probe-hardware
crabby-installer --sandbox-image IMG --sandbox-digest HEX
crabby-installer --journal-status PATH   (read-only recovery journal verdict)
crabby-installer --recovery-notice PATH [--recovery-manifest PATH]
crabby-installer --recovery-journal PATH [--recovery-manifest PATH]  (GUI modifier)
crabby-installer --invoke-helper validate|execute --manifest FILE \
                 --typed-device DEV --approved-digest HEX [--helper PATH] \
                 [--audit-log PATH] [--user-password-fd N] [--secret-fd N] \
                 [--timeout-secs N] \
                 [--no-pkexec] [--dry-run]
crabby-installer --wizard-run validate|execute --typed-device DEV \
                 --approved-digest HEX [--helper PATH] [--no-pkexec] [--dry-run]
crabby-installer --a11y-tree [STEP|all] [--probed]
crabby-installer --app-install --source PAYLOAD_DIR [--dest DIR] [/VERYSILENT] \
                 [/TYPE=full|compact|custom] [/COMPONENTS=...] [/TASKS=...] [/DRYRUN]
crabby-installer --app-uninstall --dest DIR [/VERYSILENT] [/FORCE] [/DRYRUN]
crabby-installer --write-install-probe-token TARGET_ROOT TOKEN
crabby-installer --demo|--probed   (wizard data source; GUI default probed)
crabby-installer --step partitions --theme glass --render out.png
crabby-installer --first-boot --fb-step appearance --render out.png
```

Screenshot/demo affordances are render-only: `--step` /
`CRABBY_INSTALLER_STEP` navigation never auto-acknowledges the
erase or seals/confirms a plan on an interactive (probed or
demo) launch or a probed render — only a demo-data screenshot
render pre-ticks/seals the labelled demo plan. Invalid
`CRABBY_INSTALLER_THEME` / `CRABBY_INSTALLER_STEP` values are
usage errors (rc2), exactly like invalid `--theme` / `--step`.

Parsing is strict: a repeated flag, a value flag followed by
another flag, two CLI modes at once, or GUI-only flags
(`--theme`/`--render`/`--step`/`--fb-step`/`--first-boot`/
`--demo`/`--probed`) combined with a CLI mode are refused
(rc2) rather than silently overwriting or winning by dispatch
order — `--sandbox-image A --sandbox-image B` never quietly
retargets the write. `--json` applies only to
`--dry-run-plan`/`--install-manifest`/`--probe-disks`, and
`--sandbox-digest` requires `--sandbox-image`.

Catalog: `packaging/suite-apps.tsv` row `installer`
(tools, NoDisplay, like the agent tools) so every installer and
the ISO ship it; the live session adds a visible
"Install Crabby Linux (prototype)" entry
(`crabby-installer-live.desktop`). The catalog currently holds
40 binaries in total.

Keyboard operation (installer wizard and first-boot GUI):
every control registers semantic metadata (accessible label,
role, group, disabled state) with its click region, and the
pure focus model (`focus.rs`) syncs its Tab order from that
registry each frame, so keyboard, mouse and announcements
cannot drift. Tab/Shift+Tab cycle the step's enabled controls
(wrapping), arrow keys move and select within radio groups
(language, time zone, keyboard layout, partition mode, target
disk, filesystem, theme, accent, update channel), Home/End go
to group edges, Enter/Space activate the focused control
through the exact click handler, and Escape goes back. In a
text field Space types and Enter moves to the next control, so
a secret field never submits; typing goes only to the focused
field. Refused disks, Execute while the LUKS passphrase entry
is not ready, a disabled footer action and the locked
telemetry toggle are disabled controls: Tab skips them,
clicking one explains itself in the status line, and direct
activation refuses. Step changes land focus deterministically
on the first content control (sealing a plan focuses the
typed-device confirmation; confirming focuses the passphrase
field or Validate). The keyboard focus ring is a double teal
outline distinct from the orange selected border in
Light/Dark/Glass, shown for keyboard modality only. The
status line announces step changes and the focused control by
label and state only — secret values and lengths are never
announced, rendered or logged. Honest limit: this is keyboard
operability plus semantic metadata and a plain-text status
announcement, not a screen-reader bridge; no AT-SPI/UIA tree
is published yet and real assistive-technology proof stays
owed in `docs/TESTING_BACKLOG.md`. The state-derived
accessibility model (`a11y.rs`, `--a11y-tree [step|all]
[--probed]`) carries the per-step roles/labels/live-region
text a future bridge would publish.

## Generated config bundle and deep validation (overnight6)

`crates/crabby-installer/src/configgen.rs` turns wizard choices
into the exact files a future privileged helper would write,
as **plan text only** (`crabby-installer --config-bundle`):

- **Detailed partition geometry**: numbered partitions with
  Linux node naming (`nvme0n1p2` vs `sda2`), 1 MiB-aligned
  offsets, GPT head/tail reserves absorbed by the last
  partition, roles (esp/root/home/swap/luks). Validation
  (`validate_partition_plan`, also wired into the Partitions
  step) refuses overlaps, duplicate mounts/numbers, ESP under
  256 MiB or non-fat32, reformatting a shared ESP in alongside
  mode, root under 16 GiB or non-ext4/btrfs, plans beyond the
  disk, and the live boot medium; warns on small ESP, LUKS
  boot requirements and missing swap. Alongside layout now
  lists its swap partition (previously subtracted but unlisted).
- **Locale / timezone / keyboard**: `LocaleProfile` validates
  `ll_CC.UTF-8` locales, IANA `Area/City` zones (traversal and
  absolute paths refused, since the value becomes a symlink
  target) and XKB codes; locale/zone country mismatch is a
  warning, never a block. Generates `etc/locale.conf`,
  `etc/vconsole.conf`, `etc/default/keyboard`, `etc/timezone`
  and the `etc/localtime` symlink target. Location and
  Keyboard steps preview these files in the wizard.
- **User account**: passwd/group append lines (uid/gid 1000,
  GECOS sanitised of `:`/`,`/newlines), locked shadow
  placeholder (password set by the helper from stdin, never
  in plan text), `etc/hostname`, `etc/hosts`, sudoers drop-in
  (0440, administrators only) and LightDM autologin drop-in
  (only when autologin is on).
- **Bootloader**: GRUB UEFI/BIOS by firmware, generating
  `boot/grub/grub.cfg` (normal + recovery entries) and
  `etc/default/grub` (os-prober off by default), plus a
  clearly-labelled systemd-boot alternative entry set on UEFI
  and the `efibootmgr` invocation as an argv vector (never a
  shell string, never executed). Kernel command line is built
  from validated tokens only (`root=UUID=`, LUKS
  `cryptdevice=`, swap `resume=`, locale/keyboard), refusing
  values with whitespace/quotes/semicolons. Generated GRUB
  text is re-validated (balanced braces, menuentry, kernel +
  initrd lines, root-by-UUID never by device node) before a
  bundle is handed out. `etc/fstab` is generated with pass
  numbers and ESP `umask=0077`.
- **Placeholder UUIDs** (`00000000-0000-4000-8000-...`) are
  used throughout and labelled as such; a real helper must
  substitute UUIDs read back after formatting. The Summary
  step shows the validation verdict, generated-file count,
  bootloader kind and warning count.

Screenshots (1280x820, headless `--render`, Light/Dark/Glass):
`screenshots/apps/installer/installer-{summary,location,keyboard}-{light,dark,glass}.png`.

Still dry-run only: no disk is opened, partitioned, formatted
or written, and no bootloader command is executed. The gates
below are unchanged.

## Install manifest + preflight gate (morning6)

`crates/crabby-installer/src/manifest.rs` binds wizard choices,
detailed partition geometry, the ordered job plan and every
generated config file (path, mode, byte count, SHA-256) into one
deterministic, digest-sealed install manifest (schema 1, text or
JSON via `--install-manifest [--json]`). The digest seals a
canonical body, so any choice changed after the Summary step
changes the digest; `verify_rendered` re-checks a carried copy
and any tampering fails. The target disk's serial/WWN is sealed
in the manifest (`disk_serial`, empty when the probe exposed
none) and the helper binds its own re-probe to it — mismatch
or a plan sealed without a serial the helper can see both
refuse (see `docs/DISTRO_HELPER.md`). The password never
enters the manifest; placeholder UUIDs stay labelled. Options
a mode would silently ignore (separate `/home` outside
erase-disk, swap toggle in manual mode) refuse instead of
sealing a misleading plan, and
LUKS + autologin seals with an explicit warning.

`--preflight` enumerates every reason real execution refuses,
gate by gate: typed-device confirmation missing/mismatched,
approved-digest missing/mismatched, target unprobed (demo data)
or the live boot medium, target mounted, helper not invoked/authorised,
QEMU gate, real-hardware gate — and, finally, this prototype
build itself, so no claimed combination of facts can talk it
into writing a disk. The Summary step shows the short digest,
destructive-job count and unmet-gate count
(`screenshots/apps/installer/morning6-installer-manifest-{light,dark,glass}.png`).
Settings/Control Panel gained a matching "Install Crabby Linux"
applet (Partial, admin-confirmed, launches the real
`crabby-installer` binary; see `docs/CONTROL_PANEL_APPLETS.md`).

## Persistence enable design

Implements `packaging/distro/PERSISTENCE.md` as code
(`crates/crabby-installer/src/persistence.rs`) plus boot wiring:

- **Opt-in only.** The default boot entry is unchanged and
  non-persistent. The boot-menu hook
  (`0910-crabby-boot-menu.hook.binary`) derives a separate
  "Crabby Linux (persistent, home-only, LUKS)" GRUB entry and
  isolinux label from the first live entry's kernel/append
  lines, appending `persistence persistence-encryption=luks`.
  Guarded and idempotent; no-op without a live entry; never
  adds `crabby.smoke`; validator fixture-tests all of it.
- **Home-only union** (`/home/crabby union`), LUKS by default
  because the live session autologins; unencrypted is an
  explicit, warned choice. `check_conf` is the Rust twin of
  `check-persistence.py` (same rejections: `/ union`, bind,
  outside-home, duplicates, mixed/multi-entry, hostile
  control/oversized/trailing-slash/case-variant confs).
  Full-union (`/ union`) exists in the plan model only behind
  its own explicit acknowledgement (`Scope::FullUnion` +
  `full_union_ack`, checker `--full-union`); each scope's
  checker rejects the other's conf. The plan also carries
  LUKS dry-run steps (cryptsetup never run, passphrase
  console-only), and `--persistence-status` is a read-only
  probe (cmdline/mounts/label facts) that flags
  recovery+persistence and opted-in-but-no-overlay as
  inconsistent instead of guessing.
- **Setup is gated and refused.** `crabby-persistence-setup`
  in the ISO prints the plan / checks a conf and refuses the
  destructive step; there is no `--yes`. The plan model requires
  the typed device name to match exactly, refuses the boot
  medium and undersized/oversized requests, warns below 4 GiB
  (8 GiB recommended) and on existing data.

## First-boot wizard

`crabby-installer --first-boot` is the OS-level OOBE: Welcome →
Language & region (language/keyboard/time zone from the installer
lists, saved to user settings; system locale/keymap apply not
wired yet) → Appearance (Light/Dark/Glass + accent, applied live) → Default
apps (Browser/Mail defaults keep-or-drop, honestly labelled) →
Privacy (telemetry locked off; recent files, clipboard history,
agent access deny-by-default) → Updates (stable/manual, never
silent) → Done (apply plan). `--first-boot-plan` renders the
choices as a `~/.config/crabby/settings.toml` snippet; Finish
in the wizard really applies them: merged into
`$XDG_CONFIG_HOME/crabby/settings.toml` (or
`~/.config/crabby/settings.toml`) — existing keys, sections and
comments preserved, atomic write, symlinked targets refused —
and only after that succeeds is the done marker written. A
failure surfaces the error, writes no marker and keeps the
wizard open for retry. System locale/keymap and default-app
(mimeapps) application are still not wired; those choices are
recorded in the settings file and the plan text says so.

The `crabby-first-boot` hook now prefers this wizard and falls
back to the CrabbyFiles migration wizard if the installer binary
is absent. Once-per-home marker + lock and `CRABBY_FIRST_BOOT=0`
opt-out are unchanged; with home-only persistence the marker
persists, so the wizard runs once. The decision logic is also
in `firstboot::should_run` with tests.

## Screenshots

Rendered headlessly (`--render`, 1280×820), verified visually in
Light/Dark/Glass for partitions and Light for every step:

- `docs/screenshot-crabby-installer-welcome.png`
- `docs/screenshot-crabby-installer-partitions.png`
  (+ `-dark`, `-glass`)
- `docs/screenshot-crabby-installer-users.png`
- `docs/screenshot-crabby-installer-summary.png`
- `docs/screenshot-crabby-installer-install.png`
- `docs/screenshot-crabby-firstboot-welcome.png`
- `docs/screenshot-crabby-firstboot-appearance.png`

## Tests

- `cargo test -p crabby-installer` — 380 `#[test]` in `src/` (351 library, 27 GUI binary, 2 helper binary; plus 17 end-to-end: 5 in tests/dry_run_e2e.rs, 5 in tests/helper_peer_secret_e2e.rs, 4 in tests/helper_client_e2e.rs and 3 in tests/wizard_run_e2e.rs): app-install staged copy/rollback/uninstall manifest (planted journal/manifest containment, source-symlink refusal, masked copy modes, `.desktop` Exec quoting), manifest determinism/digest-sealing/tamper refusal, ignored-option refusal, preflight gate enumeration (incl. all-gates-claimed still refuses), step validation, disk/requirement probing parsers + target refusals (boot medium, running root, mounted, virtual, unknown size), PCI hardware inventory + driver-binding verdicts (audio/Bluetooth categories, vendor-aware Wi-Fi 0280, modalias parsing, driver→firmware-package hints, read-only SecureBoot efivar + TPM presence), probe-to-wizard wiring (offerable-first selection, refused-target step errors, labelled demo fallback), per-partition size/mounted-fs/by-label/by-uuid identity + fs magic fixtures (ext4/ext2-3/vfat/ntfs/LUKS/swap/iso9660, truncation-safe), sandbox executor (image-only deterministic layout metadata; device/symlink/symlinked-parent/virtual-path/system-dir/mounted (incl. octal-escaped space paths)/too-small/digest-mismatch refusals, refusal writes nothing), install-probe token marker writer (installed-root identity, symlink/traversal and bad-token refusals), privileged helper core (strict sealed-manifest parser incl. resealed-hostile refusals, job allowlist/order/flags, geometry/file containment, typed/digest binding, re-probe identity incl. serial/WWN binding (mismatch/unbound refusals) + refusal mapping, request envelope strictness, audit-log symlink refusal, SO_PEERCRED peer policy, secret-fd shape/presence rules), GUI helper client (preflight before polkit prompt, pkexec argv plan without secret material, strict event-stream parse/verdict, relative helper path refusal), helper sandbox execution backend (real GPT bytes/CRC verification, target-tree config generation, locked account, image/target/LUKS refusals write nothing), wizard-to-helper run bridge (seal/confirm-binding/dispatch state machine, event-to-progress mapping, honest cancel/refusal rendering, secret-presence preflight), rendered Install step consuming the bridge (pure InstallStepView per phase, typed-device confirmation field, validate/execute/cancel actions, refusal + log rows; installer-install Light/Dark/Glass shots), LUKS passphrase entry on the Install step (masked passphrase + confirm, empty/too-short/mismatch blocks execute without burning the one-shot run, secret consumed by the transport and cleared, never rendered/logged/stored; demo install shots show the encrypting plan), wizard accessibility model (`a11y.rs`: per-step roles/labels/focus order/live-region announcements for demo and probed states, refused disks disabled with reasons, requirements never colour-only, secret fields masked-count only, `--a11y-tree [step|all] [--probed]` dump; model-level evidence, rendered screen-reader pass still owed)
  and install lock, boot-medium/small-disk refusal, layout sums,
  alongside/manual rules, user/password rules, erase
  acknowledgement, Calamares-shaped plan + password non-leak,
  persistence defaults/conf checker/typed confirmation/refusals,
  first-boot once-per-home/opt-out/settings generation + apply writer (merge-not-clobber, atomic, symlink refusal, marker only after success), demo-render-only erase-ack/seal gating + strict env theme/step,
  keyboard focus model + rendered-step Tab order/disabled
  skipping/click parity/secret non-echo for installer and
  first-boot.
- `packaging/distro/validate-distro.sh` — catalog exact-set
  (40 binaries), installer NoDisplay + live entry, first-boot
  preference/fallback/once/opt-out, GRUB/isolinux persistent
  entry idempotence and default-entry isolation over the
  checked-in menu fixtures, persistence checker over good/bad
  fixtures + setup refusal, guest persistence probe
  write/check/absent fixture, QEMU persistence harness
  `--dry-run` image construction, and the doc-drift checker
  (plus its self-test).
- `packaging/check-suite-catalog.py`, `packaging/test-packaging.py`.

## Gates before a real install

1. Privileged helper design (polkit-style split: GUI unprivileged,
   helper executes a signed-off plan; no shell string building):
   design written in `docs/DISTRO_HELPER.md` (authorisation,
   IPC surface, helper-side plan validation + target re-probing,
   audit log) and the file-backed-image sandbox executor landed
   (`sandbox.rs`, `--sandbox-image`; inert layout metadata into
   a regular file only). The helper's validation/IPC/audit/
   polkit surface is now **implemented and staged**
   (`helper.rs` + `crabby-installer-helper` binary +
   `org.crabbyfiles.installer.policy`, auth_admin only);
   destructive execution behind it stays refused until gates
   3/5 pass and the execution backend is reviewed. GUI
   invocation via polkit (`helper_client.rs`, `--invoke-helper`
   / `--wizard-run`, pkexec argv plan with no secret material)
   and the helper's SO_PEERCRED peer-credential check
   (`--allow-uid` / `PKEXEC_UID` policy, checked before the
   request is read) are implemented; what remains owed is
   proof on a real installed system under the shipped polkit
   policy, not the code surface (see `docs/DISTRO_HELPER.md`).
2. Real disk probing replacing demo disks: read-only probe
   landed (`probe.rs`, `--probe-disks`/`--probe-requirements`:
   /proc/mounts + /sys/block classification with boot-medium/
   running-root/mounted/virtual refusals, real RAM/firmware/
   network/power checks) and wizard wiring landed (probed
   disks/requirements/hardware verdicts in Welcome/Partitions,
   refused targets listed with reasons and blocked in step
   validation, labelled demo fallback) and per-partition
   probing (sysfs sizes, mounted fs, /dev/disk/by-label/
   by-uuid/by-partlabel identity, read-only header magic;
   unreadable stays honestly unknown). Still owed: proof on
   real hardware.
3. QEMU install test: install to a virtual disk from the ISO,
   boot the installed system, first-boot wizard runs once.
   Groundwork landed: `qemu-install-test.sh` + strict plan
   checker/fixtures (`fixtures/install/`), dry-run virtual-disk
   + manifest, install/verify boot lines asserting
   CRABBY_INSTALL_OK / CRABBY_INSTALLED_BOOT_OK, clear refusal
   without qemu/xorriso/ISO or execute-real ack. Harness wired
   to the guest probe verify mode + token marker contract
   (`--fixture-verify` offline contract check, refuses until
   the probe is in-tree; verify boot requires the installed
   root UUID). execute_real and green ISO run still owed.
4. Persistence QEMU three-boot run green against a built ISO
   (`qemu-persistence-test.sh`; harness implemented, run still
   owed), then the LUKS variant (`--luks <iso>` implemented:
   host-built LUKS2 image, serial-console passphrase entry,
   wrong-passphrase boot must fail closed; green run owed,
   `--luks-dry-run` is plan-only groundwork), then real USB on
   real hardware (PERSISTENCE.md test plan).
5. Real-hardware install (BIOS + UEFI), dual-boot alongside
   shrink against a real Windows partition, Secure Boot story.
6. Update channel for the installed system (Debian + Crabby
   repo) before calling it an installed distro.

Until then: prototype, dry-run, labelled everywhere.
