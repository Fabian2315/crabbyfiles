# Packaging

How CrabbyFiles is packaged per platform, and how to install each
build. CrabbyFiles is pure Rust on its own UI engine — no C, no UI
frameworks — with audited pure-Rust crypto crates exact-pinned in
`Cargo.lock` (ADR 0002, `docs/DEPENDENCY_AUDIT.md`). It is not
zero-dependency; don't revive that claim in package descriptions.

| Platform | Recipe | Status |
|---|---|---|
| Arch Linux (AUR) | `packaging/aur/PKGBUILD` + `.SRCINFO` | Recipe buildable locally; submission blocked (no AUR account/SSH key, registration closed at last check 2026-12-14); not yet on the AUR (see below) |
| Nix / NixOS | `flake.nix` + `packaging/nix/package.nix` | Working via flake; not yet in nixpkgs (see below) |
| Linux (per-user) | `packaging/linux/install.sh` | Working; `--suite`/`--apps` selection |
| Linux (portable zip) | `packaging/linux/package-zip.sh` | [`crabby-files-0.2.0-linux-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-linux-x86_64.zip) (unsigned x86_64 pre-release) |
| Windows | `packaging/windows/crabbyfiles.iss` (Inno Setup) | Suite components (Full/Compact/Custom), unsigned; not a published v0.2.0 download |
| Windows (portable zip) | `packaging/windows/package-zip.ps1` / `.sh` | [`crabby-files-0.2.0-windows-x64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-windows-x64.zip) (unsigned x64 pre-release) |
| Windows (MSIX / Store) | `packaging/windows/msix/` | Prep only, not submitted: unsigned pack proof; needs Partner Center identity + real-Windows sideload smoke before any submission (see `packaging/windows/msix/README.md`) |
| Windows (winget) | `packaging/windows/winget/` | Draft for 0.2.0 in `draft-0.2.0/` (placeholders, do not submit); needs a published setup.exe asset + hash (see there) |
| macOS | `packaging/macos/make-app.sh` | Working, unsigned/unnotarized; `--suite` builds one `.app` per app |
| macOS (portable zip) | `packaging/macos/package-zip.sh` | Unsigned beta: [Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabbyfiles-macos-arm64.zip) and [Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabbyfiles-macos-x86_64.zip) |

Signing status/blockers for every platform: `docs/SIGNING.md`
(`tools/signing/check-signing-readiness.sh` for the live report).

Distro ladder and gates: `docs/ROADMAP.md` Phase 3
(AUR → Nix → Fedora COPR → Debian → Flatpak).

## Arch Linux / AUR

The source package is `crabbyfiles` (a `-bin` package may follow;
see ROADMAP). It builds from the tagged GitHub release
(`git+https://github.com/crabbyfiles/crabbyfiles.git#tag=v$pkgver`),
with `cargo fetch --locked` in `prepare()` and
`cargo build --release --locked --offline` in `build()`, so the
exact-pinned crates in `Cargo.lock` are what gets compiled.
Runtime deps are just `libx11` + `hicolor-icon-theme`; Vulkan
(`vulkan-icd-loader`) and fonts (`ttf-dejavu`, `noto-fonts`,
`noto-fonts-cjk`) are optdepends — the CPU renderer and any system
font under `/usr/share/fonts` work without them.

Once submitted, users install with any AUR helper, e.g.:

```bash
yay -S crabbyfiles        # or: paru -S crabbyfiles
```

Until then, build the same recipe locally on Arch:

```bash
git clone https://github.com/crabbyfiles/crabbyfiles.git
cd crabbyfiles/packaging/aur
makepkg -si
```

### Submitting / updating the AUR package

No AUR account or AUR SSH key exists yet, and creating one is a
human step (the AUR requires an account with an SSH public key
registered at <https://aur.archlinux.org>). AUR registration has
also been temporarily closed site-wide (checked 2026-12-14; a
daily watch pings Roshan when it reopens), so this is blocked on
both registration reopening and the human account step. Once
that exists:

```bash
# 1. Register the SSH key on the AUR account, then clone the
#    (empty, first-push-creates-it) package repo:
git clone ssh://aur@aur.archlinux.org/crabbyfiles.git aur-crabbyfiles
cd aur-crabbyfiles

# 2. Copy the recipe in and regenerate metadata on an Arch box:
cp /path/to/crabbyfiles/packaging/aur/{PKGBUILD,.SRCINFO} .
makepkg --printsrcinfo > .SRCINFO   # must match PKGBUILD exactly
makepkg -si                          # full local build + install test
namcap PKGBUILD *.pkg.tar.zst        # lint recipe and package

# 3. Publish:
git add PKGBUILD .SRCINFO
git commit -m "Initial import: crabbyfiles 0.2.0-1"
git push
```

Per-release update: bump `pkgver` in `packaging/aur/PKGBUILD`
(reset `pkgrel=1`), regenerate `.SRCINFO` with
`makepkg --printsrcinfo`, test with `makepkg -si` + `namcap`, copy
both files to the AUR repo, commit, push. The tag `v$pkgver` must
exist on GitHub before pushing the AUR update, or user builds will
fail to fetch the source.

Note on versions: `pkgver=0.2.0` is the v0.2 packaging-prep
version on `release/v0.2-packaging`. It pins tag `v0.2.0`, which
does not exist until the release is cut, so do not push the AUR
recipe until that tag is published (the latest published release
is still v0.1.3). The audited-crypto migration (ADR 0002 step 1)
landed in v0.1.2, so the packaged source contains the
RustCrypto/dalek primitives the package description describes.

## Nix / NixOS

The flake at the repo root exposes `packages.<system>.crabbyfiles`
(also `default`), `apps.default`, `checks.crabbyfiles`, and a dev
shell, for `x86_64-linux` and `aarch64-linux`. The derivation is
`packaging/nix/package.nix` (`rustPlatform.buildRustPackage`,
callPackage-style so it can move into nixpkgs later unchanged in
shape). It vendors exactly the crates pinned in `Cargo.lock`
(`cargoLock.lockFile`, so no `cargoHash` to maintain), links only
`libx11`, runs the full workspace test suite in `checkPhase`, and
installs the same desktop entry + hicolor icons as the AUR package.
The binary is wrapped so runtime discovery works where
`/usr/share/fonts` and the usual library paths don't exist: the
Vulkan loader is put on `LD_LIBRARY_PATH` (Vulkan is dlopen'd; CPU
renderer is the fallback) and DejaVu is appended to `XDG_DATA_DIRS`
as a last-resort font (system/profile fonts still win — the text
engine searches `XDG_DATA_DIRS` and the NixOS system profile).

```bash
# Try it without installing:
nix run github:crabbyfiles/crabbyfiles

# Install into your profile:
nix profile install github:crabbyfiles/crabbyfiles

# From a checkout:
nix build .#crabbyfiles
./result/bin/crabbyfiles
nix develop          # cargo/rustc/libx11 dev shell
```

NixOS, as a flake input:

```nix
# flake.nix inputs:
#   crabbyfiles.url = "github:crabbyfiles/crabbyfiles";
# configuration.nix:
environment.systemPackages = [
  inputs.crabbyfiles.packages.${pkgs.system}.default
];
```

Home Manager: same package in `home.packages`. Needs an X11
session (or XWayland). Not yet in nixpkgs — submission is a later
rung (ROADMAP Phase 3); until then the flake is the supported
route, and CI builds it on every push (`.github/workflows/ci.yml`,
`nix` job). Per-release update: bump `version` in
`packaging/nix/package.nix` (keep it equal to `crates/app/Cargo.toml`)
and run `nix flake update` occasionally to refresh the pinned
nixpkgs in `flake.lock`.

## Linux (per-user, any distro)

```bash
cargo build --release
packaging/linux/install.sh            # core only, ~/.local, no sudo
packaging/linux/install.sh --suite    # core + suite apps + system tools
packaging/linux/install.sh --apps=terminal,text-editor,task-manager
packaging/linux/install.sh --list-apps
packaging/linux/install.sh --context-menus   # + Nautilus/Dolphin/Nemo entries
packaging/linux/install.sh --uninstall       # core + all suite apps
packaging/linux/install.sh --uninstall --apps=terminal   # just one
```

Installs the selected binaries, one `.desktop` entry per app
(generated from the catalog, including GenericName/MimeType/
Keywords/ExecArgs), and hicolor icons (per-app suite SVGs from
`assets/icons/suite/` where one exists, installed under the
binary name; apps without one share the CrabbyFiles icon), and
records the
selection in `~/.local/share/crabbyfiles/installed-apps.txt`.
The Crabby Shell layer is opt-in only (`--suite=all`,
`--suite=shell` or `--apps=<id>` per surface), matching the
Windows installer; its surfaces install `NoDisplay`. Needs an X11
session (or XWayland; native Wayland is in progress) and a system
font (DejaVu/Noto).

## Suite app catalog

`packaging/suite-apps.tsv` is the single list of suite apps
(40 rows: CrabbyFiles core, 15 everyday apps, 15 system tools,
and the 9-row shell layer — Crabby Shell plus its launcher,
notifications, quick settings, search, widgets, window
management, lock and login surfaces, which install as
`NoDisplay` binaries with no Start Menu/desktop entry; the
headless `crabby-agent` CLI, `crabby-agent-mcp` MCP server and
plan-only `crabby-compat` CLI are `tools`/`nodisplay`/`terminal`
rows, shipped by every installer and the distro ISO with no menu
presence; the `crabby-agent-host` GUI approval window is a
visible `tools` row; the agent pair is built by the `crabby-agent` package
per the catalog's `package` column). The Linux installer, macOS bundle builder and distro
ISO build read it at packaging time;
`packaging/check-suite-catalog.py` checks the Windows Inno
script against it and fails if a workspace binary target has
no catalog row. There is no
second distro manifest. Adding a suite app means adding a
catalog row plus its Inno `[Files]` entry (and component/icon
unless `nodisplay`), then running the checker and the
functional tests:

```bash
python3 packaging/check-suite-catalog.py
python3 packaging/test-packaging.py   # temp-prefix install/uninstall
sh packaging/distro/validate-distro.sh
```

CI runs all three (`.github/workflows/packaging.yml`). The AUR
and Nix packages above are deliberately core-only
(CrabbyFiles); the suite ships via the Linux/Windows/macOS
installers and the distro ISO.

## Windows / macOS

Windows: Inno Setup suite installer in `packaging/windows/` (see
`installer-notes.md` there) — Full (core + suite apps + tools),
Compact (core only) or Custom per-app selection, Crabby Shell
opt-in only, one Start Menu entry per selected visible app
(`nodisplay` shell surfaces and headless agent tools get no Start
Menu entry); builds are unsigned,
SmartScreen will warn. Silent install/uninstall
switches (`/TYPE`, `/COMPONENTS`, `/TASKS`) and the (not yet
submitted) winget manifest plan, including what a suite-aware
draft must decide, are documented in `installer-notes.md` and
`packaging/windows/winget/README.md`. Uninstall removes every
installed component and also runs `crabbyfiles
--unregister-shell` so opt-in shell registration does not
outlive the app. macOS: `packaging/macos/make-app.sh` builds the
unsigned `CrabbyFiles.app`, and `--suite`/`--apps` build one
unsigned `.app` per selected suite app (`package-zip.sh --suite`
zips them as `crabby-suite-macos-<arch>.zip`); there is no signed
`.pkg` with a component-choice page yet, so users drag the
bundles they want to `/Applications` — see
`packaging/macos/INSTALL-MACOS.md`.

The unsigned v0.2.0 pre-release ships these portable suite zips:

- Windows x64: [`crabby-suite-0.2.0-windows-x64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-windows-x64.zip)
- Linux x86_64: [`crabby-suite-0.2.0-linux-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-linux-x86_64.zip)
- macOS Apple Silicon: [`crabby-suite-macos-arm64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-arm64.zip) (unsigned beta)
- macOS Intel: [`crabby-suite-macos-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-x86_64.zip) (unsigned beta)

For standalone apps, use the [per-app zips](../README.md#download).
This release does not include a Windows setup executable. Verify the
zip before running it against [`SHA256SUMS.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS.txt) (Windows/Linux),
[`SHA256SUMS-macos-arm64.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-arm64.txt) (macOS Apple Silicon), or
[`SHA256SUMS-macos-x86_64.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-x86_64.txt) (macOS Intel). Use
`Get-FileHash .\<asset> -Algorithm SHA256` in PowerShell,
`sha256sum <asset>` on Linux, or `shasum -a 256 <asset>` on macOS.
Never run a file whose hash does not match. Checksums are not code
signing; Windows SmartScreen and macOS Gatekeeper may still warn.
