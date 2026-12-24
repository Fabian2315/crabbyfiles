# Release checklist

Run top to bottom for every release. Nothing ships with an unchecked box
unless the exception is written next to it.

## v0.2.0 status snapshot (refreshed 2026-12-18, Leap 5 factual upkeep)

This snapshot predates publication. The unsigned v0.2.0 pre-release
shipped Windows x64 and Linux x86_64 portable zips on 2026-12-19.
The unsigned macOS beta (Apple Silicon and Intel) was added on
2026-12-24. Use the [current download links](../README.md#download)
for the published files; the checklist below records preparation
and does not imply that every planned asset shipped.

- [x] Version 0.2.0 consistent across all 51 crate manifests
      (50 workspace + quarantined tls-rustls), root `Cargo.lock`,
      Inno `.iss`, macOS `Info.plist`, AUR, Nix —
      `packaging/check-suite-catalog.py` green and now checks
      every crate manifest (`crabby-office` 0.1.3 slip fixed).
- [x] Screenshots: gallery index recounted exact against disk
      (3,117 PNGs on `main` at refresh; recount at publish),
      sha256 audit = no exact duplicates, no blank frames;
      Light/Dark/Glass for explorer, suite apps (36 via
      `tools/render-suite-screenshots.sh`), shell and Settings.
- [x] Release facts drift-checked: README agent catalog count
      matches source (1295 typed actions), suite catalog 40 rows,
      draft notes describe current distro state honestly;
      `packaging/check-release-facts.py` guards the counts.
- [x] Draft release notes current and honest
      (`docs/releases/v0.2.0-draft-notes.md`): unsigned
      everywhere, macOS arm64-only/unnotarized, real-hardware
      verification owed (Windows, real Mac, Wayland compositor,
      LAN nearby sharing, real SMB/WebDAV/mail servers).
- [ ] Full `cargo test --workspace` + fmt/clippy + budgets on
      the actual release commit (record the actual count at
      publish; 2,878 was a historical count from an earlier prep
      snapshot, not an expected gate value; workspace rerun on
      the release commit still owed).
- [ ] ISCC compile + silent-install smoke, clean Windows 10/11
      install/upgrade/uninstall, real-Mac smoke (see sections
      below; none claimed from headless/CI evidence).
- [ ] Code signing decision (Authenticode/Developer ID not
      purchased; publishing unsigned is Roshan's call), then
      tag/assets/SHA256SUMS/winget/AUR in that order.

## Version & docs
- [ ] Bump version in every `crates/*/Cargo.toml` (and both
      lockfiles, incl. `crates/tls-rustls/Cargo.lock`),
      `packaging/windows/crabbyfiles.iss` (`AppVersion`),
      `packaging/macos/make-app.sh` fallback (core/suite
      `Info.plist` versions are `__VERSION__` tokens substituted
      from Cargo; `check-macos.py` pins them),
      `packaging/aur/PKGBUILD` + `.SRCINFO`
      (`pkgver`, reset `pkgrel=1`) and
      `packaging/nix/package.nix` — they must all match
      (`python3 packaging/check-suite-catalog.py` checks the
      packaging subset). AUR `pkgver` pins tag `v<pkgver>`: do not
      push the recipe until that tag exists.
- [ ] Update `CHANGELOG.md` (move Unreleased → version + date).
- [ ] Update `docs/TRACKER.md` status table and log.
- [ ] README status/features still accurate; screenshots current
      (re-render suite apps Light/Dark/Glass with
      `tools/render-suite-screenshots.sh`, update the count/index
      in `screenshots/README.md`, spot-check the README hero
      shots). Draft release notes prepared (v0.2.0:
      `docs/releases/v0.2.0-draft-notes.md`) with the planned
      asset set and honest limits.

## Quality gates
- [ ] `cargo test --workspace` green (record the count).
- [ ] `cargo fmt --check` and clippy clean (zero warnings).
- [ ] Parser fuzz suite passes (`crates/core/tests/fuzz_parsers.rs`).
- [ ] No new external dependencies beyond the ADR 0002 allowlist
      (`Cargo.lock` holds the 50 workspace crates plus 62 external
      pure-Rust crypto crates with transitive deps — 12 direct:
      11 in `foundation` + `argon2` in `crabby-security` — each
      exact-pinned, allowlisted in CI and covered by
      `cargo audit`; any addition updates the allowlist and
      `docs/DEPENDENCY_AUDIT.md` in the same commit).
- [ ] Budgets re-measured: binary size, idle RSS, cold start, 100k-folder scroll.

## Linux
- [ ] `cargo build --release` on a clean checkout.
- [ ] `packaging/linux/package-zip.sh` from the release commit's
      binary; zip is `crabbyfiles-linux-x86_64.zip` containing the
      core binary + LICENSE/README (suite via
      `packaging/linux/install.sh --suite` from a checkout).
- [ ] `packaging/linux/install.sh` installs to `~/.local`; app launches from
      the desktop entry; icon shows at all sizes; `--uninstall` removes cleanly.
- [ ] Smoke test: navigate, search, copy/paste, trash, rename, tabs, dual
      pane, dark mode, nearby-share dialog.
- [ ] X11 session verified; Wayland session checked (note limitations).

## Windows
- [ ] `cargo build --release` on Windows; app launches, navigates, copies.
- [ ] Inno Setup installer builds (`ISCC.exe packaging\windows\crabbyfiles.iss`,
      or `pwsh packaging/windows/build-installer.ps1`; CI stub
      compile + silent Compact/Full/components/sweep/uninstall
      smoke green, and the manual `full_installer=true` dispatch
      produced the real `crabbyfiles-<version>-setup.exe`).
      Never publish a stub-marker build — the script refuses.
- [ ] Install / upgrade / uninstall on clean Windows 10 and 11 VMs.
- [ ] Exe + installer code-signed; SmartScreen behavior checked.
- [ ] `.ico` embedded (exe resources + `SetupIconFile`).

## macOS
- [ ] `packaging/macos/package-zip.sh` from the release commit's
      native (CI `macos-latest`) binary; zip contains
      `CrabbyFiles.app` (exec bit set, `.icns`, LICENSE) +
      `INSTALL-MACOS.md` + LICENSE.
- [ ] Architecture stated honestly (arm64-only until a universal
      build exists); minimum macOS version matches `Info.plist`
      and the binary's `LC_BUILD_VERSION`.
- [ ] Developer ID signed + notarized, Gatekeeper checked on a
      clean Mac; until then release notes + `INSTALL-MACOS.md`
      state unsigned/unnotarized and the right-click-Open steps.
- [ ] Smoke test on a real Mac (still outstanding as of v0.1.3:
      CI runs tests + GUI smoke on Apple Silicon, but the app has
      never launched on a real Mac).

## Cross-platform
- [ ] Nearby sharing between a real Windows and Linux machine (PIN match,
      file + folder transfer, wrong-PIN rejection).
- [ ] Settings persist across restarts on both OSes.
- [x] License: MIT, `LICENSE` at repo root; include it in installers/zips.

## Updates & signing
- [ ] Release signing seed generated offline and backed up; only the
      public key is in the binary (`UPDATE_PUBLIC_KEY`).
- [ ] Manifest signed with `build_signed_manifest`, artifact SHA-256/size
      match the published binaries, manifest + artifacts served over HTTPS.
- [ ] Update path smoke-tested: previous version checks, downloads,
      verifies, restarts into the new version; tampered manifest refused.
- [ ] `docs/PRIVACY.md` still accurate (no new data leaves the machine
      without an opt-in documented there first).

## Publish
- [ ] Offline publish-path dry run green on the release commit:
      `python3 tools/signing/release-dry-run.py` (add
      `--with-setup` when the installer asset ships) — stub
      binaries through all three package-zip scripts, exact
      draft-notes asset names in `dist/`, SHA256SUMS
      generate/verify round trip, tampered asset refused.
- [ ] Tag the release commit (`vX.Y.Z`) with clean git history.
- [ ] Attach binaries/installers + checksums (SHA-256) to the release.
- [ ] Push to GitHub (public repo: crabbyfiles/crabbyfiles).
- [ ] CI green on the release commit (fmt, tests, dependency
      allowlist + `cargo audit`, native
      Linux/Windows/macOS artifacts).
- [ ] GitHub Release: tag, per-OS artifacts matching the draft
      notes asset set (`crabbyfiles-<version>-windows-x64.zip` =
      exe + crabby_shell.dll + LICENSE/README/docs;
      `crabbyfiles-linux-x86_64.zip` = core binary +
      LICENSE/README; `crabbyfiles-macos-arm64.zip` = .app +
      INSTALL-MACOS.md + LICENSE;
      `crabbyfiles-<version>-setup.exe` only if the
      full-installer run succeeded), honest known-limits +
      unsigned-build note in release notes.
- [ ] `SHA256SUMS.txt` has one line per published asset, generated
      from the exact uploaded files with
      `tools/signing/generate-sha256sums.py --dir dist` (never
      hand-copied hash lines), verified with `--check` /
      `tools/signing/verify-release.sh dist`, and verification
      commands for each OS are in the release notes. See
      `docs/INSTALLER_VERIFICATION.md`.
- [ ] Signing status stated: unsigned until Authenticode/Developer ID
      certs exist; never imply signed when not.
- [ ] winget (first submission still pending): only after the
      setup.exe asset + `SHA256SUMS.txt` line are published,
      regenerate the manifest from that exact asset
      (`tools/signing/generate-winget-manifest.py`; the
      `packaging/windows/winget/draft-*/` placeholders must never
      be submitted), `winget validate` + test-install the Full
      default and `--custom "/TYPE=compact"`, confirm
      ProductCode/DisplayVersion, then PR to
      `microsoft/winget-pkgs` (see
      `packaging/windows/winget/README.md`).
