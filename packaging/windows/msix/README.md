# CrabbyFiles on the Microsoft Store (MSIX)

Why: an MSIX published through the Microsoft Store is **re-signed by
Microsoft after certification** — free, trusted signing with no
SmartScreen warning and no certificate to buy. This is the free
signing route; the Inno installer from GitHub Releases stays
unsigned until SignPath/Azure (see `../installer-notes.md`).

What is ready in this folder:

- `AppxManifest.xml.in` — full-trust Win32 manifest template
  (`runFullTrust` + LAN capability for nearby sharing).
- `build-msix.ps1` — stages the exe + `crabby_shell.dll` beside
  it (thumbnail COM server; a real build without the DLL
  refuses unless `-AllowMissingShellDll`, and `-StubBinary`
  output is named `*-stub.msix`), generates all logo assets from
  `assets/icons/crabbyfiles-512.png`, substitutes identity tokens,
  packs an **unsigned** `.msix` with MakeAppx. `-StubBinary` for CI
  pack proof, `-SelfSign` for local sideload smoke only.
- `test-msix.py` — static manifest/version checks (any OS),
  including seeded-defect self-tests: each run mutates the
  manifest/script/README in memory (hardcoded identity,
  duplicate elements, wrong-namespace capability, comment-
  masked protocol/validation, swapped logo sizes, masked
  exit checks, ...) and fails unless every seed is caught.
  Static only: it cannot prove MakeAppx/Store acceptance.
- `.github/workflows/msix.yml` — Windows CI pack proof on every
  change here; `workflow_dispatch` with `full_build` + identity
  inputs produces the real submission package as an artifact.

Version mapping: Store versions are 4-part, major ≥ 1, revision 0.
While CrabbyFiles is pre-1.0, `0.2.0` ships as `1.2.0.0`
(`build-msix.ps1` derives this; override with `-Version`).

## Developer account — free, but Roshan must do it

Registration is **$0** in the current onboarding flow (the old
$19 individual / $99 company fees are waived). Conditions:

1. Start at <https://storedeveloper.microsoft.com> → "Get started
   for free". Starting from Partner Center/Xbox/Visual Studio can
   show the legacy paid flow.
2. **Individual** account = publishing under your own name, for
   projects not tied to a business/trade/profession. **Company** =
   registered legal entity name. Individual cannot later be
   converted to Company, so choose deliberately: CrabbyFiles as a
   personal open-source project fits Individual; if a company will
   own it, register Company now (also free).
3. Individual verification needs a **government-issued ID + selfie**
   and a personal Microsoft account. Only Roshan can do this step.
4. No payout/tax setup is needed while the app is free with no
   in-app purchases.

## Submission steps

1. Partner Center → Apps and games → **New product → MSIX or PWA
   app** → reserve the name **CrabbyFiles** (check availability;
   fallbacks: "CrabbyFiles Explorer", "Crabby Files").
2. Product management → **Product identity**: copy
   `Package/Identity/Name`, `Publisher` (`CN=...`) and
   `PublisherDisplayName` verbatim.
3. Build the real package: run the **MSIX (Microsoft Store)**
   workflow manually with `full_build=true` and those three values,
   or locally:
   `pwsh packaging/windows/msix/build-msix.ps1 -IdentityName ... -Publisher ... -PublisherDisplayName ...`
4. Sideload-smoke it first on a real Windows machine:
   `build-msix.ps1 ... -SelfSign`, trust the cert, install, launch,
   open folders, test nearby sharing. (Real-Windows verification is
   still owed generally — do not submit untested.)
5. Upload the **unsigned** `.msix` to the submission's Packages
   section. Microsoft signs it; never upload the self-signed build.
6. Store listing (draft below): category **Utilities & tools**,
   description, screenshots from `screenshots/file-explorer/`
   (1366×768+ PNGs; use light/dark/glass views), 300×300 store logo
   (generated `Square310x310Logo.png` works), support contact
   `hello@crabbyfiles.com`, privacy policy URL
   `https://github.com/crabbyfiles/crabbyfiles/blob/main/docs/PRIVACY.md`
   (live today; a crabbyfiles.com/privacy page does not exist yet
   and would be nicer before submitting).
7. Age ratings questionnaire: utility, no user-generated content,
   no ads, no IAP → expect Everyone/3+.
8. Notes for certification (paste): "Packaged Win32 (full-trust)
   file explorer written in Rust. runFullTrust is required to
   browse/manage the user's files and launch other programs.
   privateNetworkClientServer is used only by the opt-in Nearby
   Sharing feature: local-network peer discovery and encrypted
   file transfer after explicit PIN/QR acceptance by both users.
   No telemetry, no ads, no account, works offline. Free and
   open source (MIT): https://github.com/crabbyfiles/crabbyfiles"
9. Submit for certification (typically 1–3 business days). Fix any
   policy feedback and resubmit with a bumped version.

## Listing draft

- Short description: "A fast, lightweight file explorer built
  entirely in Rust — identical on Windows, Linux and Mac, with
  nearby sharing and zero telemetry."
- Features: instant folder open and search; tabs, gallery and
  preview; Light/Dark/Glass themes with density controls; nearby
  sharing with PIN/QR accept and encrypted local transfer; archive,
  tags and collections; keyboard-first navigation; no telemetry,
  no ads, free and open source (MIT).
- Keywords: file explorer, file manager, rust, fast, lightweight,
  nearby share.

## Honest gaps before submitting

- Identity values are placeholders until the name is reserved
  (the build warns on a placeholder in any of identity name,
  publisher, or publisher display name).
- `crabby_shell.dll` staging is scripted but unverified on
  Windows: confirm the DLL loads from the MSIX install folder
  (read-only, per-user) and the Settings thumbnail toggle
  enables; COM registration inside an MSIX container may need
  manifest `com:Extension` declarations the template does not
  have yet.
- Network capability verification is owed: the manifest
  declares `privateNetworkClientServer` for Nearby Sharing,
  but nobody has verified discovery/transfer actually works
  under MSIX network isolation, or that certification accepts
  the capability for this app. Test on real Windows before
  submitting; drop the capability if sharing does not work
  packaged.
- Only the core explorer ships in this package (not the 40-binary
  suite); suite apps can be added as extra `<Application>` entries
  in a later submission once each is Store-ready.
- MSIX runs per-user/non-elevated and its install folder is
  read-only: confirm CrabbyFiles writes settings/index only under
  the user profile on Windows (real-hardware check, step 4).
- x64 only for now; add an ARM64 package/bundle later if wanted.
- The workflow's `full_build` path builds only `-p crabbyfiles`,
  not `crabby-shell-dll`, so `build-msix.ps1` will refuse the
  missing `crabby_shell.dll` there until the workflow also builds
  the DLL (workflow file is outside this folder; integrator to
  fix). The stub pack proof is unaffected.
