# CrabbyFiles on macOS — install notes

Pre-release build. Read the honest status first:

- **One architecture per zip; there is no universal build.**
  The zip filename names the architecture it contains:
  `crabbyfiles-macos-arm64.zip` is for Apple Silicon Macs,
  `crabbyfiles-macos-x86_64.zip` is for Intel Macs (the suite
  zips are `crabby-suite-macos-arm64.zip` /
  `crabby-suite-macos-x86_64.zip`). Check the filename matches
  your Mac before installing -- an arm64 build will not run on
  an Intel Mac, and an x86_64 build on Apple Silicon needs
  Rosetta. macOS 11 or newer.
- **Not Developer ID signed and not notarized.** macOS Gatekeeper
  will warn, and may refuse a plain double-click. That is expected
  for now, not a sign the download is corrupt — but do verify the
  checksum (below) so you know you have the file we published.
- The macOS backend is **compile- and CI-verified but has not yet
  been run on a real Mac** by us. First launches are smoke tests;
  please report what breaks (macOS version + what you clicked) at
  https://github.com/crabbyfiles/crabbyfiles/issues or in Discord
  #support. Known gaps: Retina rendering is upscaled (text softer
  than native), no Metal (CPU rendering), no Finder context-menu /
  Quick Look extension, file watching polls instead of FSEvents.

## Install

1. Verify the download against `SHA256SUMS-macos-<arch>.txt`
   (`SHA256SUMS-macos-arm64.txt` on Apple Silicon,
   `SHA256SUMS-macos-x86_64.txt` on Intel) from the same
   GitHub release:

   ```sh
   shasum -a 256 crabbyfiles-macos-<arch>.zip
   ```

   (using the exact filename you downloaded, e.g.
   `crabbyfiles-macos-arm64.zip` on Apple Silicon or
   `crabbyfiles-macos-x86_64.zip` on Intel). The hash must match
   that filename's line in `SHA256SUMS-macos-<arch>.txt`. If it does not,
   delete the zip and re-download
   from https://github.com/crabbyfiles/crabbyfiles/releases — do
   not run it.
2. Unzip and drag `CrabbyFiles.app` to `/Applications`.
3. First launch: **right-click (Control-click) the app → Open →
   Open** in the dialog. macOS remembers the exception after that.
   If macOS still blocks it (newer versions), go to
   System Settings → Privacy & Security, find the CrabbyFiles
   message, and choose **Open Anyway**.
4. Only if the checksum matched and the steps above still fail,
   you can clear the download quarantine flag yourself:

   ```sh
   xattr -dr com.apple.quarantine /Applications/CrabbyFiles.app
   ```

   Never do this for a file whose checksum you have not verified.

Settings/data live under `~/Library/Application Support/CrabbyFiles`.
To uninstall, delete the app; delete that folder too if you want
your settings gone. License: MIT (see `LICENSE` in this zip and
inside the app bundle).

## Suite zip (`crabby-suite-macos-<arch>.zip`)

The suite zip contains one `.app` bundle per Crabby suite app
(CrabbyFiles core plus everyday apps and system tools; the
Crabby Shell layer — shell plus its launcher, notifications,
quick settings, search, widgets, window management, lock and
login surface bundles — only when it was explicitly included
at packaging time) instead of a single app. The lock/login
bundles are previews, not a secure session lock/greeter. There is no `.pkg`
installer with a component-choice page yet — that needs
Developer ID signing/notarization — so picking apps is manual:

1. Verify the checksum exactly as above (the suite zip has its
   own `SHA256SUMS-macos-<arch>.txt` line).
2. Unzip and drag only the `.app` bundles you want to
   `/Applications`. `CrabbyFiles.app` is the core file explorer;
   the rest are optional and independent.
3. First launch of **each** bundle needs the same right-click →
   Open step, because every bundle is unsigned/unnotarized.
   The `xattr -dr com.apple.quarantine` fallback likewise applies
   per bundle, and only after its zip checksum matched.
4. To uninstall an app, delete its bundle from `/Applications`.
   Settings are left behind; CrabbyFiles settings live under
   `~/Library/Application Support/CrabbyFiles`.

Suite bundles currently share the CrabbyFiles icon (per-app icons
are future work). Each bundle declares the document types and URL
schemes its catalog row claims (Alternate role: they appear in
Finder "Open With" and can be chosen as defaults, but installing
never changes an existing default). The macOS backend caveats above apply
to every suite app, not just CrabbyFiles.
