# Work Tracker

Updated: 2026-12-17 (dashboard + CI truth pass, chief shared duty)

## Truth pass 2026-12-17 ~15:30 EST (main b7ca2cf7)

Evidence-based recount; method noted per number. No CI-green
claim is made for current main.

- Core suite whole-app runs merged: 18/19. Chief 7/7
  (Explorer #229, Browser #227, Mail #221, Calendar #226,
  Backup #225, Office #215, Store #231); Tejaswi 6/6
  (Media #224, PDF #222, Archive #217, Notes #214,
  Image Viewer #216, Task Manager #230); Remy 5/6
  (Paint/Text Editor/Terminal/Calculator/Clock via landing
  e5993d76, PRs #212/#218/#219/#220/#223). Clipboard #228
  still open at this recount, so 19/19 is not claimed.
  Also merged since: standalone app.toml manifests #232
  (19 manifests) and Firewall bundle #233; Device Manager
  #234 open. "Whole-app merged" means the run landed, not
  that its TESTING_BACKLOG end gate / real-hardware proof
  is done.
- Gallery: 1823 screenshots, exact. Script recount on
  b7ca2cf7: header 1823 == `<img>` refs 1823 (unique) ==
  PNGs on disk 1823 == TOC sum 1823 across 71 folders,
  per-folder TOC counts all match disk, no missing,
  unreferenced, or duplicate refs.
- Full-vision checklist percentage: not reproducible from
  this repo. The 53,280-item checklist lives outside the
  repo (workspace file, all items unchecked there) and the
  percentage dashboard is an external tracker space, so no
  percentage is asserted here. Earlier figures (e.g.
  11.27% / 6,005 of 53,280 on 2026-12-17 morning) came from
  that external tracker and cannot be recounted from repo
  state; treat them as tracker-reported, not repo-verified.
  Repo-verifiable progress is the 18/19 whole-app count,
  gallery, and TESTING_BACKLOG counts below.
- TESTING_BACKLOG.md: sections present for all 19 core
  apps (7 chief + 6 Tejaswi + 6 Remy) plus Firewall and
  Shared platform. Before this pass: 110 unchecked,
  24 checked. This pass adds the missing standalone
  app.toml manifest owed items (3 unchecked).
- CI on main: NOT green on current main, and no completed
  CI success on main since 62b96e02 (2026-12-17T05:29Z).
  Last completed CI failure: 9f0b9053 run 50067153576
  (2026-12-17T13:44Z, Linux/Windows/macOS/Nix jobs failed,
  Build passed; 459 commits behind b7ca2cf7). Since then
  every main CI run is cancelled or queued: ci.yml sets
  concurrency cancel-in-progress, and merge cadence is
  faster than CI duration, so each push cancels the
  previous run before it completes. Current main b7ca2cf7:
  CI run 50149019302 queued at recount. Packaging: last
  completed success 6a017230 (2026-12-17T16:58Z); 39 main
  runs queued at recount (38 Packaging + 1 CI), none in
  progress on main. Cancelled is not failure, but it is
  also not evidence: the whole-app wave has no completed
  CI verdict on any of its merge SHAs. Fix options for
  owners: pause merges long enough for one CI run to
  finish on a fixed SHA, or scope cancel-in-progress so
  main runs are not cancelled by the next push. Packaging
  has no concurrency group, hence the queued backlog;
  adding cancel-in-progress there would lose path-filtered
  coverage when a later push does not retrigger it, so it
  was not changed in this pass.


| Phase | Status | Notes |
|---|---|---|
| Spec & blueprint | Done | BLUEPRINT.md, FEATURES.md |
| GitHub repo | Done | github.com/crabbyfiles/crabbyfiles (public, MIT) |
| 1 Foundation + Platform | Done (Linux); Windows/Wayland unverified | X11 + Win32 + native Wayland; crypto/TLS/i18n in foundation |
| 2 Render + Text | Done (core) | CPU painter + damage present; PNG/JPEG/GIF/WebP/PDF; shaping/bidi/fallback/variable fonts |
| 3 UI Engine | Done (VM) | widgets/theme/focus/menus/tabs/dialogs/a11y tree; 4 views, settings, wizard |
| 4 Explorer Core | Done (VM) | ops queue/undo/batch rename/duplicates/sync/tags/shelf/terminal/properties |
| 5 Native Integration | Partial | XDND drag-out, INCR/primary clipboard, shell menus/default handler; IME + HiDPI landed (slice 6, X11/Wayland-mock verified, Windows/macOS code-only); Windows runtime untested |
| 6 Search/Preview/Archives/Network/Nearby | Mostly done | index+content search, archives as folders, SMB/WebDAV/FTP/SFTP/HTTPS, encrypted nearby + QR/trust; OCR feasibility researched (docs/OCR_FEASIBILITY.md, deferred post-1.0), NFS pending |
| 7 GPU/A11y/i18n/Plugins | Partial | Vulkan quad compositing of the full UI (slice 2), AT-SPI runtime, 7-lang i18n+RTL, WASM plugins; real-GPU/Windows/Wayland-present + UIA/Orca verification pending |
| 8 Release | In progress | packaging, signed updates, crash/session, fuzzing, perf pass, v0.1.3 pre-release; real-hardware validation + code signing pending (research done, purchase not approved) |

## Archive ZIP edge-filename round trips (2026-12-24)

- [#1041](https://github.com/crabbyfiles/crabbyfiles/issues/1041): integration
  tests create ZIPs in memory at all four compression levels, open and
  read exact names and contents, and compare extracted files with the
  original input. The fixtures include multibyte names, repeated spaces,
  a 240-byte basename, implicit and explicit directories, and an empty
  file. The stored and deflated fixtures also check every incomplete prefix.
  This covers Crabby's own ZIP path, not third-party interoperability.

## Archive bzip2/7z outbound interoperability (2026-12-24)

- Closed the remaining verification gap in [#825](https://github.com/crabbyfiles/crabbyfiles/issues/825):
  7-Zip 25.01 (Linux x64) independently tested and extracted the
  Copy and actual LZMA:21 7z fixtures. Python 3.12.16 `tarfile`/`bz2`
  extracted both tar.bz2 levels and the single raw bz2 stream. Each
  archive tree exactly matched all three files and three directories
  (including the empty directory and Unicode name); the 1 MiB seeded
  binary and 256 KiB repeated binary matched byte-for-byte. Two fresh
  emissions yielded identical archive bytes. The emitter refuses
  existing destinations (including symlinks) rather than deleting them.
  This is unencrypted outbound fixture evidence, not a change to the
  writers or extraction policy. RAR, ar, cpio and ISO remain read-only;
  other unoffered writer formats are not simulated.

## Paint fractional-scale screenshots (2026-12-24)

- Captured the demo artwork in Light, Dark and Glass at 125% and 150%
  on Linux/X11 from `b1d8dbc7`. All six frames have distinct SHA-256
  hashes, with no observed clipped or overlapping UI text in this
  default-window view. Physical hardware and other views are untested.
  [#777](https://github.com/crabbyfiles/crabbyfiles/issues/777)

## Mail sidebar overlap fix (2026-12-24)

- Fixed #991: adaptive sidebar metrics (roomy/compact/minimum),
  reserved summary band, tool stack anchored below the last
  folder row; folder rows window around the selection when
  they cannot all fit. Geometry regression tests cover the
  default 1240x780 size at 100%/125%/150% in all themes plus
  shorter/taller windows; headless Light/Dark/Glass renders
  inspected. Native X11 125%/150% re-capture still owed.
  [#991](https://github.com/crabbyfiles/crabbyfiles/issues/991)

## Mail fractional-scale screenshots (2026-12-24)

- Captured the demo inbox in Light, Dark and Glass at 125% and 150%
  on Linux/X11 from `45c79b50`. All six frames have distinct SHA-256
  hashes. Each shows folder rows overlapping sidebar tools and the
  rules/outbox summary crossing the bottom controls.
  [#855](https://github.com/crabbyfiles/crabbyfiles/issues/855)

## Clock solar-time verification (2026-12-23)

- Added 34 offline NOAA-derived reference cases. All cases meet the
  two-minute target after correcting the seasonal solar terms and
  refining the crossing times. The four polar cases report solar
  noon with no sunrise or sunset.
  [#850](https://github.com/crabbyfiles/crabbyfiles/issues/850)

## Paint flood-fill geometry verification (2026-12-23)

- Canvas tests verify four-way connectivity, inclusive per-channel
  tolerance relative to the seed, and exact changed-pixel counts for
  enclosed, boundary-seeded, edge-to-edge, and single-pixel fills.
  [#916](https://github.com/crabbyfiles/crabbyfiles/issues/916)

## Arabic and German screenshot QA (2026-12-24)

- Reviewed 12 headless captures covering Files and Settings → About in
  Arabic and German across Light, Dark, and Glass. The dated set is in
  the [screenshot gallery](../screenshots/README.md#i18n-qa-2026-12-24-ar-main-lightpng).
- Five German strings now fit their existing controls. The Arabic About
  tagline now names Mac once.
- In Arabic Files, the tab close icon overlaps the folder title. The
  empty Tags hint is painted on the left while its heading and sidebar
  are on the right. Both layout defects need follow-up.
  [#775](https://github.com/crabbyfiles/crabbyfiles/issues/775)

## Pending / blocked (2026-12-15)
- **fixed2 Windows retest** — CI now proves double-click open
  (WM_LBUTTONDBLCLK sequence), single-instance forwarding, GUI
  subsystem, window title, and flat ~33 MB working set on a small
  profile (windows-latest). Still needs Roshan's PC: human tab `+`
  click feel, indexer RAM after 5 min on the 2.18M-file profile,
  125% DPI, GPU/Explorer interop.
- **Announcement posts** — launch posts live on Mastodon, Discord
  #announcements, X, Bluesky (2026-12-14). r/rust launch post was
  filter/moderator-removed; do not post/comment/vote as u/crabbyfiles
  while the Reddit ban/appeal is pending, and do not post/like on
  users.rust-lang.org while that account is on hold. Show HN blocked
  by HN's site-wide temporary Show HN restriction (no post created;
  do not bypass — retry when lifted). Product Hunt still staggered
  after signing/Windows proof.
- **Code signing** — SignPath Foundation application declined
  2026-12-14 for insufficient public visibility (stars/community/
  external mentions); Roshan chose grow-first and reapply later
  over paid Azure. SmartScreen warnings remain until signed.
- **Real-hardware tests** — macOS runtime now runs in CI
  (macos-latest arm64: full test suite + GUI smoke, window title,
  single-instance, screenshots); still needs a real Mac for
  Retina/backing scale, Gatekeeper/notarization, Finder interop,
  IME. Nearby share over an actual LAN, real Wayland compositor,
  Orca screen reader also pending.
- **AUR submission** — recipe ready (`packaging/aur/`, bumped to
  0.1.3-1); AUR registration is temporarily closed site-wide (daily
  watch pings Roshan when it reopens), then account + SSH key and a
  real Arch `makepkg -si` + `namcap` run before first push.
  Procedure: `docs/PACKAGING.md`.

## Log
- 2026-12-23: **Backup exclude-pattern glob verification (#917).** Added
  offline fixtures and a seeded reference matcher for single-pattern
  exclusions. Cases include malformed input and a literal trailing
  backslash. Existing tests cover pattern ordering and re-inclusion.
- 2026-12-23: **Files natural-sort corpus (#918).** Added offline
  ordering-law and seeded-shuffle checks for path completion, plus
  coverage of the directory listing's raw-name tie-break.
- **Browser omnibox classification (#911).** Added a deterministic
  97-case URL/search corpus beside the classifier in
  `crates/crabby-browser/src/url.rs` and corrected the cases that
  misclassified host, port, scheme, and IPv6 input.
- 2026-12-23: **Calculator unit conversion accuracy (#920).** Added
  independent definition checks and round trips across the unit catalog.
  Corrected pressure and rounding errors, enforced absolute zero in the
  input scale, and fixed intermediate overflow between fuel-economy units.
- 2026-12-23: **Calendar ICS line folding verification (#913).** Added
  deterministic tests for the 75-octet limit, emoji and CJK text, escaped
  and empty text values, CRLF space/tab continuations, bare LF, and
  truncated orphan continuations.
  [#913](https://github.com/crabbyfiles/crabbyfiles/issues/913)
- 2026-12-21: **Search reference tests (#822).** Added checks for
  length, mass, temperature, data, time and compound arithmetic.
  No changes to the overlay or providers.
- 2026-12-17: **Search clipboard wiring (issue #13, Remy).**
  `--clipboard-store PATH` loads real Crabby Clipboard history
  into Search (read-only, sensitive entries excluded); no
  canonical default store path yet, opt-in only.
- 2026-12-17: **Terminal selection re-anchors on scrollback
  trim** (issue #13, Remy slice 5): `shift_for_trim` model +
  dropped-lines counter in the shared grid; highlight/copy
  stay on the selected text, partial trim clamps, fully
  trimmed clears. Branch `agent/terminal-selection-trim`,
  chief review/merge pending.
- 2026-12-15: **Glass interior fast paths + creator Batch 1.**
  CPU glass panel: deep-interior pixels skip refraction sqrt/direction
  math (bend is exactly 0 past 12px), rim blend skipped beyond 1.6px
  of the edge, top sheen hoisted per row — bit-identical output,
  pinned by a golden-pixel test. Earlier same day: region-sized
  downsampled backdrop snapshot with reused buffer. Creator Batch 1
  (15 emails) sent; first replies Tool Finder (admin-fee listing,
  exact fee asked, nothing paid) and No Boilerplate (AI-disclosure
  concern — full disclosure replied and now in README/site FAQ, and
  included in future outreach). Batch 2 queued 2026-12-16.
  Repo at 4 stars, 0 open issues; v0.1.3 downloads starting
  (Linux 2 / macOS 1 / Windows 1 at morning check). First real-user
  verification: u/zelenin confirmed v0.1.3 fixes Arch blank text.
- 2026-12-15: **Docs audit.** Retired stale claims across README/
  docs: v0.1.3 everywhere current, zero-dependency wording only as
  retired/history (ADR 0001 superseded, blueprint/OCR aligned to
  ADR 0002), Rutonzu PR #8 credited as merged (CONTRIBUTORS,
  README, CHANGELOG), Windows terminal PowerShell default and
  glass opaque overlay panels documented (README, user guide,
  changelog), installer silent-install switches documented,
  ARCHITECTURE/SHELL_INTEGRATION status refreshed (Windows real
  hardware, macOS CI). Relative-link check: 0 broken.
- 2026-12-15: **Crabby Image Viewer (standalone, own engine).**
  New `crates/crabby-image-viewer` binary on platform/render/text/ui:
  folder gallery (filmstrip + grid, natural sort), cursor-anchored
  wheel zoom, drag pan, double-click fit/100%, rotate, animated GIF,
  EXIF info panel (JPEG/PNG/WebP/TIFF, camera/lens/exposure/GPS),
  slideshow, immersive mode, drag-and-drop, clipboard paste.
  15 unit tests; screenshot QA in docs/CRABBY_IMAGE_VIEWER.md.
  Built isolated on branch task-image-viewer.
- 2026-12-14: **v0.1.2 pre-release** — glass theme, audited
  pure-Rust crypto migration, and AUR packaging (recipe bumped to
  0.1.2-1, still not submitted) shipped; 620 tests. Builds remain
  unsigned (SmartScreen/Gatekeeper will warn).
- 2026-12-14: **AUR packaging (ROADMAP Phase 3 step 1).**
  `packaging/aur/PKGBUILD` + `.SRCINFO` for `crabbyfiles` 0.1.1-1
  (x86_64, MIT): source is the tagged GitHub release via
  `git+https://github.com/crabbyfiles/crabbyfiles.git#tag=v0.1.1`
  (`sha256sums=SKIP`, VCS source), `prepare()` runs
  `cargo fetch --locked`, `build()` `cargo build --release
  --locked --offline`, `check()` `cargo test --locked --offline`;
  depends `libx11` + `hicolor-icon-theme` only (Vulkan loader and
  DejaVu/Noto/CJK fonts are optdepends), `package()` installs
  binary, desktop entry, scalable + 16–512 hicolor icons, and the
  MIT license. pkgdesc claims only "pure Rust with its own UI
  engine" — true of the v0.1.1 tag, which predates the audited
  crypto migration; bump pkgver at the next tag. No `makepkg` in
  the dev VM, so the recipe was validated by simulating the
  makepkg functions in a clean `git archive HEAD` tree:
  prepare/build/package all green (release build 2m25s, binary
  5,231,592 bytes, `--version` prints `crabbyfiles 0.1.1`, ldd
  shows only libX11 beyond libc/libm), `check()` 620 tests passed
  / 2 ignored, and `.SRCINFO` verified field-for-field against the
  PKGBUILD by script. NOT yet submitted: no AUR account/SSH key
  exists (human step, not created); real Arch `makepkg -si` +
  `namcap` still owed. Install/submission/update docs:
  `docs/PACKAGING.md`; README packaging section updated.
- 2026-12-14: **Crypto migration slice 1 (ADR 0002 step 1).**
  SHA-256/384/512 + HMAC + HKDF (`sha2 =0.11.3`, `hmac =0.13.0`,
  `hkdf =0.13.0`), AES-GCM 128/192/256 (`aes-gcm =0.11.1`),
  ChaCha20-Poly1305 (`chacha20poly1305 =0.11.0`), X25519
  (`x25519-dalek =3.0.0`), Ed25519 sign/verify-strict
  (`ed25519-dalek =3.0.0`) — exact-pinned, minimal features (no
  `getrandom`), default-on behind the unchanged `foundation`
  APIs; callers (TLS, nearby, SFTP, SMB, updates) untouched. Own
  implementations kept labeled reference/fallback
  (`crypto::reference`, `aes::reference`, `verify::*_reference`)
  with dual-run tests vs crates + RFC/FIPS/NIST vectors for every
  migrated primitive; duplicate core SHA-256 removed (delegates
  to foundation). Skipped this slice: P-256, RSA verify,
  AES block/CMAC/CCM (still ours, SMB production), TLS (step 2
  rustls). CI zero-dependency check replaced same-commit by
  named-crate allowlist (42 external crates incl. transitive) +
  `cargo audit --deny warnings`; no `links`/native build deps in
  tree (`libc` only target-specific via `cpufeatures`).
  README/docs claims updated: no longer zero dependencies —
  "pure Rust, own UI engine, audited pure-Rust crypto — no C, no
  frameworks." 620 workspace tests green (2 ignored); Linux
  release binary 5,000,064 → 5,231,608 bytes (+231,544, VM).
- 2026-12-14: **CFF outlines (Type 2 charstrings).** New
  `crates/text/src/cff.rs`: CFF table + DICT/INDEX parsing, CID
  FDArray/FDSelect, local/global subrs, full Type 2 path/hint-mask/
  flex/arithmetic operators, cubic flattening into the quadratic
  outline model. `OTTO` fonts and CID-keyed faces now load, so
  Linux Noto Sans/Serif CJK `.ttc` renders CJK filenames instead of
  blank (the app already listed that path as a fallback candidate;
  it previously never loaded). Verified against real fonts:
  NotoSansCJK-Regular.ttc (all faces load, 中/文/あ/한 outlines +
  raster coverage, ASCII-rendered glyphs checked visually) and
  name-keyed URW NimbusSans-Regular.otf. Limits: CFF2 variable
  unsupported, deprecated `seac` accents not composed, hinting
  parsed not applied. 608 workspace tests green. Same day:
  SignPath declined (visibility), r/rust launch post live, Show HN
  blocked site-wide; repo topics + homepage + Discussions enabled.
- 2026-12-14: **Windows + macOS CI testing.** Full workspace test
  suite now runs on windows-latest and macos-latest (arm64) plus
  GUI smoke jobs (`.github/scripts/windows-smoke.ps1`,
  `macos-smoke.sh`): launch in isolated profile, window title,
  RAM at 30/60 s, single-instance forwarding, screenshot artifacts.
  Windows additionally hard-asserts GUI subsystem and synthetic
  double-click folder open via the exact WM_LBUTTONDBLCLK message
  sequence; tab `+` click is screenshot-diff evidence only.
  Measured: Windows working set 32.8 MB flat (private 14.6 MB),
  macOS RSS ~96 MB flat. Bugs caught by first real runs and fixed:
  git-badge test verbatim-path prefix (Windows), preview-handler
  test fake HWND, single-instance test socket-fallback collision
  (macOS), **macOS crash on first frame** (NSImageRep draw
  selector), **macOS blank text** (no system font paths loaded).
  CI proves: tests, launch/title/RAM/single-instance/double-click
  on clean runner profiles. Still human/hardware: Roshan PC
  indexer RAM on 2.18M-file profile + DPI/GPU/Explorer interop;
  real Mac Retina/Gatekeeper/Finder/IME.
- 2026-12-14: **Launch-ops batch.** (a) Discord blueprint docs:
  `docs/DISCORD.md` is the source of truth for the official server
  (8 channels: #welcome/#announcements/#general/#support/#bug-reports/
  #feature-requests/#showcase/#dev-log, verbatim topics, permissions/
  slowmode, pinned texts, templates) so server and docs never drift.
  (b) Inbound email wired: polling cron checks hello@crabbyfiles.com
  (Resend) so inbound mail is no longer a manual check. (c) Demo GIF
  live: 18-second tour (views, tabs, search, nearby sharing, settings,
  dark mode) at `docs/demo.gif` (+ `docs/demo.mp4`), embedded at the
  top of the README. (d) Brand rollout complete: crab avatar/headers
  across X, Reddit, Discord, YouTube, Instagram, Bluesky, Mastodon;
  crabbyfiles.com re-themed to brand with social row + Discord CTA in
  production; 17-file brand kit in `brand/`. Remaining manual bits:
  GitHub avatar/social preview, Instagram bio link.
- 2026-12-14: **Code-signing research.** Recommendation: **Azure
  Artifact Signing (formerly Trusted Signing), $9.99/month** — the
  cheapest credible route for a US/CA individual developer; Microsoft-
  managed certificates, SmartScreen reputation builds from a verified
  identity, integrates with CI signing. Free alternative: **SignPath**
  (free for qualifying open-source projects; application/approval
  required, signing policy constraints, reputation accrues to the
  SignPath identity). Traditional OV/EV certs ($200–400+/yr, EV now
  buys little SmartScreen advantage) not recommended. **Purchase not
  approved by Roshan** — no signing until he decides; unsigned
  downloads keep the SmartScreen warning meanwhile.
- 2026-12-14: **OCR feasibility researched** (`docs/OCR_FEASIBILITY.md`).
  Tesseract bundling/shell-out and cloud OCR rejected (no-deps rule,
  privacy); OS-native OCR (Windows.Media.Ocr, macOS Vision) is
  high-quality but strands Linux; own neural OCR is a multi-week
  project with 5–15 MB of weights. Recommendation: defer past 1.0,
  then build our own classical std-only engine (binarize/deskew/
  segment/template-classify) scoped to `content:` search over
  screenshots and clean scans, Latin first, behind the existing
  index pipeline; neural recognizer only if real use demands it.
- 2026-12-14: **CJK `.ttc` font unpacking.** Text engine parses
  `ttcf` collections (`Font::load` = first loadable face,
  `load_face`/`load_faces`/`face_count` explicit; faces share one
  `Arc` copy of the bytes, shared tables resolve via absolute
  offsets). Fallback DB registers each glyf face separately
  (`FontFace.index`, `add_file` now returns faces added, scan picks
  up `.ttc`/`.otc`); app fallback candidates add Windows/macOS CJK
  collections (msyh/msjh/YuGothM/msgothic/mingliu/simsun `.ttc`,
  PingFang, AppleSDGothicNeo) with matching preferences. Honest
  limit: CFF faces still skipped — Linux NotoSansCJK `.ttc` is CFF,
  so Linux CJK still needs a glyf TTF until CFF outlines land;
  Windows/macOS CJK collections are glyf. 598 workspace tests
  green (+6: synthetic collections incl. shared-directory and
  leading-CFF faces, malformed headers, real Noto CJK collection
  skipped cleanly, fallback registration/scan).
- 2026-12-13: **Community/marketing interconnect.** Official platform accounts live and cross-linked (website, X, Reddit, Discord, YouTube, Bluesky, Mastodon, Instagram, Product Hunt, Hacker News, hello@crabbyfiles.com); README Community section + Discord badge, `docs/COMMUNITY.md` directory/support, `docs/MARKETING.md` voice/cadence/guardrails/approved claims. Announcement posts still staggered (soft -> r/rust -> Show HN -> Product Hunt).
- 2026-12-13: **Slice 6 — IME + HiDPI polish.** Logical-pixel UI
  everywhere; backends report `scale_factor()`, emit events in
  logical pixels, take device-pixel framebuffers. Painter applies
  the scale transform internally (CPU + GPU scene), glyphs
  rasterize at device size (crisp text, no upscale). New
  `foundation::ScaleFactor` (DPI/percent/Wayland-120ths math,
  edge-snapped rects, `CRABBY_SCALE` override) and
  `platform::ime` (Composition/Candidates, dead-key compose tables,
  text-input-v3 double-buffer state, CANDIDATELIST + Xft.dpi
  parsers, UTF-16 offset conversion). **X11:** XIM with preedit
  callbacks (position/area/nothing fallbacks), spot location,
  focus commit-on-loss, XComposeStatus + built-in dead-key compose
  fallback; scale from `Xft.dpi` (live `RESOURCE_MANAGER` watch),
  GDK/QT env. **Wayland:** `zwp_text_input_v3` (preedit/commit/
  delete-surrounding, cursor rect), `wp_fractional_scale_v1` +
  viewporter destination, integer buffer-scale fallback.
  **Windows:** Per-Monitor-V2 DPI (dynamic load, `WM_DPICHANGED`),
  IMM32 composition/candidates (TSF via CUAS bridge), app-drawn
  candidate popup. **macOS:** `NSTextInputClient` marked text +
  `doCommandBySelector`, backing-scale 1:1 device-pixel rendering.
  App: composition underlined in every text field with selected-
  clause highlight, candidate popup (numbered, click commits),
  Escape cancels composition, delete-surrounding honored.
  **Verified:** 558 tests green (+24: scale math, composition/
  compose/candidate state, painter transform, delete-surrounding,
  Xvfb Xft.dpi+dead-key integration, mock-compositor fractional
  scale + text-input-v3 wire test); windows-gnu + both Apple
  targets check clean; Windows exe links (IMM32 imported).
  Screenshot `docs/screenshot-slice6.png` at 150% (1770x1140).
  **Code-only / untested:** real IM servers (ibus/fcitx), real
  Wayland compositor, Windows IMM/DPI runtime, macOS marked text
  and Retina; Wayland surrounding text sent empty.
- **German catalog review (#856, part of #5).** Reviewed 1,725 German
  strings and plural forms and revised 677 entries for idiomatic wording,
  consistent terminology, and clearer messages. A native German speaker
  spot-checked randomly selected entries.
- 2026-12-13: **Slice 5 — deeper i18n dialogs.** New catalog module
  `crates/app/src/i18n_dialogs.rs` (829 keys, all 7 languages
  en/es/fr/de/ru/ja/ar; total catalog 965 keys with the existing
  main-chrome table) covering: settings detail rows + About,
  properties (all tabs, permissions, hashes), batch rename,
  duplicates, treemap, nearby share + incoming transfer + pairing
  QR, network connect + host-key prompt + remote errors, speed
  test, archive browsing/extract/compress, tags/rating, shelf,
  paste-as-file, compare/sync, auto-organize, migration wizard
  (incl. path-equivalents table and mapping notes), pinned
  sidebar, file-operations/conflict dialog, update + crash-restore
  dialogs, command-palette labels, plus leftovers in main
  menus/statuses, views/terminal, accessibility labels, plugins,
  GPU status, and the shell CLI (`--help`/`--shell-status`/errors;
  locale now initializes before CLI handling). Core opqueue/undo
  descriptions are localized in the app layer. Fixed a duplicate
  `settings.system` catalog key (tab label vs theme/language
  "System" segment, now `common.system_pref`) and raw catalog keys
  leaking via `PROP_TABS`/`WIZARD_STEPS` in a11y. **RTL:** settings
  dialog now mirrors for Arabic (sidebar right, labels right,
  controls left, mirrored toggles/segments/font stepper/language
  chevron), as do confirm-delete buttons; verified by a pure
  layout test (`settings_layout_mirrors_for_rtl`) and screenshot.
  Tests: catalog completeness now spans both tables (no duplicate
  keys, all 7 cells non-empty, identical `{placeholder}` sets per
  row, >75% of rows differ from English per language) plus dialog
  spot checks. 534 workspace tests green (was 532; +2 app),
  `cargo fmt` clean, windows-gnu and aarch64-apple-darwin
  all-targets checks pass; clippy component not installed.
  Screenshot `docs/screenshot-slice5.png` (Arabic settings RTL +
  Japanese properties, Xvfb; note the VM lacked a Japanese TTF —
  only CJK `.ttc`, which the text engine cannot unpack yet — so a
  JP face extracted from the system TTC was placed at the expected
  `NotoSansJP-Regular.ttf` path for the shot; on systems without a
  JP/KR/SC TTF, CJK text currently renders blank). Coverage:
  ~99% of app-layer user-visible strings (audit of remaining
  hardcoded literals found only created filenames
  `Clipboard Image.*`/`Clipboard.txt`, proper nouns, shortcuts,
  protocol names, paths, debug logs); ~92–95% including
  core/platform strings that surface in the UI and remain English:
  core/OS error messages interpolated as `{error}`, speed-test
  progress detail lines and the copied `to_text()` methodology
  report, core preview metadata lines, platform shell-status
  detail, and plugin-provided labels/messages. Organize rule
  destination folders (`Pictures/{year}`, `Music`, …) intentionally
  keep their English filesystem names; only labels translate.
  Translations are author-written, not native-speaker reviewed.
  Not committed/pushed per instructions.
- 2026-12-13: **Slice 4 — SMB signing + SMB 3.x encryption.**
  Foundation gained AES-CMAC (RFC 4493) and AES-CCM (RFC 3610) in
  `crates/foundation/src/aes.rs` (vectors cross-checked with
  OpenSSL EVP/CLI). Core SMB (`crates/core/src/smb.rs`) now signs
  and verifies every post-auth message when the server enables or
  requires signing (or `SmbOptions::require_signing` is set, which
  fails the connection if the server does not enable it):
  HMAC-SHA256 on 2.0.2/2.1 (session key directly), AES-128-CMAC
  on 3.0/3.0.2 and by default 3.1.1, negotiated AES-GMAC /
  HMAC-SHA256 on 3.1.1 (signing-context IDs corrected:
  HMAC=0x0000, CMAC=0x0001, GMAC=0x0002). Keys come from the
  SP 800-108 counter-mode KDF over the NTLM exported session key
  (3.0.x fixed labels/contexts incl. `ServerIn `/`ServerOut`;
  3.1.1 labels with the SHA-512 preauth-integrity hash — chained
  over negotiate + session-setup legs except the final response —
  as context). Microsoft's published 3.1.1 preauth test vectors
  verify the hash chain and signing-key derivation exactly. The
  final session-setup response must be signed (non-guest) and the
  3.1.1 tree connect is signed/encrypted, proving the preauth
  hash matched; guest/null sessions proceed unsigned only when
  signing is neither server- nor client-required. Encryption:
  AES-128-CCM (3.0/3.0.2, 3.1.1 option) and AES-128-GCM (3.1.1)
  transform header (AAD = header bytes 20..52), per-direction KDF
  keys, applied on session flag, share flag, or
  `require_encryption`; plaintext responses where encryption is
  in force and any signature/AEAD tampering are integrity errors.
  NTLMSSP MIC is now computed/sent (MsvAvFlags bit + HMAC-MD5 over
  negotiate‖challenge‖authenticate), and SMB randomness uses the
  OS RNG on all platforms (BCryptGenRandom on Windows; previously
  a weak time-seeded fallback off Linux). App: Settings → System
  "SMB signing" / "SMB encryption" require toggles (persisted
  `network.smb_require_signing` / `network.smb_require_encryption`,
  screenshot `docs/screenshot-slice4.png`), status line shows
  dialect + signed/encrypted state. Verified against a
  signing/encryption-aware mock server (preauth chain, MIC and
  client-signature verification, request decryption server-side):
  3.0.2 CMAC, 3.1.1 signing-required, HMAC/GMAC/no-context
  algorithm selection, session GCM + share CCM + client-required
  encryption E2E, five tamper-rejection cases, guest/require
  policy. 532 workspace tests green (was 519; +2 foundation,
  +10 core SMB, +1 app), `cargo fmt` clean, windows-gnu
  all-targets check passes; clippy component not installed.
  Limits: no real Samba/Windows server in the VM (no smbd/
  smbclient installed), so interop is mock + published vectors
  only; no AES-256 ciphers (NTLM session key is 128-bit), no
  Kerberos, multichannel/binding/reauth, compression, or
  FSCTL_VALIDATE_NEGOTIATE_INFO downgrade check for ≤3.0.2.
  Not committed/pushed per instructions.
- 2026-12-13: **Slice 3 — SFTP client with own SSH transport.**
  `crates/core/src/sftp.rs` (~3,100 lines incl. tests): SSH-2 binary
  packet protocol, `curve25519-sha256` kex (existing X25519),
  host-key signature verification for ssh-ed25519 /
  ecdsa-sha2-nistp256 / rsa-sha2-256 / rsa-sha2-512 (existing
  verify code), `aes128-gcm@openssh.com` AEAD (packet-length as
  AAD, invocation-counter nonce; encrypted part padded to the
  16-byte block — OpenSSH rejects 8-byte padding there), password +
  keyboard-interactive (PAM prompt) + ssh-ed25519 publickey auth
  (unencrypted OpenSSH/PKCS#8 key parsing), one session channel
  with window management, SFTP v3 opendir/readdir, open/read/write
  (16-deep pipelining, 32 KiB chunks), lstat + symlink-following
  stat (v3 has no plain STAT; type 16 is OpenSSH realpath),
  mkdir/rmdir/remove/rename (posix-rename + expand-path/realpath
  extensions when advertised), readlink/symlink/set-permissions.
  App: SFTP chip in the connect dialog, `sftp://`/`ssh://` URLs
  (absolute path, `/~/` home-relative, empty = home), password
  session-only (blank password falls back to `~/.ssh/id_ed25519`),
  host-key TOFU prompt with fingerprint, stored in config-dir
  `known_hosts` (0600, OpenSSH format; `~/.ssh/known_hosts` also
  consulted read-only, stored key type preferred in negotiation),
  changed-key warning with explicit replace. Interop verified
  against a real OpenSSH 9.6 sshd (package extracted in the VM, not
  installed; probe in `crates/core/examples/sftp_probe.rs`):
  password, publickey, and keyboard-interactive/PAM auth;
  ed25519/ecdsa/rsa-sha2-256/rsa-sha2-512 host keys (fingerprints
  matched `ssh-keygen -lf`); list/write/stat/read 300 KB,
  mkdir/rename-overwrite/remove/rmdir, missing-file status.
  UI verified under Xvfb against that sshd: dialog → TOFU prompt
  → trust → remote listing, key stored, saved connection contains
  no password (`docs/screenshot-slice3.png`,
  `docs/screenshot-slice3-tofu.png`). 519 workspace tests green
  (was 505; 13 new core incl. mock SSH/SFTP server E2E, 1 new app),
  `cargo fmt` clean, windows-gnu all-targets check passes.
  Limits: no rekeying (server-initiated rekey is a clean error;
  OpenSSH does not rekey by default), curve25519 + AES-128-GCM
  only (no chacha20-poly1305@openssh.com / other kex), no
  certificates/agent/encrypted private keys (no bcrypt KDF), no
  ssh-rsa (SHA-1), one channel per connection, whole-file
  transfers buffered in memory, synchronous UI-thread operations
  like the other network protocols. Not committed/pushed per
  instructions.
- 2026-12-13: **Slice 2 — GPU quad compositing.** The app no longer
  CPU-composites when GPU acceleration is on: draw code paints
  through a dual-mode `Painter` (CPU rasterizer or scene recorder,
  `crates/render/src/scene.rs`), and the Vulkan presenter draws the
  recorded scene as quads — SDF rounded rects/borders/capsule
  lines/circles/gradients/shadows (fragment shader gained
  border-ring + shadow modes, assembly in
  `crates/render/src/shaders/quad.frag.spvasm`), glyph-atlas quads
  for all text (per-frame dedup packing), image-atlas quads for
  thumbnails/previews and for filled polygons (folder/page icons:
  each unique shape CPU-rasterized once into an atlas tile, 28
  tiles for a 15-item list view, not per row). Clips are scissored
  quad batches in painter's order; legacy clip semantics preserved
  (shapes clipped, glyph/image blits not). CPU fallback replays
  the identical scene pixel-exactly (unit-tested vs direct CPU
  painting); atlas overflow (image wider than the 2048px atlas)
  redraws that frame on CPU. Atlas uploads are content-hash
  skipped when unchanged; identical scenes skip present. CPU
  gradient painter unified to true SDF corners to match GPU.
  Verified Xvfb/lavapipe: 986-quad list scene (181 SDF / 758
  glyph / 47 image, 33 batches), first upload 262,144 B then 0 B
  on hover frames (was 3.59 MB/frame full-frame upload), GPU vs
  CPU screenshot max channel diff 2 / RMSE 0.066, scene recording
  1.21 ms vs 4.41 ms CPU raster (present 8.24 ms on software
  Vulkan vs 0.32 ms CPU damage present — lavapipe is slower
  end-to-end; real-GPU numbers unmeasured). Gallery/menu/settings
  surfaces screenshot-verified on the GPU path;
  `docs/screenshot-slice2.png`, details in PERFORMANCE.md.
  505 workspace tests green (was 500), `cargo fmt` clean,
  windows-gnu check passes. Not committed/pushed per instructions.
- 2026-12-13: **Slice 1 — speed test, grouped menus, hover animation.**
  (a) Built-in speed test (palette, background-menu Tools group,
  `CRABBY_SPEEDTEST=run` hook): synthetic 100,000-entry folder open
  (enumerate+metadata+sort, median of 3), name search over those
  entries (median of 21), and 5,000 × 4 KiB small-file copy across
  50 folders through the real parallel copy queue, verified after
  timing. Fixtures live in a temp folder, setup is timed separately
  and excluded, cleanup runs on cancel/error, and the dialog +
  copyable report state the warm-cache / same-volume / no-fsync /
  not-cross-machine methodology. Engine in `crates/core/src/speedtest.rs`,
  dialog in `crates/app/src/speedtest.rs`.
  (b) Context menus regrouped with headers (Clipboard / Organize /
  Share & tools, Create / Tools / View, archive Extract/Archive),
  per-item stroked icons, checked badges, danger styling for Trash,
  separator/header normalization, and scrolling with wheel +
  PageUp/PageDown + chevrons when taller than the window
  (`crates/ui/src/menu.rs`).
  (c) Hover animations: eased 120 ms-in / 180 ms-out fades
  (`HoverFade`/`HoverMap` in `crates/ui/src/animation.rs`) on list/
  grid/column/dual-pane rows, sidebar, tabs, nav/top buttons,
  breadcrumbs, settings segments, and menu highlight cross-fade;
  main loop ticks at ~60 fps only while animating. Reduce motion
  setting (Settings → Behavior, persisted
  `behavior.reduce_motion`, defaults from GNOME
  `enable-animations` / `CRABBY_REDUCE_MOTION`, palette toggle)
  snaps everything instantly.
  500 workspace tests green (was 488), `cargo fmt` clean,
  screenshot `docs/screenshot-slice1.png` (speed-test results +
  grouped entry menu, Xvfb VM). Screenshot run used
  `CRABBY_SPEEDTEST_ENTRIES=80000` on btrfs (folder open 449.9 ms
  median, search 10.8 ms, copy 654.5 ms / 7,640 files/s): this VM
  caps per-process file creations (~65k on tmpfs, ~100k on btrfs,
  EPERM beyond), so the full 100k fixture (110k creations incl.
  copy source+destination) cannot complete in-process here; the
  shipped default remains 100,000 and the dialog shows the actual
  fixture size. Windows-gnu check passes; clippy not installed.
  Not committed/pushed per instructions.
- 2026-12-13: **Renamed Unify Explorer → CrabbyFiles** (crabbyfiles.com
  registered by Roshan). Binary `crabbyfiles`, crab icon, config/data
  dirs + shell integration + nearby service + plugin ABI + `CRABBY_*`
  env hooks renamed with migration shims. 488 tests green, release
  build + windows-gnu check pass, screenshot
  `docs/screenshot-crabbyfiles.png`.
- 2026-12-13: Project founded. Spec, feature catalogue, plan, tracker written.
  Monorepo scaffolded. Phase 1–4 crate work started in parallel.
- 2026-12-13: All crates built std-only; 84 workspace tests green. App shell window renders sample folder (screenshot verified), 413 KiB binary, ~11 MiB RSS idle in VM — inside budgets.

- 2026-12-13: ZIP archive (own inflate/deflate/CRC32, zip-slip safe, Python zipfile interop verified) + nearby-sharing protocol (mDNS discovery, PIN pairing, TCP transfer with SHA-256 verify, localhost E2E tested). UI: context menus, tabs, dialogs, animation, accessibility tree. Platform: X11 clipboard + XDND drag-and-drop + cursor shapes. 111 workspace tests green.

- 2026-12-13: App integration landed: context menus, live search, address editing, multi-select, copy/cut/paste, trash, F2 rename, grid view, sortable headers, history, tabs (Xvfb+xdotool verified, real FS effects). Image codecs PNG/BMP/PPM+thumbnails, crypto X25519/ChaCha20-Poly1305/HKDF (RFC vectors), TOML-subset config. 126 workspace tests green, 588 KiB binary.

- 2026-12-13: Windows Win32 backend (workspace checks against windows-gnu target), Wayland wire codec. Preview/metadata (EXIF/ID3/FLAC/PDF/text/hex), freedesktop trash, inotify watcher, text shaping (GSUB ligatures, GPOS/kern), bidi, line breaking. 163 workspace tests green.

- 2026-12-13: App: preview pane, quick look, dark mode persisted, dual pane, breadcrumbs, command palette, batch rename dialog, duplicates view, treemap, nearby dialog. Net FTP/WebDAV/HTTP, i18n, plugin API. 185 tests green. Local only per Roshan email; zip + push at completion.

- 2026-12-13: TLS 1.3 core (RFC 8448 vectors) + X.509 parser/hostname verify (chain/signature verify pending). Library: tags/ratings/comments, collections, session, recents/favorites, folder compare/sync, auto-organize. Parser fuzzing no panics. 207 tests green. Local only.

- 2026-12-13: Signature verification RSA PKCS1/PSS, ECDSA P-256, Ed25519, SHA-512 (OpenSSL fixtures), cert signature verify. Packaging Linux/Windows, icon, user guide, architecture, release checklist, changelog. 214 tests green. Local only.

- 2026-12-13: Native Wayland client (registry/xdg/shm/input, mock-compositor E2E; real compositor untested in VM) + Vulkan GPU exploration (lavapipe clear+readback verified, CPU fallback). 224 tests green.

- 2026-12-13 (offline): SMB2 client + NTLMv2 (MS-NLMP vector, mock E2E), D-Bus codec (real dbus-daemon verified) + AT-SPI mapping, Wayland event/opcode fixes, JPEG baseline+progressive decoder. Local only.

- 2026-12-13 (offline): GIF + lossless WebP decoders; app a11y tree + Tab focus traversal + focus ring; nearby mDNS browsing + receiver mode with PIN accept (UDP blocked in VM, unit-tested). Local only.

- 2026-12-13 (offline): TLS1.3 socket driver + chain verification + HTTPS in net (openssl s_server E2E); TAR/gzip full + 7z reader (stored/deflate/delta; LZMA pending). Local only.

- 2026-12-13 (offline): LZMA/LZMA2 decoder + xz container; default .7z works. Nearby sharing v2 Noise XXpsk0 encrypted, persistent identity. Local only.

- 2026-12-13 (offline): TLS all suites/groups + HRR (AES-GCM, P-256); persistent search index + global search Ctrl+Shift+F. Local only.

- 2026-12-13 (offline): AT-SPI runtime server + D-Bus client; Vulkan SDF/glyph pipeline matching CPU painter (diff<=1). Local only.

- 2026-12-13 (offline): bzip2 + zstd decoders; column/gallery views; embedded PTY terminal. Local only.

- 2026-12-13 (offline): settings window, accents/density/font, portable mode; font fallback, variable fonts, Arabic/Indic shaping. Local only.

- 2026-12-13 (offline): trusted devices TOFU, QR pairing, transfer progress/pause; network browsing SMB/WebDAV/FTP/HTTP in app. Local only.

- 2026-12-13 (offline): tags/labels/ratings UI, Git badges, drag shelf, paste-as-file; ops queue with progress/conflicts/verified copy/undo. Local only.

- 2026-12-13 (offline): XDND drag source + INCR + Wayland data-device; content search + saved searches/collections. Local only.

- 2026-12-13 (offline): archive browsing/compress/extract in app; full Properties dialog. Local only.

- 2026-12-13 (offline): i18n 7 languages + RTL mirroring; signed updates, crash handler, session restore. Local only.

- 2026-12-13 (offline): shell integration — argv paths/--select/--register-shell CLI; Linux .desktop actions + mimeapps default + Nautilus/Dolphin/Nemo menus; Windows HKCU context menus/default handler/thumbnail-preview registration (COM skeleton, DLL not shipped), known folders, Recycle Bin via SHFileOperation; Settings → System toggles. Windows runtime untested. Local only.

- 2026-12-13 (offline): WASM plugin runtime + host ABI; shell integration Linux/Windows registry plan. Local only.

- 2026-12-13 (offline): migration wizard (Nautilus/Dolphin/.reg import, path equivalents, appearance, default manager) + PINNED sidebar; compare/sync UI; auto-organize UI. Local only.

- 2026-12-13 (offline): PDF renderer; migration wizard, compare/sync + auto-organize UI. Local only.

- 2026-12-13 (offline): lossy+animated WebP; performance pass (100k startup 554->351ms, RSS 43->36.5MiB). Local only.

- 2026-12-13 (offline): RAR5 stored reader; Android companion skeleton. Local only.

- 2026-12-13 (offline): QA audit — 478 tests green, Windows all-targets check clean after fixing 1 warning (watch.rs test import); clippy not installed in VM (not downloaded, offline). PLAN/README/ARCHITECTURE/TRACKER status refreshed; docs/OVERNIGHT_SUMMARY.md written. Local only, no commit/push.

## Vision: Crabby suite (agreed 2026-12-14)
Phase 1: CrabbyFiles traction (signed builds, real users, Show HN).
Phase 2: Crabby Task Manager on shared engine (trigger: signed + stranger feedback loop).
Phase 3: Terminal + Text Editor + Image Viewer suite, shared settings/theme/search/nearby-share.
Phase 4: Launcher/dock/search shell layer (not shell replacement).

## Long-term roadmap (agreed 2026-12-14)
Full plan: `docs/ROADMAP.md`. Phases 0-5, gates not dates:
0 CrabbyFiles traction (signed + stranger feedback) → 1 Crabby suite
(Task Manager, Terminal/Editor/Viewer, engine extraction) → 2 shell
layer (not replacement) → 3 distro packaging (AUR → Nix → Fedora →
Debian, Flatpak evaluated) then Crabby spin → 4 Redox / Rust-for-Linux
collaboration (respect Redox no-LLM-code rule) → 5 OS horizon (no new
kernel, no "first pure-Rust OS" claim; Redox/COSMIC precedent credited).
Dependency policy v2: `docs/adr/0002-pure-rust-dependencies.md`
supersedes ADR 0001 — pure-Rust audited crates allowed (TLS/crypto
first), no C/frameworks, own engine stays; GPUI collaborated with,
not adopted. Migration step 1 (audited pure-Rust crypto) landed
2026-12-14; CI uses the named-crate allowlist + cargo-audit.
