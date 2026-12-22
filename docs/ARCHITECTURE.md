# Architecture

CrabbyFiles is a complete file explorer, the UI engine it runs on,
and — since the 2026-12-15 scope expansion — the Crabby suite apps,
shell layer, Settings/Control Panel surfaces, and agent-native
semantic API built on that engine: **50 workspace crates**
(51 including the quarantined `tls-rustls`). The ~528k-lines figure
from 2026-12-16 is a historical snapshot, not a current count.
Written entirely in Rust: **pure Rust, own UI engine, audited pure-Rust
crypto — no C, no frameworks.** No UI framework, no windowing
crate, no rendering or text crate; the only third-party crates in
the shipped workspace are the pinned RustCrypto/dalek crypto
primitives behind `foundation`'s internal APIs (11 direct there,
plus `argon2` in `crabby-security` — 12 direct, 62 external crates
with transitive deps in `Cargo.lock`). Everything else is Rust
`std` plus OS APIs and protocols (Win32/COM on Windows;
X11/Wayland, D-Bus, POSIX on Linux). The quarantined
`crates/tls-rustls` rustls prototype and `research/kernel` are
excluded from the workspace and are not part of the shipped
product. See `docs/adr/0002-pure-rust-dependencies.md`
(supersedes ADR 0001) and `docs/DEPENDENCY_AUDIT.md`.

## Crate map

50 workspace crates (root `Cargo.toml` members), grouped by layer.
Suite/shell crates are standalone binaries on the shared engine
unless noted; per-crate detail lives in each `crates/*/Cargo.toml`
description and the matching `docs/*.md`.

### Engine (shared by explorer, suite, and shell)

| Crate | Role | Depends on |
|---|---|---|
| `crates/foundation` | Geometry, color, config (TOML subset), crypto API (SHA-2/SHA-1-legacy-archive-KDF/HMAC/HKDF, AES-GCM, ChaCha20-Poly1305, X25519, Ed25519, P-256 ECDH, AES block via audited pure-Rust crates; own RSA/ECDSA verify and AES-CMAC/CCM constructions; own reference implementations kept labeled), TLS 1.3 client + X.509 chain verification, i18n | sha2, sha1, hmac, hkdf, aes-gcm, chacha20poly1305, x25519-dalek, ed25519-dalek, curve25519-dalek, aes, p256 (pinned) |
| `crates/platform` | OS layer: window/events/present, clipboard (INCR/primary), drag-and-drop source+target, D-Bus client, shell integration. X11 (libX11 FFI), native Wayland client, Win32 + COM shell handlers | — |
| `crates/render` | CPU renderer: framebuffer, anti-aliased SDF painter, damage present, Vulkan SDF/glyph pipeline, image codecs (PNG/JPEG/GIF/WebP/BMP/PPM), PDF page renderer + thumbnails | foundation, crabby-text |
| `crates/text` (`crabby-text`) | Text engine: TrueType parsing, glyph rasterization, segmentation, shaping (GSUB/GPOS), bidi, line breaking, font fallback, variable fonts, Arabic/Indic | — |
| `crates/ui` | UI engine: layout, widgets, theme, menus, tabs, dialogs, animation, focus, virtualized lists, accessibility tree + AT-SPI server, WASM plugin runtime | foundation, platform, render, crabby-text |
| `crates/crabby-suite-ui` | Shared suite UI: window chrome, Light/Dark/Glass palette, dialogs, status pills, search bar, PNG encoder | engine crates |

### Explorer

| Crate | Role |
|---|---|
| `crates/core` (`crabby-core`) | Explorer engine: enumeration, ops queue (progress/pause/conflicts/verified/undo), trash, watch, batch rename, duplicates, search index + content search, archives (ZIP/TAR/gzip/xz/bzip2/zstd/7z/RAR5), preview/metadata, network clients (SMB/WebDAV/FTP/SFTP/HTTPS), nearby sharing, library (tags/collections/session/sync), signed updates |
| `crates/app` (`crabbyfiles`) | The explorer application shell composing engine + core |
| `crates/shell-dll` (`crabby-shell-dll`) | Windows Explorer shell extension: `crabby_shell.dll` cdylib re-exporting the COM entry points from `platform::windows_com`, wiring the `render` decoder into `GetThumbnail` |
| `crates/crabby-nearby-jni` | Android JNI bridge for the nearby-sharing PAKE (SPAKE2-style state machines from `crabby-core`, so the Kotlin companion never reimplements group arithmetic) |

### Suite apps

`crabby-archive`, `crabby-backup`, `crabby-browser` (own
HTML/CSS/JS-subset engine slice), `crabby-calculator`,
`crabby-calendar`, `crabby-clipboard`, `crabby-clock`,
`crabby-image-viewer`, `crabby-mail` (IMAP/SMTP over TLS, offline
outbox), `crabby-media`, `crabby-notes`, `crabby-office` (Writer/Sheets/Slides),
`crabby-paint`,
`crabby-pdf`, `crabby-store` (signed manifests, verified install
staging), `crabby-task-manager`, `crabby-terminal`,
`crabby-text-editor` — each under `crates/<name>`, on the shared
engine above.

### Shell layer and system surfaces

| Crate | Role |
|---|---|
| `crates/crabby-shell` | Shell: taskbar/dock, launcher, task manager and control center surfaces, Settings/Control Panel |
| `crates/crabby-launcher` | App registry, pinned/recent/frequent, search, customizable Start (Windows/Linux/Crabby) |
| `crates/crabby-notifications` | Notification center: grouping, focus modes, history, agent API |
| `crates/crabby-quicksettings` | Quick toggles, brightness/volume, battery/power profile, tray registry, calendar flyout |
| `crates/crabby-search` | Unified search overlay (apps, files, settings, actions, calculator, clipboard) |
| `crates/crabby-widgets` | Widget board/dashboard (clock, calendar, weather, system, notes, media, battery, network) |
| `crates/crabby-wm` | Window management: tiling, snap zones, workspaces, Alt-Tab MRU, multi-monitor placement |
| `crates/crabby-auth` | Shared login/lock model: masked entry, lockout/backoff, fail-closed authenticator boundary (no real credential handling) |
| `crates/crabby-lock` / `crates/crabby-login` | Lock-screen and greeter/login previews on the auth model (previews, not a secure session lock or real login) |

### System tools

`crabby-devmgr` (devices), `crabby-diskmgr` (disks/partitions),
`crabby-eventviewer` (system logs), `crabby-firewall`,
`crabby-recovery` (restore points, gated recovery),
`crabby-security` (protection-status overview, hash/quarantine
model, agent-API permissions/audit; not an antivirus),
`crabby-services` (systemd/SysV, Windows SCM, launchd),
`crabby-installer` (distro installer prototype + first-boot
wizard; dry-run only, never writes disks), `crabby-compat`
(Proton/Wine detection, dry-run launch and seamless-VM plans,
failure learning) — each under `crates/<name>`.

### Agent-native semantic API

| Crate | Role |
|---|---|
| `crates/crabby-agent-types` | Shared vocabulary: permission levels, action info, plans/confirmation, audit entries, error taxonomy, quotas (zero dependencies) |
| `crates/crabby-agent` | Semantic action bus: unified registry (1295 typed actions), deny-by-default grants, host-owned sessions with single-use confirmation tokens, MCP (stdio JSON-RPC) adapter, permission-gated local IPC, audit/undo |
| `crates/crabby-agent-host` | GUI approval window + MCP stdio hosting against live suite app state |

Excluded from the workspace (quarantined, own lockfiles):
`crates/tls-rustls` (rustls prototype, ADR 0002 step 2) and
`research/kernel` (UEFI/Rust-kernel research). Neither is built
by the app build or shipped.

Data flows one way: `platform` produces events → `app` updates state using
`core` for filesystem truth → `ui`/`render`/`text` paint into a framebuffer →
`platform` presents it. Suite and shell binaries follow the same
shape on the shared engine. The CPU renderer is the baseline
everywhere; GPU backends (Direct3D/Vulkan) are optional
acceleration, never a requirement.

## Dependency policy

- **Pure-Rust crates only** (ADR 0002): no C/C++ FFI, no native
  build scripts, no UI frameworks/webview. Own engine stays ours.
- Audited pure-Rust crates allowed where trust matters most:
  crypto primitives landed 2026-12-14 (11 direct crates in
  `foundation` plus `argon2` in `crabby-security` = 12 direct,
  exact-pinned, dual-run tested against our labeled
  reference implementations); TLS via rustls is step 2, currently
  a quarantined prototype (`crates/tls-rustls`, excluded from the
  workspace, not in the shipped dependency tree). Every parser
  (fonts, images, ZIP, TLS, X.509, DNS-SD) is still ours, written
  from the spec and fuzzed (`crates/core/tests/fuzz_parsers.rs`).
- Every external crate (direct + transitive, 62 total) is named at
  its exact version in the CI allowlist and covered by
  `cargo audit` in the same workflow; bumping one updates
  `Cargo.lock`, the allowlist, and `docs/DEPENDENCY_AUDIT.md`
  together.
- OS libraries via FFI (libX11, Win32) are platform, not
  dependencies.
- Rationale: reliability across machines (no driver/framework
  lottery), a single self-contained executable, full control of
  memory/startup — and audited code where hand-rolled crypto/TLS
  would be the adoption and security risk.

## Budgets

| Budget | Target | Measured (Linux VM, 2026-12-13) |
|---|---|---|
| Idle memory | ≤ 30 MiB | ~14 MiB RSS small folder; 36.5 MiB with 100k folder open |
| Cold start | ≤ 300 ms | window ~6 ms, settle ~27 ms (small folder, Xvfb VM) |
| Binary size | single file, small | ~3.7 MiB release with full feature set |
| 100k-file folder | no freeze, 60 fps scroll target | virtualized lists; startup ~351 ms, scroll CPU halved in perf pass |
| External crates | few, pinned, pure Rust | 12 direct (62 with transitive), all crypto |

VM numbers are indicative, not real-hardware guarantees, and the
binary-size row is the explorer binary as measured 2026-12-13
(before the suite/shell crates landed; each suite app is its own
binary on the shared engine). Details: `docs/PERFORMANCE.md`.

## Current status (honest)

Workspace: **51 crates** (50 workspace + quarantined tls-rustls),
**3,117 screenshots** in `screenshots/`, agent registry at
**1295 typed actions** (1292 measured recount 2026-12-19
integrator landing, +1 `search.explain_query` 2026-12-22,
+1 `files.folder_customization` 2026-12-22;
catalog pin test in `crates/crabby-agent/src/apps.rs`;
`packaging/check-release-facts.py` green; latest published
release is still v0.1.3, v0.2.0 in development). Historical
2026-12-16 snapshot (superseded, not a current count): ~528k lines
of Rust, 2,878 tests green. The 296 components / 53,280 planning
sub-tasks figure is likewise a superseded historical scope
denominator, not a current plan count or a completion claim.
Windows runs on real hardware; macOS runs in CI on Apple
Silicon. Live detail: `docs/TRACKER.md`.

| Area | Status |
|---|---|
| Linux X11 app (window, input, clipboard, XDND drag-out) | Working, screenshot + simulated-input verified |
| Explorer features (4 views, dual pane, ops queue, terminal, settings, wizard, tags/shelf/Git badges, properties) | Implemented in app/core, VM-verified |
| Search (persistent index, content search, collections) | Working; home-root only, no OCR, no live watching |
| Archives (ZIP/TAR/gzip/xz/bzip2/zstd/7z/RAR5-stored) | Browse/compress/extract in app; RAR compressed entries unsupported |
| Nearby sharing (mDNS, PIN/QR, Noise-encrypted, trusted devices) | Localhost E2E + unit tested; real two-device/LAN test pending (UDP blocked in VM) |
| Network (SMB2/3, WebDAV, FTP, SFTP/SSH, HTTP/S), TLS 1.3 + X.509 chains | Implemented; SFTP verified vs real OpenSSH sshd, SMB signing (CMAC/GMAC/HMAC, 3.1.1 preauth) + SMB3 encryption (CCM/GCM) mock E2E + MS vectors, HTTPS openssl E2E; SMB Kerberos/AES-256, NFS pending |
| Windows Win32 backend + shell integration | Runs on real Windows 11 hardware (views, preview, Quick Look, context menus, GPU compositing verified; double-click/single-instance/title/flat ~33 MB working set proven in Windows CI; large-profile indexer RAM retest pending); thumbnail + preview COM DLL (`crabby_shell.dll`) ships with installer/zip; preview handler implemented (IPreviewHandler/IInitializeWithStream/File/IObjectWithSite/IOleWindow/Visuals), not yet verified on real Windows; embedded terminal uses ConPTY (dynamically loaded, 10 1809+) with PowerShell by default (`pwsh` → Windows PowerShell → cmd), also not yet real-hardware verified |
| Wayland client (shm, input, data-device) | Mock-compositor verified; real compositor untested; no fractional scaling/IME |
| Text shaping/bidi/fallback/variable fonts | Implemented; Indic/Arabic typographic completeness + IME pending |
| GPU (Vulkan) | Vulkan quad compositing of the full UI; GPU compositing verified on real Windows (Iris Xe); CPU painter is the always-works fallback; no Direct3D backend yet |
| Accessibility | AT-SPI runtime server; Orca verification + Windows UIA pending |
| i18n/RTL, WASM plugins | 7 languages main chrome + RTL mirroring; sandboxed plugin runtime live-verified |
| Updates/crash/session | Signed-update mechanism (no server yet), crash log, session restore |
| Android companion | Kotlin skeleton, source only, never compiled |
| macOS | Cocoa backend runs in CI on Apple Silicon (full tests + GUI smoke); unsigned `.app` via `packaging/macos/make-app.sh`; real-Mac Retina/Gatekeeper/Finder checks pending |
| Suite apps (18 standalone apps; 19 core apps including Files, see crate map) | In tree on shared engine, screenshot-verified Light/Dark/Glass (`screenshots/apps/`); depth varies by app, not yet a daily-driver suite on real hardware |
| Shell layer + Settings/Control Panel | In tree (taskbar/launcher/notifications/quick settings/search/widgets/wm, lock/login previews); VM/screenshot-verified, not a replacement session on real hardware yet |
| Agent semantic API | Registry 1295 typed actions, deny-by-default, host sessions + confirmation tokens, MCP/IPC, audit/undo (`docs/AGENT_API_MATRIX.md`); security findings tracked there |
| Distro spin + installer | Debian live-ISO prototype, CI-built/QEMU boot-tested; installer prototype is dry-run only, never writes disks (`docs/DISTRO.md`) |
| Compatibility (Proton/Wine/VM) | Detection + dry-run launch/seamless-VM plans (`crabby-compat`); no real Proton/Wine/VM launch verified yet |
| Rust kernel | Quarantined research (`research/kernel`, excluded from workspace); long-term, not a shipped OS |
| Code signing, store packaging, license | Unsigned builds; signing undecided / pending |

Live status: `docs/TRACKER.md`. Plan: `docs/PLAN.md`.
Spec: `docs/spec/BLUEPRINT.md`, `docs/spec/FEATURES.md`.
