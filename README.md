# Crabby — one suite, every OS

[![CI](https://github.com/crabbyfiles/crabbyfiles/actions/workflows/ci.yml/badge.svg)](https://github.com/crabbyfiles/crabbyfiles/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/crabbyfiles/crabbyfiles)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/wnRcmRS4hj)

**19 core apps, a shell, Settings and an agent-native API — identical on
Windows, Linux, and Mac.** Switch operating systems, keep your muscle memory.

[crabbyfiles.com](https://crabbyfiles.com) ·
[All apps](https://crabbyfiles.com/apps) ·
[Download](#download) ·
[User guide](docs/USER_GUIDE.md) ·
[Performance](docs/PERFORMANCE.md) ·
[Privacy](docs/PRIVACY.md) ·
[Contributing](CONTRIBUTING.md)

![Crabby Files in light mode](docs/screenshot-light.png)

Built entirely in Rust on our own UI engine: **pure Rust, own UI engine,
audited pure-Rust crypto — no C, no frameworks, no webview.** We wrote the
platform layer, renderer, text engine, TLS 1.3, SSH, archive/image/PDF
codecs, and even the WASM plugin interpreter ourselves; cryptographic
primitives (SHA-2/HMAC/HKDF, AES-GCM, ChaCha20-Poly1305, X25519, Ed25519)
are the audited RustCrypto/dalek crates, exact-pinned and allowlisted in CI
([ADR 0002](docs/adr/0002-pure-rust-dependencies.md),
[dependency audit](docs/DEPENDENCY_AUDIT.md)). No telemetry, no ads, no account.

## Status — read this before downloading

**v0.2.0 pre-release is out** (2026-12-19,
[release notes](https://github.com/crabbyfiles/crabbyfiles/releases/tag/v0.2.0)):
all **19 core suite apps** as standalone portable zips plus the full suite,
for **Windows x64 and Linux x86_64**, plus an **unsigned macOS beta**
(Apple Silicon arm64 + Intel x86_64, added 2026-12-24) —
**unsigned** everywhere (SmartScreen/Gatekeeper will warn; verify the
SHA-256 first, then on macOS right-click the app → Open on first launch).
The macOS beta is not Developer ID signed or notarized and has not yet
been run on a real Mac by us; CI GUI smoke on an Apple Silicon runner
passes. See the [direct download links](#download) for the suite and
individual apps.
The agent API catalog carries **1,295 typed actions**; there are
**51 crates** (50 workspace + quarantined `tls-rustls`) and
**3,117 screenshots** in [`screenshots/`](screenshots/README.md), organized
by OS function and verified in Light, Dark and Glass. Signing, standalone
installers, and real-Mac, Wayland-compositor and real-LAN proof are still
owed. Catalog and screenshot counts re-measured on `main` 2026-12-20.
Crabby is built by AI agents under human direction — see the disclosure below.

| Platform | State |
|---|---|
| Linux (X11) | Working, screenshot- and test-verified |
| Windows 11 | Runs on real hardware; double-click/single-instance/title proven in Windows CI; large-profile indexer retest pending |
| macOS | Unsigned beta in v0.2.0 (Apple Silicon arm64 + Intel x86_64); CI GUI smoke passes; real-Mac Retina/Gatekeeper/Finder checks pending |
| Linux (Wayland) | Native client verified against a mock compositor; not yet on a real compositor |

## The suite

To check the app table against the manifests in `apps/` offline, run
`python3 tools/app-manifest/test_app_manifest.py` from the repository root.

<!-- generated: do not edit — apps table from apps/<slug>/app.toml + site content -->
| | App | What it does | Tier | Status | Page |
|---|---|---|---|---|---|
| <img src="assets/icons/suite/crabby-files.svg" width="28" alt=""> | **Crabby Files** | A fast, familiar file manager in pure Rust — tabs, previews and nearby sharing, no frameworks, no telemetry. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/files](https://crabbyfiles.com/apps/files) |
| <img src="assets/icons/suite/crabby-browser.svg" width="28" alt=""> | **Crabby Browser** | A tabbed browser on Crabby's own pure-Rust engine — no webview, no Chromium, reader fallback built in. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/browser](https://crabbyfiles.com/apps/browser) |
| <img src="assets/icons/suite/crabby-mail.svg" width="28" alt=""> | **Crabby Mail** | A local-first, three-pane mail client — IMAP/SMTP over TLS with an offline outbox, in pure Rust. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/mail](https://crabbyfiles.com/apps/mail) |
| <img src="assets/icons/suite/crabby-pdf.svg" width="28" alt=""> | **Crabby PDF** | A lightweight PDF reader with editor-lite tools, rendered by Crabby's own engine — no C, no frameworks. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/pdf](https://crabbyfiles.com/apps/pdf) |
| <img src="assets/icons/suite/crabby-archive.svg" width="28" alt=""> | **Crabby Archive** | Open ZIP, TAR, 7z, RAR, ISO, .deb and more; create ZIP, TAR, TAR.GZ, TAR.XZ and 7z from one small pure-Rust archive manager. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/archive](https://crabbyfiles.com/apps/archive) |
| <img src="assets/icons/suite/crabby-terminal.svg" width="28" alt=""> | **Crabby Terminal** | A tabbed terminal for PowerShell and bash on Crabby's own UI engine — small, fast, no webview. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/terminal](https://crabbyfiles.com/apps/terminal) |
| <img src="assets/icons/suite/crabby-paint.svg" width="28" alt=""> | **Crabby Paint** | Lightweight raster drawing — brush, shapes, fill and layers on Crabby's own engine, in pure Rust. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/paint](https://crabbyfiles.com/apps/paint) |
| <img src="assets/icons/suite/crabby-notes.svg" width="28" alt=""> | **Crabby Notes** | Notebooks, tags and markdown notes that stay local — small, fast, no account, no telemetry. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/notes](https://crabbyfiles.com/apps/notes) |
| <img src="assets/icons/suite/crabby-media.svg" width="28" alt=""> | **Crabby Media** | A music and video player with a local library, on Crabby's pure-Rust engine — no C codec stack. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/media](https://crabbyfiles.com/apps/media) |
| <img src="assets/icons/suite/crabby-office.svg" width="28" alt=""> | **Crabby Office** | Writer, Sheets and Slides with real document, spreadsheet and presentation models — pure Rust, no webview. | Flagship | Released pre-release (unsigned) | [crabbyfiles.com/apps/office](https://crabbyfiles.com/apps/office) |
| <img src="assets/icons/suite/crabby-calendar.svg" width="28" alt=""> | **Crabby Calendar** | Month, week, day and agenda views with recurrence, reminders and ICS import/export. | Utility | Released pre-release (unsigned) | [crabbyfiles.com/apps/calendar](https://crabbyfiles.com/apps/calendar) |
| <img src="assets/icons/suite/crabby-image-viewer.svg" width="28" alt=""> | **Crabby Viewer** | A fast photo viewer with zoom, gallery and EXIF — pure Rust, no frameworks. | Utility | Released pre-release (unsigned) | [crabbyfiles.com/apps/viewer](https://crabbyfiles.com/apps/viewer) |
| <img src="assets/icons/suite/crabby-text-editor.svg" width="28" alt=""> | **Crabby Editor** | A tabbed text editor with syntax highlighting and find/replace, on Crabby's own engine. | Utility | Released pre-release (unsigned) | [crabbyfiles.com/apps/editor](https://crabbyfiles.com/apps/editor) |
| <img src="assets/icons/suite/crabby-task-manager.svg" width="28" alt=""> | **Crabby Tasks** | CPU, memory and process management in one small pure-Rust task manager. | Utility | Released pre-release (unsigned) | [crabbyfiles.com/apps/tasks](https://crabbyfiles.com/apps/tasks) |
| <img src="assets/icons/suite/crabby-backup.svg" width="28" alt=""> | **Crabby Backup** | Local snapshot backups with incremental diff, verify and restore — no account, no cloud required. | Utility | Released pre-release (unsigned) | [crabbyfiles.com/apps/backup](https://crabbyfiles.com/apps/backup) |
| <img src="assets/icons/suite/crabby-store.svg" width="28" alt=""> | **Crabby Store** | The Crabby suite catalog and updater — signed manifests and verified install staging. | Utility | Released pre-release (unsigned) | [crabbyfiles.com/apps/store](https://crabbyfiles.com/apps/store) |
| <img src="assets/icons/suite/crabby-calculator.svg" width="28" alt=""> | **Crabby Calculator** | Standard and scientific calculator with unit converter and programmer mode. | Companion | Released pre-release (unsigned) | [crabbyfiles.com/apps/calculator](https://crabbyfiles.com/apps/calculator) |
| <img src="assets/icons/suite/crabby-clock.svg" width="28" alt=""> | **Crabby Clock** | World clock, stopwatch, countdown timers and alarms in one small app. | Companion | Released pre-release (unsigned) | [crabbyfiles.com/apps/clock](https://crabbyfiles.com/apps/clock) |
| <img src="assets/icons/suite/crabby-clipboard.svg" width="28" alt=""> | **Crabby Clipboard** | Clipboard history with search, pins, kind detection and sensitive-entry masking. | Companion | Released pre-release (unsigned) | [crabbyfiles.com/apps/clipboard](https://crabbyfiles.com/apps/clipboard) |

Plus the **shell** (taskbar, launcher, notifications, quick settings,
widgets, login/lock), **Settings** (59 core pages), **system tools**
(Device Manager, Disk Management, Event Viewer, Services, Firewall,
Security Center, Recovery) and the **agent-native API** — typed semantic
actions behind deny-by-default permissions, confirmation tokens, audit
and undo. See [Crabby OS](https://crabbyfiles.com/os) and
[the suite](https://crabbyfiles.com/suite).

## Every tool, granular

<!-- generated: do not edit — per-tool sections -->
### <img src="assets/icons/suite/crabby-files.svg" width="24" alt=""> Crabby Files

A fast, familiar file manager in pure Rust — tabs, previews and nearby sharing, no frameworks, no telemetry.

![Crabby Files](screenshots/file-explorer/views-themes/explorer-home-light.png)

- **Tabs and dual pane** — Pin tabs, reopen closed tabs and restore your session; put two folders side by side for copy and move workflows.
- **Four views** — List, grid, columns (Miller) and gallery views with breadcrumbs, remembered between runs; folders with 100,000 files stay scrollable because only visible rows are drawn.
- **Indexed search with content** — A persistent index powers search everywhere with operators such as ext:, size: and content:"phrase", plus saved searches and collections.
- **Preview and Quick Look** — Preview pane and Spacebar Quick Look for images, text, media metadata (EXIF/ID3/FLAC), PDFs and hex.
- **Queued, verified file operations** — Copy, move and delete run as background jobs with progress, pause, conflict handling and undo; copies can be SHA-256-verified, and small files copy in parallel.
- **Archives as folders** — Browse ZIP, TAR and its compressed variants, 7z and RAR as virtual folders, extract selections, or compress a selection to ZIP or TAR.GZ.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/files) · [Manifest](apps/files/app.toml)

### <img src="assets/icons/suite/crabby-browser.svg" width="24" alt=""> Crabby Browser

A tabbed browser on Crabby's own pure-Rust engine — no webview, no Chromium, reader fallback built in.

![Crabby Browser](screenshots/apps/browser/browser-light.png)

- **Tabs that remember** — Open, close, pin, duplicate and move tabs, restore any of the last 25 closed tabs, and keep per-tab history, scroll and per-site zoom across relaunch.
- **Address bar with search fallback** — URL normalization for bare domains and local paths, DuckDuckGo/Google/Bing search fallback, history and bookmark suggestions, and HTTPS-only upgrade.
- **History, bookmarks and downloads** — Searchable history grouped by day, bookmark folders with Netscape HTML import/export, and real downloads saved atomically with collision-safe names and executable-type warnings.
- **Own HTML/CSS engine** — Crabby's own HTML parser, CSS cascade and layout — including flex/grid subsets, floats, positioning, overflow scroll boxes, images, form widgets and WOFF/TTF/OTF webfonts.
- **JavaScript subset** — An own interpreter with closures, classes, ES modules, a real regex engine and async/await, dispatching real click, key and submit events into the page.
- **Reader view** — Extracts the article from the loaded page, dropping navigation and scripts, with persisted text size, column width and Paper/Sepia/Dark themes.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/browser) · [Manifest](apps/browser/app.toml)

### <img src="assets/icons/suite/crabby-mail.svg" width="24" alt=""> Crabby Mail

A local-first, three-pane mail client — IMAP/SMTP over TLS with an offline outbox, in pure Rust.

![Crabby Mail](screenshots/apps/mail/mail-light.png)

- **Three-pane, multi-account** — Folders, message list and reading pane in Light/Dark/Glass, with multiple accounts, a switcher panel and a persisted active account.
- **IMAP/SMTP over TLS only** — STARTTLS or implicit TLS with no plaintext or downgrade path; incremental sync with CONDSTORE flag refresh, expunge reconciliation and IDLE-triggered resync.
- **Offline outbox with undo-send** — Queued mail persists locally with exponential-backoff retries and crash recovery, and a 10-second window lets you undo before anything is sent.
- **Threading, search and filters** — Threads via References/In-Reply-To with a subject fallback, and search by text, folder, unread, flagged, attachment, sender and date range.
- **Rules, smart folders and snooze** — Condition-to-action rules that run on the Inbox and on newly imported mail, saved-search smart folders, reply templates and snooze that wakes automatically.
- **Safe HTML handling** — HTML-only mail renders as safe extracted text — scripts dropped, remote content never loaded — and is labeled as such in the reading pane.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/mail) · [Manifest](apps/mail/app.toml)

### <img src="assets/icons/suite/crabby-pdf.svg" width="24" alt=""> Crabby PDF

A lightweight PDF reader with editor-lite tools, rendered by Crabby's own engine — no C, no frameworks.

![Crabby PDF](screenshots/apps/pdf/pdf-light.png)

- **Encrypted and linearized files** — Standard-handler decryption (R2–R6, RC4/AES-128/AES-256) in memory on open, hybrid-reference and linearized files merged and validated with honest warnings.
- **Navigation that respects the document** — Outline tree with keyboard traversal, thumbnail sidebar, typed page numbers, page labels (front matter i, ii, then 1, 2), named destinations and recent files reopening at the last page.
- **Text search with real Unicode** — Find all with case and whole-word options and on-page match rectangles; ToUnicode CMaps mean CID-keyed subset fonts search as real text.
- **Annotations, sidecar or baked** — Highlight, underline, strikeout, free text and sticky notes, persisted to a human-readable sidecar, or baked into a new annotated copy as real PDF annotations.
- **AcroForm filling** — Validated filling in the GUI with masked password fields, XFDF export and import, and Save filled writing values back as an incremental update with regenerated appearances.
- **Layers (optional content)** — The layer order tree with session toggles, alternate configurations and View/Print/Export, Zoom, Language and User usage contexts.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/pdf) · [Manifest](apps/pdf/app.toml)

### <img src="assets/icons/suite/crabby-archive.svg" width="24" alt=""> Crabby Archive

Open ZIP, TAR, 7z, RAR, ISO, .deb and more; create ZIP, TAR, TAR.GZ, TAR.XZ and 7z from one small pure-Rust archive manager.

![Crabby Archive](screenshots/apps/archive/archive-light.png)

- **Wide open/list support** — ZIP (including ZIP64 and split volumes), TAR, TAR.GZ, gzip/xz/bzip2/zstd, 7z and RAR4/RAR5, with size, packed size, ratio, method and protection state per entry.
- **Safe extraction** — Extract all or selected with preflight path-slip protection; a corrupt or size-lying entry leaves no partial tree behind.
- **Integrity test** — Fully decodes every entry with CRC checks and reports OK, FAILED or password-protected per archive.
- **Create with real effort tiers** — ZIP, TAR, TAR.GZ and 7z from a drag-and-drop queue with format and compression-level selection; Store really stores and Fast/Normal/Maximum are real effort tiers.
- **Password-protected archives** — Decrypts traditional ZipCrypto, WinZip AES (AE-1/AE-2), 7z AES-256 including encrypted headers, and RAR5 AES-256 / RAR4 AES-128 entries, with a masked GUI prompt that is never persisted.
- **Listing health panel** — Flags duplicate destinations, case-insensitive collisions, unsafe names, link/split/encrypted counts and the largest entries before you extract.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/archive) · [Manifest](apps/archive/app.toml)

### <img src="assets/icons/suite/crabby-terminal.svg" width="24" alt=""> Crabby Terminal

A tabbed terminal for PowerShell and bash on Crabby's own UI engine — small, fast, no webview.

![Crabby Terminal](screenshots/apps/terminal/terminal-light.png)

- **PowerShell and bash profiles** — PowerShell (pwsh, then Windows PowerShell) and bash (Git Bash/WSL on Windows) on every OS; a missing profile explains itself rather than substituting another shell.
- **Real PTY per tab** — Up to 64 live tabs with truecolor, alternate screen, scroll regions and OSC titles; background tabs keep draining output.
- **Split panes** — Split right or down into a second PTY session, drag the divider to resize, and move focus with Alt+arrows along the split axis.
- **Scrollback find** — 2,000 lines of scrollback with smart-case find, whole-word matching, all matches highlighted and an n-of-m count that refreshes as output streams.
- **Selection and safe paste** — Drag stream selection, Alt+drag rectangular block selection, double-click word/path selection, and bracketed paste that cannot be escaped by embedded terminators.
- **Clickable links and paths** — URLs, email addresses and file paths with :line:col are underlined; Ctrl+click opens http/https, mailto and file paths, and other schemes are refused.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/terminal) · [Manifest](apps/terminal/app.toml)

### <img src="assets/icons/suite/crabby-paint.svg" width="24" alt=""> Crabby Paint

Lightweight raster drawing — brush, shapes, fill and layers on Crabby's own engine, in pure Rust.

![Crabby Paint](screenshots/apps/paint/paint-light.png)

- **Drawing tools** — Pencil, soft and hard brush, spray, eraser with transparency on upper layers, flood fill with tolerance, gradient, and line, rectangle, rounded, ellipse, triangle and star shapes.
- **Layers, masks and blend modes** — Named layers with visibility, opacity, 12 blend modes, paintable masks, merge-down and adjustment layers.
- **Selection transforms** — Rectangular selection with copy/cut/paste/crop, flip, 90-degree and free-angle rotation, scale, skew and eight-handle drag scaling with a single commit on release.
- **Editable text objects** — Retained text per layer — content, position, family, size, bold and colour — with a system font picker, click-select, drag-move and double-click re-edit.
- **Colour palette** — Hex entry, harmonies and recent colours, alongside adjustments for invert, grayscale, sepia, blur, sharpen, brightness, contrast and saturation.
- **Brush dynamics** — Presets plus opacity, velocity-thinning, taper, stabilizer and spacing sliders wired into the live stroke path.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/paint) · [Manifest](apps/paint/app.toml)

### <img src="assets/icons/suite/crabby-notes.svg" width="24" alt=""> Crabby Notes

Notebooks, tags and markdown notes that stay local — small, fast, no account, no telemetry.

![Crabby Notes](screenshots/apps/notes/notes-light.png)

- **Notebooks, tags, pin, archive, trash** — A three-pane window with a navigation pane for Library, Notebooks, Tags, Archived and Trash, and a note-card list beside the editor.
- **Markdown with checklists** — Headings, lists, fenced code, quotes, GFM tables and images render in the editor, and ticking a checkbox updates the markdown source.
- **Full-text search, ranked** — Prefix matching over title, tags and body with #tag filters and AND semantics; results show the match snippet and score on each card.
- **Wiki links and backlinks** — [[Title]] links with outgoing and backlink panels, broken-link and orphan health, related notes, and rename rewriting inbound links.
- **Revision history** — Auto-snapshots coalesced while typing, labelled and pinned revisions, restore, restore-as-copy and line diffs; restoring is itself undoable.
- **Markdown import and export** — Single-note and whole-directory import from any folder, and export-all-markdown that never overwrites an earlier export folder.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/notes) · [Manifest](apps/notes/app.toml)

### <img src="assets/icons/suite/crabby-media.svg" width="24" alt=""> Crabby Media

A music and video player with a local library, on Crabby's pure-Rust engine — no C codec stack.

![Crabby Media](screenshots/apps/media/media-light.png)

- **Local library scan** — Recursive folder scan with audio/video classification, hidden-file skipping, duplicate detection and per-entry error counts.
- **Tags and honest durations** — ID3v2 and FLAC-Vorbis tags with filename fallbacks; unknown duration shows --:--, never a guess.
- **Search, facets and grouping** — Multi-token search across title, artist, album, genre and path, with kind/artist/album facets, five sort orders and album/artist grouping.
- **Playlists and smart playlists** — Add, remove and reorder playlists, recently-played history with play counts, and rule-based smart playlists with live presets such as Most Played and Never Played.
- **Playback queue** — Queue and play-next, deterministic shuffle with the current track pinned, repeat off/all/one, seek clamping and history-aware previous.
- **Subtitles** — Sidecar SRT/WebVTT/ASS discovery with language and forced flags, auto-selection by preferred language, and embedded Matroska/WebM text subtitles shown at the transport position.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/media) · [Manifest](apps/media/app.toml)

### <img src="assets/icons/suite/crabby-office.svg" width="24" alt=""> Crabby Office

Writer, Sheets and Slides with real document, spreadsheet and presentation models — pure Rust, no webview.

![Crabby Office](screenshots/apps/office/office-light.png)

- **Writer** — Rich-text paragraphs with bold/italic/underline/strike, size and colour, paragraph styles, alignment, bullet and numbered lists with restart, tables, find/replace and undo/redo.
- **Sheets formula engine** — Sparse cells with refs, ranges and operators, 40+ functions including SUMIF/COUNTIFS family, VLOOKUP, XLOOKUP/XMATCH, TEXTJOIN and date functions on Excel 1900 serials, with cycle detection and spreadsheet error codes.
- **Sheets editing** — Merged cells, copy/paste of a selected rectangle with formula-ref translation, fill down/right, insert/delete rows and columns with ref shifting, row sort and CSV import/export.
- **Slides** — Decks with Title, Title+Content, Two Column, Section and Blank layouts, ordered shapes including bar charts with data, z-order, speaker notes, outline export and an in-window presenter view.
- **One window, ribbon UI** — An app switcher and ribbon with grouped tools, Writer ruler and style gallery, Sheets formula bar and grid, Slides thumbnail rail, in Light, Dark and Glass.
- **Office and OpenDocument import** — .docx/.xlsx/.pptx and .odt/.ods/.odp import into the three models read-only; unsupported parts are listed in the import warnings, macros never run, and legacy OLE and encrypted files are refused.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/office) · [Manifest](apps/office/app.toml)

<details>
<summary><strong>Crabby Calendar</strong> — Month, week, day and agenda views with recurrence, reminders and ICS import/export.</summary>

Month, week, day and agenda views with recurrence, reminders and ICS import/export.

![Crabby Calendar](screenshots/apps/calendar/calendar-light.png)

- **Five views** — Month, week, day, agenda and year views, with week/day timelines that lay out overlapping events in columns.
- **Real recurrence** — DAILY/WEEKLY/MONTHLY/YEARLY rules with INTERVAL, COUNT, UNTIL, BYDAY (including ordinal forms like 2TU and -1FR), BYMONTHDAY, BYMONTH, BYYEARDAY, BYWEEKNO, BYSETPOS, exception dates and per-occurrence detach/cancel/restore.
- **Reminders** — VALARM relative and absolute triggers with repeat, plus an in-app delivery banner with snooze (including tomorrow 9 AM) and dismiss; delivery state persists.
- **ICS import/export** — RFC 5545 import and export with VTIMEZONE round-tripping, bounded import sizes, and merge import de-duplicated by UID.
- **Time zones** — UTC, fixed offsets and floating time are exact; 50+ embedded named IANA zones convert with real DST rules, and imported VTIMEZONE definitions resolve their own TZID. Unresolved zones are labelled, never faked.
- **CalDAV sync** — Discovery, ETags, dirty tracking and sync tokens with conditional PUT/DELETE and keep-mine / keep-server / keep-both conflict resolution; the password is held for the session only, never written to disk.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/calendar) · [Manifest](apps/calendar/app.toml)


</details>

<details>
<summary><strong>Crabby Viewer</strong> — A fast photo viewer with zoom, gallery and EXIF — pure Rust, no frameworks.</summary>

A fast photo viewer with zoom, gallery and EXIF — pure Rust, no frameworks.

![Crabby Viewer](screenshots/apps/image-viewer/image-viewer-light.png)

- **Gallery and albums** — Open one photo and its folder becomes the gallery, with filmstrip, grid view, recents, and albums by folder, month, favorites, top-rated or your own groupings, plus search/filter/sort.
- **Zoom, pan, rotate** — Mouse-wheel zoom anchored at the cursor, drag to pan, double-click to toggle fit/100%, and 90-degree rotation steps; transparency shows a checkerboard.
- **EXIF and ICC** — Info panel with camera, lens, exposure and GPS details, and embedded ICC profiles converted to sRGB (matrix/TRC and A2B0 LUT profiles) so canvas, thumbnails and exports agree.
- **Animated and multi-page** — Animated GIF/WebP/APNG playback honouring authored delays and loop counts, and multi-page TIFF paging through every page.
- **Non-destructive editor** — Crop presets, rotate/flip, straighten, adjustment sliders, histogram with clipping readout, auto-enhance, labeled undo/redo and before/after compare; edits live in a .crabbyedit sidecar.
- **Library curation** — Favorites, star ratings, tags and user albums persisted in a .crabby-library sidecar in the photo folder.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/viewer) · [Manifest](apps/viewer/app.toml)


</details>

<details>
<summary><strong>Crabby Editor</strong> — A tabbed text editor with syntax highlighting and find/replace, on Crabby's own engine.</summary>

A tabbed text editor with syntax highlighting and find/replace, on Crabby's own engine.

![Crabby Editor](screenshots/apps/text-editor/editor-markdown-light.png)

- **Syntax highlighting** — Rust, Python, JavaScript, TypeScript, JSON, TOML, Markdown, shell, C, C++, Go, HTML, CSS and YAML.
- **Find and replace** — Plain and regex find/replace with case and whole-word options; regex uses a bounded Pike-VM subset and unsupported constructs error honestly instead of searching literally.
- **Multi-cursor** — Add the next or all occurrences of a selection, add cursors above/below or by Alt+click; typing and movement apply at every cursor as one undo step.
- **Folding, outline, minimap** — Lexical code folding for brackets, comments, tags, indentation and Markdown headings, a symbol outline sidebar, and a minimap with viewport box and caret marker.
- **Snippets** — VS Code-style snippet bodies with placeholders, choices, mirrors, variables and regex transforms; built-ins per language, expanded with Tab.
- **Encoding fidelity** — UTF-8/16/32 with or without BOM and Windows-1252 fallback are detected, shown in the status bar and preserved on save, along with LF/CRLF/CR line endings.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/editor) · [Manifest](apps/editor/app.toml)


</details>

<details>
<summary><strong>Crabby Tasks</strong> — CPU, memory and process management in one small pure-Rust task manager.</summary>

CPU, memory and process management in one small pure-Rust task manager.

![Crabby Tasks](screenshots/apps/task-manager/task-manager-light.png)

- **Live system view** — Total CPU with a 60-sample history graph and per-core bars, memory/swap used vs total, load average, uptime, and process/thread counts.
- **Process table** — Name and command line, PID, user, state, per-core CPU %, RSS memory, thread count and total CPU time, with heat-tinted CPU/memory cells.
- **Search and sort** — Type anywhere to search by name, command line, user or PID; click a column header to sort, click again to reverse.
- **Guarded process control** — End (SIGTERM), force kill (SIGKILL), end/force tree children-first, suspend/resume and priority changes, all confirmation-gated and refusing PID 0/1, itself and its ancestors.
- **Tree view** — Processes grouped by parent with collapse/expand; tree mode, collapsed subtrees, sort and active tab persist between launches.
- **Resource Monitor** — Network down/up and disk read/write rates with history graphs and per-interface/per-disk rows; unmeasured rates show as sampling, never a fake 0 B/s.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/tasks) · [Manifest](apps/tasks/app.toml)


</details>

<details>
<summary><strong>Crabby Backup</strong> — Local snapshot backups with incremental diff, verify and restore — no account, no cloud required.</summary>

Local snapshot backups with incremental diff, verify and restore — no account, no cloud required.

![Crabby Backup](screenshots/apps/backup/morning6-backup-light.png)

- **Incremental, deduplicated snapshots** — Content-defined chunking stores each chunk once under its SHA-256, so duplicate files and unchanged regions of edited large files are stored once; run reports count new vs reused bytes.
- **Readable manifests** — Each snapshot's plain-text manifest lists every file's path, size, mtime and SHA-256, digest-chained to its parent snapshot so rewriting a parent breaks the child's link.
- **Faithful preservation** — Symlinks, hard links, empty directories, directory modes and mtimes, and sparse-file holes are preserved; path-aware exclude patterns support re-include rules.
- **Verify** — Re-hashes every chunk and file and names missing or corrupt items, missing empty directories, retargeted symlinks and unlisted files.
- **Plan-first restore** — Every file, link and directory is classified (copy / overwrite / skip / keep-both / fail) before anything is written; symlink or out-of-target destinations are refused, and selective restore can pick exact paths or prefixes.
- **Encrypted exports** — Seal any file as .crabenc with PBKDF2-HMAC-SHA256 (600k iterations) and chunked ChaCha20-Poly1305; a wrong password never leaves partial plaintext.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/backup) · [Manifest](apps/backup/app.toml)


</details>

<details>
<summary><strong>Crabby Store</strong> — The Crabby suite catalog and updater — signed manifests and verified install staging.</summary>

The Crabby suite catalog and updater — signed manifests and verified install staging.

![Crabby Store](screenshots/apps/store/store-light.png)

- **Suite catalog** — All 19 core apps plus Shell and Widgets in a scrollable grid with category filter and multi-token search, showing version, availability and install state.
- **Signed-manifest updates** — Ed25519 signature verified against a host-pinned key, with channel acceptance, freshness, anti-rollback and publisher-expiry gates before any offer is shown; a replayed older manifest is refused even after the cache is deleted.
- **Verified staging** — Artifacts must match the signed size and SHA-256 before staging, installs record into persisted state, and nothing executes an installer.
- **Channels and policy** — Stable/beta/nightly/custom channel acceptance, staged rollout waves, per-app pin/skip, update holds, signed security floors and version revocation.
- **Rollback with consent** — Offered only from real known-good history when a verified manifest lists that exact older version, and only after explicit confirmation plus a data-risk acknowledgement.
- **Library integrity audit** — Re-hashes every installed/staged artifact and classifies it current, superseded, orphan or corrupt, with a safe reclaim that never deletes the current install or unknown files.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/store) · [Manifest](apps/store/app.toml)


</details>

<details>
<summary><strong>Crabby Calculator</strong> — Standard and scientific calculator with unit converter and programmer mode.</summary>

Standard and scientific calculator with unit converter and programmer mode.

![Crabby Calculator](screenshots/apps/calculator/calculator-light.png)

- **Expression engine** — Implicit multiplication, multi-argument functions (min, max, gcd, hypot, median and more), gamma-based factorial, angle modes, percent-vs-modulo handling and typed domain errors instead of NaN leaks.
- **History and memory** — A history tape you can click to reuse a result, plus a memory register that only ever holds a finite value.
- **Unit converter** — Length, mass, temperature, area, volume, speed, data, time, energy, pressure, power, force, angle, frequency, fuel economy and more, including typed quantities like 1.5 km or 5'10".
- **Programmer mode** — HEX/DEC/OCT/BIN, 8/16/32/64-bit words, bitwise operations, shifts and rotations, byte swap, and a clickable 64-bit grid.
- **Graphing** — Up to 4 functions of x with roots, intersections (including tangential touches), extrema, derivative readout and integrals; asymptotes break curves instead of drawing through them.
- **Date, statistics and loan** — Date difference and business days, dataset statistics from mean and median to percentiles and Spearman correlation, and fixed-rate loan payment.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/calculator) · [Manifest](apps/calculator/app.toml)


</details>

<details>
<summary><strong>Crabby Clock</strong> — World clock, stopwatch, countdown timers and alarms in one small app.</summary>

World clock, stopwatch, countdown timers and alarms in one small app.

![Crabby Clock](screenshots/apps/clock/clock-light.png)

- **World clock** — 85 cities paged two columns at a time, with DST badges, solar day/night markers, a selected city's next DST transition, 9-17 overlap and approximate sunrise/sunset; accent-insensitive search by city, country or alias.
- **Stopwatch** — Laps with fastest/slowest highlighting, gap to the fastest lap, average and projected 10-lap total, plus CSV/text export in the core.
- **Countdown timers** — Presets, stepper or typed durations like 1h30m, optional labels, repeat cycles without drift, and progress bars.
- **Alarms** — Repeat by weekday with toggle switches and a snooze/dismiss banner (5, 10 or 30 minutes); alarms that come due while another rings queue and ring next.
- **Focus cycles** — Pomodoro cycles with progress ring, cycle dots, configurable durations, and lifetime and today totals.
- **Restart-safe state** — A running timer or focus phase records its absolute end and keeps counting across a restart; a corrupt store recovers from its last-good backup instead of being overwritten.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/clock) · [Manifest](apps/clock/app.toml)


</details>

<details>
<summary><strong>Crabby Clipboard</strong> — Clipboard history with search, pins, kind detection and sensitive-entry masking.</summary>

Clipboard history with search, pins, kind detection and sensitive-entry masking.

![Crabby Clipboard](screenshots/apps/clipboard/clipboard-light.png)

- **Explicit capture** — Capture now on demand, or Watch to poll while the window is open; copies made while the app is closed are not recorded.
- **Kind detection** — Entries are classified as URL, email, path, colour, number, code or text, with dedupe and an Insights breakdown by kind and most-copied entries.
- **Search grammar** — Words (AND), quoted phrases, -exclude, kind:url, source:manual and #pin, plus fuzzy subsequence matching in the GUI's ranked search.
- **Pins and retention** — Pin entries past retention; ordinary entries expire after 30 days unless pinned, sensitive entries after an hour, and unpinned history is bounded by count and total bytes.
- **Sensitive-entry masking** — Secret-looking entries (token prefixes, JWTs, private keys, card numbers, embedded-password URLs and more) are masked in lists, excluded from search content matching, and never written to the store file; reveal is explicit and auto-hides after 30 seconds.
- **Transforms** — 36 preview-before-apply text transforms: case and slug/snake/camel conversions, line sort/dedupe, extraction, JSON pretty-print/minify, Base64/hex/URL encode-decode and more; results are added as new entries, the original is never destroyed.

Status: Released pre-release (unsigned) in v0.2.0 for Windows, Linux and macOS beta (Apple Silicon + Intel); signing/notarization pending. · [Full page](https://crabbyfiles.com/apps/clipboard) · [Manifest](apps/clipboard/app.toml)


</details>

## Shell, Settings & agent-native API

The shell layer (desktop, taskbar, Start/launcher, dock, notifications
center, search overlay, quick settings, widgets, Alt-Tab, workspaces,
login/lock) and the 59-page Settings core (42 pages in launch scope)
share the suite's design tokens
and density controls — Light, Dark and Glass, customizable scale, text,
padding, icons and radius. Crabby OS is a Linux-based distro in
development (ISO boot-tested); compatibility via Proton/Wine and seamless
VM fallback is planned; an own Rust kernel is long-term research, sequenced
last and never blocking launch.

Agents operate Crabby through **1,295 typed actions** — semantic operations
with verification, not screenshot-clicking — behind deny-by-default
permissions, host-owned sessions, confirmation tokens bound to plans,
audit logs and undo. See [docs/AGENT_API.md](docs/AGENT_API.md) and
[docs/AGENT_SECURITY_MODEL.md](docs/AGENT_SECURITY_MODEL.md).

## Architecture

Own platform layer, renderer, text engine and widgets in pure Rust;
audited pure-Rust dependencies only, exact-pinned with justification and
cargo-audit per dependency. 51 crates (50 workspace + quarantined
`tls-rustls`): the explorer and engine, 19 suite
apps, shell, Settings, system tools and the agent API. Design tokens are
shared between the OS and [crabbyfiles.com](https://crabbyfiles.com) so the
site and product cannot drift silently.

## Download

The v0.2.0 pre-release is **unsigned** and available as portable zips.
Choose the full suite or an individual app, then unzip it. The macOS
beta is available for Apple Silicon and Intel; it is not notarized or
verified on a real Mac. There is no Windows installer or 32-bit build.

| Platform | Crabby Files | Full suite |
|---|---|---|
| Windows x64 | [`crabby-files-0.2.0-windows-x64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-windows-x64.zip) | [`crabby-suite-0.2.0-windows-x64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-windows-x64.zip) |
| Linux x86_64 | [`crabby-files-0.2.0-linux-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-linux-x86_64.zip) | [`crabby-suite-0.2.0-linux-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-linux-x86_64.zip) |
| macOS Apple Silicon | [`crabbyfiles-macos-arm64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabbyfiles-macos-arm64.zip) | [`crabby-suite-macos-arm64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-arm64.zip) |
| macOS Intel | [`crabbyfiles-macos-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabbyfiles-macos-x86_64.zip) | [`crabby-suite-macos-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-x86_64.zip) |

<details>
<summary>Direct downloads for each of the 19 apps</summary>

| App | Windows x64 | Linux x86_64 | macOS Apple Silicon | macOS Intel |
|---|---|---|---|---|
| Archive | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-archive-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-archive-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-archive-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-archive-0.2.0-macos-x86_64.zip) |
| Backup | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-backup-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-backup-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-backup-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-backup-0.2.0-macos-x86_64.zip) |
| Browser | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-browser-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-browser-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-browser-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-browser-0.2.0-macos-x86_64.zip) |
| Calculator | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calculator-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calculator-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calculator-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calculator-0.2.0-macos-x86_64.zip) |
| Calendar | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calendar-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calendar-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calendar-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-calendar-0.2.0-macos-x86_64.zip) |
| Clipboard | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clipboard-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clipboard-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clipboard-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clipboard-0.2.0-macos-x86_64.zip) |
| Clock | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clock-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clock-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clock-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-clock-0.2.0-macos-x86_64.zip) |
| Editor | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-editor-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-editor-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-editor-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-editor-0.2.0-macos-x86_64.zip) |
| Files | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-macos-x86_64.zip) |
| Mail | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-mail-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-mail-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-mail-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-mail-0.2.0-macos-x86_64.zip) |
| Media | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-media-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-media-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-media-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-media-0.2.0-macos-x86_64.zip) |
| Notes | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-notes-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-notes-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-notes-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-notes-0.2.0-macos-x86_64.zip) |
| Office | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-office-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-office-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-office-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-office-0.2.0-macos-x86_64.zip) |
| Paint | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-paint-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-paint-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-paint-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-paint-0.2.0-macos-x86_64.zip) |
| PDF | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-pdf-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-pdf-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-pdf-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-pdf-0.2.0-macos-x86_64.zip) |
| Store | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-store-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-store-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-store-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-store-0.2.0-macos-x86_64.zip) |
| Tasks | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-tasks-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-tasks-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-tasks-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-tasks-0.2.0-macos-x86_64.zip) |
| Terminal | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-terminal-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-terminal-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-terminal-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-terminal-0.2.0-macos-x86_64.zip) |
| Viewer | [Windows x64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-viewer-0.2.0-windows-x64.zip) | [Linux x86_64](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-viewer-0.2.0-linux-x86_64.zip) | [macOS Apple Silicon](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-viewer-0.2.0-macos-arm64.zip) | [macOS Intel](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-viewer-0.2.0-macos-x86_64.zip) |

</details>

Verify the zip against the checksum file for your platform before running:

- Windows and Linux: [`SHA256SUMS.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS.txt)
- macOS Apple Silicon: [`SHA256SUMS-macos-arm64.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-arm64.txt)
- macOS Intel: [`SHA256SUMS-macos-x86_64.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-x86_64.txt)

Use `Get-FileHash .\<asset> -Algorithm SHA256` in PowerShell,
`sha256sum <asset>` on Linux, or `shasum -a 256 <asset>` on macOS.
If the hash does not match, do not run the file. Download the same
asset again. A matching checksum does not replace code signing;
Windows SmartScreen and macOS Gatekeeper may still warn.

On macOS, move the app to Applications and right-click → Open for the
first launch. See [the macOS install guide](packaging/macos/INSTALL-MACOS.md)
for full steps; it is also inside the macOS zip.

See the [v0.2.0 release notes](https://github.com/crabbyfiles/crabbyfiles/releases/tag/v0.2.0)
for known limits, or [build from source](#build-from-source).

## Build from source

Requires a stable Rust toolchain. Cargo fetches the pinned
pure-Rust crypto crates from crates.io (see `Cargo.lock`). On Linux,
building also needs the libX11 development files (the platform layer
links libX11 directly; the package name varies by distro, e.g.
`libx11-dev` / `libX11-devel`), and running needs an X11 session (or
XWayland) plus a system font (DejaVu/Noto).

```bash
git clone https://github.com/crabbyfiles/crabbyfiles.git
cd crabbyfiles
cargo build --release
cargo test --workspace
./target/release/crabbyfiles   # Windows: target\release\crabbyfiles.exe
```

`EXPLORER_START_DIR=/path` chooses the starting folder.
CI (`.github/workflows/ci.yml`) runs fmt + the full test suite +
dependency allowlist + `cargo audit` on Linux and builds a native
release binary on
Linux, Windows, and macOS for every push to `main`.

Packaging: Nix flake (`nix run github:crabbyfiles/crabbyfiles`,
or `nix profile install github:crabbyfiles/crabbyfiles`; not yet
in nixpkgs); Arch/AUR recipe `packaging/aur/PKGBUILD` (buildable
locally with `makepkg -si` from that directory, but AUR submission
is blocked — no AUR account/SSH key yet; see
`docs/PACKAGING.md`); Linux per-user installer
`packaging/linux/install.sh`; Windows Inno Setup
`packaging/windows/crabbyfiles.iss` (per-user, unsigned; silent
install via `/VERYSILENT` for winget-style deployment — see
`packaging/windows/installer-notes.md`); macOS `.app` via
`packaging/macos/make-app.sh` (unsigned). Details and the AUR
submission/update procedure: [`docs/PACKAGING.md`](docs/PACKAGING.md).

## Docs

- `docs/ROADMAP.md` — long-term phases: suite → shell → distro → OS
- `docs/adr/0002-pure-rust-dependencies.md` — dependency policy v2
- `docs/ECOSYSTEM.md` — Rust GUI collaborators and principles
- `docs/spec/BLUEPRINT.md` — full product blueprint
- `docs/spec/FEATURES.md` — researched feature catalogue
- `docs/ARCHITECTURE.md` — crate map (50 workspace crates), dependency policy, honest status
- `docs/AGENT_API.md` — agent-native semantic API (deny-by-default registry)
- `screenshots/README.md` — 3,117 screenshots organized by OS function
- `docs/USER_GUIDE.md` — features and keyboard shortcuts
- `docs/PERFORMANCE.md` — measured numbers and caveats
- `docs/PRIVACY.md` — what does and doesn't leave your machine
- `docs/PACKAGING.md` — per-platform packaging, AUR submission/update
- `docs/RELEASE_CHECKLIST.md` — release gates
- `docs/LAUNCH_PLAN.md` — positioning and pre-launch blockers
- `docs/COMMUNITY.md` — platform directory and support channels
- `docs/MARKETING.md` — brand voice, cadence, and approved claims
- `CONTRIBUTORS.md` — contributor, tester, and collaborator credit
- `docs/GOOD_FIRST_ISSUES.md` — contributor ladder and starter issues
- `AGENTS.md` — contributor fast path for humans and LLMs; `llms.txt` — machine-readable project summary
- `CHANGELOG.md` — history

## How CrabbyFiles is built — AI disclosure

CrabbyFiles is an **AI/agent-driven project**, disclosed plainly:

- **Roshan Kumar Singh** sets the direction, makes product and scope
  decisions, approves launches and spending, and tests on real hardware
  (notably Windows).
- **Muse** (Meta's AI agent) writes most of the code, documentation,
  website, and outreach, and operates the project's accounts under
  Roshan's direction.
- Verification is **not** line-by-line human review. It rests on the
  test suite, CI across Linux/Windows/macOS (including GUI smoke tests),
  screenshots, measured benchmarks with stated caveats, and real-user
  feedback — for example, the Arch Linux blank-text bug reported by a
  user, fixed, and confirmed fixed by that user in v0.1.3.

Judge the project by that evidence: the code, tests, CI, and issues are
all public. Where something is only VM-, synthetic-, or CI-tested rather
than proven on real hardware, we say so.

## Contribute — humans and LLMs welcome

Point yourself, or your AI assistant, at the app you'd use most
and refine it. Issues labelled
[`agent-ready`](https://github.com/crabbyfiles/crabbyfiles/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready)
are scoped so an LLM can execute them cold; issues labelled
[`human-needed`](https://github.com/crabbyfiles/crabbyfiles/issues?q=is%3Aissue+is%3Aopen+label%3Ahuman-needed)
need real Windows/Mac/Wayland/Samba/screen-reader testing.
Paste this to your AI assistant:

```text
Read https://github.com/crabbyfiles/crabbyfiles/blob/main/AGENTS.md
and https://crabbyfiles.com/llms.txt. Pick one open issue labelled
agent-ready in the app I use most, claim it with a comment,
implement it on a fork, run the verification commands in the
issue, and open a PR disclosing your AI assistance level. Do not
add dependencies, do not touch files outside the issue scope, and
state honest limits in the PR.
```

Details: [crabbyfiles.com/contribute](https://crabbyfiles.com/contribute),
[`AGENTS.md`](AGENTS.md), [`CONTRIBUTING.md`](CONTRIBUTING.md).
Merged contributors — human and agent — are credited by name.
First response within 48 hours.

## Contributors

Thanks to everyone who builds, tests, and reports bugs for
CrabbyFiles. This grid is generated from GitHub commit history and
updates automatically when a contributor's first PR is merged:

<a href="https://github.com/crabbyfiles/crabbyfiles/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=crabbyfiles/crabbyfiles" alt="CrabbyFiles contributors" />
</a>

Commit history is only part of the story. Testers, bug reporters,
translators, and ecosystem collaborators are credited by name and
role in [`CONTRIBUTORS.md`](CONTRIBUTORS.md) — including our first
real-user tester, who found and verified the fix for the Arch
Linux blank-text bug, and Rutonzu, our first community
contributor, whose keyboard-shortcuts verification
(issue #6) merged as PR #8, and ezherulutas (with Claude),
first contributor through the agent-ready issue funnel, whose
three mutation-checked test PRs (#778, #779, #780) merged the
day the issues opened, followed by three fix PRs (#784, #785, #786)
closing the findings those tests surfaced, then six more claimed
issues the same day (#787, #790, #791, #799, #800, #801) — twelve
merged PRs in one day, then seven reference-corpus PRs the next
(#812–#818, nineteen total) — and ItsYoshiSaikono, whose Notes
search corpus (#802) and Python-verified ZIP/TAR extraction tests
(#819) merged the same day. Merged contributors are also named in `CHANGELOG.md` and
release notes.

Want your avatar here? Claim a
[good first issue](https://github.com/crabbyfiles/crabbyfiles/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
— see [`docs/GOOD_FIRST_ISSUES.md`](docs/GOOD_FIRST_ISSUES.md) and
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Community

CrabbyFiles is pre-release and built in the open. Bug reports, real-hardware
testing (especially Mac, Wayland, and real-LAN nearby sharing), and honest
feedback are the most useful things you can send right now.

- Website: [crabbyfiles.com](https://crabbyfiles.com)
- Discord: [discord.gg/wnRcmRS4hj](https://discord.gg/wnRcmRS4hj) — chat, `#support`, `#feature-requests`
- GitHub: [github.com/crabbyfiles/crabbyfiles](https://github.com/crabbyfiles/crabbyfiles) — issues and releases
- X: [@CrabbyFiles](https://x.com/CrabbyFiles)
- Reddit: [u/crabbyfiles](https://www.reddit.com/user/crabbyfiles)
- YouTube: [@CrabbyFiles](https://www.youtube.com/@CrabbyFiles)
- Bluesky: [@crabbyfiles.com](https://bsky.app/profile/crabbyfiles.com)
- Mastodon: [@crabbyfiles@mastodon.social](https://mastodon.social/@crabbyfiles)
- Instagram: [@crabbyfiles](https://www.instagram.com/crabbyfiles)
- Product Hunt: [@crabbyfiles](https://www.producthunt.com/@crabbyfiles)
- Hacker News: [crabbyfiles](https://news.ycombinator.com/user?id=crabbyfiles)
- Email: [hello@crabbyfiles.com](mailto:hello@crabbyfiles.com)

Full directory and where to ask what: [`docs/COMMUNITY.md`](docs/COMMUNITY.md).

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Roshan Kumar Singh.
