# CrabbyFiles — User Guide

CrabbyFiles is a file explorer that looks and behaves the same on Windows,
Linux, and Mac, so switching systems doesn't mean relearning your file manager.
It is a single self-contained program: pure Rust on our own UI
engine, with audited pure-Rust cryptography — no C, no frameworks.
On Linux it needs libX11, a running X11 session (or XWayland), and a
system font (DejaVu/Noto).

> Status: unsigned pre-release 0.2.0 is available for Windows x64 and
> Linux x86_64, plus an unsigned macOS beta for Apple Silicon and Intel.
> See [Install](#install) for direct downloads and
> [Architecture](ARCHITECTURE.md) for platform verification status.

## Getting around

- **Sidebar** — quick access to Home, Desktop, Documents, Downloads,
  Pictures, Music, Videos, and the system root/drive.
- **Toolbar** — Back, Forward, Up, Refresh; an editable address bar; and a
  search box that filters the current folder as you type.
- **Address bar paths** — type or paste a path and press Enter: `~`,
  environment variables (`%USERPROFILE%`, `$HOME`), `file://` URLs,
  quoted paths, and paths relative to the current folder all resolve.
  A file path opens its folder with the file selected; a mistyped
  path suggests the nearest matching folder. Press Tab to complete
  the path (repeated Tab cycles through candidates and back to what
  you typed, Shift+Tab cycles in reverse); with no matching entry,
  Tab cycles folders from your address history instead.
- **Breadcrumbs** — click any segment of the path to jump there.
- **Tabs** — open folders in tabs, pin the ones you live in, reopen closed
  tabs, and pick up your session where you left off.
- **Dual pane** — two folders side by side for copy/move workflows.
- **Views** — four of them, switchable in the top bar (or Ctrl+1…4) and
  remembered between runs:
  - **List** — details with sortable Name/Type/Size/Modified headers.
  - **Grid** — icon tiles.
  - **Columns** (Miller) — one column per folder level; click a folder to
    drill in, ← goes back, and selecting a file shows its preview in the
    last column.
  - **Gallery** — a large preview with a filmstrip underneath; ←/→ (or the
    edge chevrons, or the mouse wheel) browses, double-click opens.
  Toggle hidden files from the header. Folders with 100,000 files stay
  scrollable — only visible rows are drawn.
- **Terminal** — Ctrl+` (or the *Term* button) opens a real shell in a
  bottom pane, starting in the current folder, with colors and scrollback
  (Shift+PageUp/PageDown or the wheel). Ctrl+` again hides it; the shell
  keeps running. On Linux/macOS it runs your `$SHELL`; on Windows
  it uses ConPTY with PowerShell by default (PowerShell 7 `pwsh`,
  then Windows PowerShell, then cmd), so `ls` and friends work.
  The Windows terminal has not yet been verified on real hardware.

## Working with files

- **Select** — click, Ctrl+click to toggle, Shift+click for a range,
  Ctrl+A for all. Arrow keys move the selection.
- **Open** — double-click or Enter.
- **Open with** — right-click a file → *Open with…* (or the command
  palette) to pick which app opens it. Candidates are ranked: your
  chosen default first, then the system default, recently used apps,
  and other apps that declare the type (discovered from `.desktop`
  files and `mimeapps.list` on Linux; on Windows/macOS the list is
  your defaults plus the system default). Tick *Always use for …*
  to make the choice the default for that type; defaults, recents,
  and always-ask types persist in `associations.txt` in the data
  dir. CrabbyFiles identifies files by both name and content:
  a file whose contents are executable code under a document name
  (say, `invoice.pdf` that is really a Windows program), a
  double extension (`invoice.pdf.exe`), an unknown type, or a
  type that runs code on double-click (`.exe`, `.bat`, `.ps1`,
  `.sh`, installers, …) opens the chooser with a warning instead
  of launching silently. The system default is always one row
  away in the chooser, so nothing becomes unopenable.
- **Copy / cut / paste** — Ctrl+C, Ctrl+X, Ctrl+V (also in the right-click
  menu). Paste, delete, and drag-and-drop run as background jobs in a
  queue with a progress dialog (overall + per-job bars, pause/resume/
  cancel; Esc hides it while jobs keep running). If a destination file
  already exists you're asked: Replace, Skip, or Keep both, optionally
  applied to all remaining conflicts. Settings → Behavior → **Verify
  copies** SHA-256-checks every copied file.
- **Undo / redo** — Ctrl+Z / Ctrl+Y undoes copy, move, delete-to-trash,
  and rename.
- **Rename** — F2 for one file; **Batch Rename** (right-click) for patterns
  like `{name}`, `{n:04}`, `{date}` with a live preview.
- **Delete** — Del sends to the Trash/Recycle Bin, never straight to gone.
  On Linux each file goes to its own volume's trash (the home
  trash for files on the home volume, the volume's
  `.Trash-<uid>` on other volumes), the same place GNOME/KDE
  would put it, so it shows in the Trash browser and in other
  file managers. Cleanup and duplicate-cleanup deletions route
  the same way. Setting `CRABBY_TRASH_DIR` pins deletes to one
  flat folder instead.
- **Trash browser** — command palette → *Open Trash* lists what
  is in the Trash (original location, deletion date, size),
  newest first. Enter/R restores (beside the occupant when the
  original spot is taken again), Del deletes forever and E
  empties the Trash, each only after a second confirming
  press. On Windows/macOS deletions go to the system Recycle
  Bin/Trash, which the browser states instead of listing.
- **This PC (drives)** — command palette → *This PC (drives)* lists
  every mounted volume with filesystem and a capacity bar (red
  under 10% free); Enter opens it, E ejects removable/optical
  media or unmounts other non-system volumes after a second
  confirming press. The system volume refuses.
- **New folder** — Ctrl+Shift+N.
- **Preview** — a details/preview pane for images, text, media metadata
  (EXIF/ID3/FLAC), PDFs, and hex; **Space** opens Quick Look.
- **Archives** — double-click a ZIP, TAR (`.tar`, `.tar.gz`, `.tar.xz`,
  `.tar.bz2`, `.tar.zst`), 7z, RAR5, or single-file `.gz`/`.xz`/`.bz2`/`.zst`
  to browse it as a virtual folder: folders show aggregated sizes,
  Enter/double-click opens a folder or extracts a file to temp and
  opens it (nested archives open in place), Backspace goes up, Esc
  closes, F5 re-reads the archive. Ctrl+F searches the whole
  archive by name/path (space-separated terms must all match;
  results show full in-archive paths, Enter lands on the first
  result, Esc returns to the folder you were in). Right-click
  inside for *Search in Archive*, *Go to Containing Folder*,
  *Extract
  Selected Here* (Ctrl+E), *Extract Selected to \<name\>/*, and
  *Extract All* variants (Ctrl+Shift+E). In a normal folder,
  right-click an archive for *Open Archive*, *Extract Here*, and
  *Extract to \<name\>/*; right-click any selection for *Compress to
  ZIP* or *Compress to TAR.GZ* (also in the command palette).
  Extraction overwrites same-named files; symlink/device entries are
  shown but never created. Archives are loaded into memory (512 MiB
  limit) and compress/extract run synchronously, so very large
  archives will pause the window. RAR5 and RAR4 archives browse and
  extract stored and compressed entries (solid, PPMd-block and
  VM-filter RAR entries report an honest unsupported error).
  Encrypted archives are supported: traditional ZipCrypto and
  WinZip AES ZIP, 7z AES-256 (including encrypted headers), and
  RAR5 AES-256 / RAR4 AES-128 entries prompt for the password in a
  masked dialog; the password is used for that operation only and
  is never persisted.
- **Find duplicates** — size-then-hash duplicate finder (right-click menu).
- **Disk usage** — treemap view of what's eating space.
- **Tags, labels, ratings** — right-click → *Tags & Rating…* assigns a
  Finder-style color label, a 0–5 star rating, and comma-separated tags
  to the selection (multi-select works; the dialog prefills what the
  selection shares). Colored dots and stars show next to names in list,
  grid, column, and dual-pane views. The sidebar **TAGS** section lists
  every tag with its count — click one to filter the current folder to
  items carrying it, click again (or *All items*) to clear. Metadata
  persists in the library sidecar (`library.toml` in the data dir,
  portable-mode aware) and follows renames.
- **Properties** — Alt+Enter (or right-click → *Properties*) opens a
  tabbed dialog. **General**: rename in place, type, location, size and
  size-on-disk (folder totals compute in the background), created /
  modified / accessed dates, link target, and Hidden / Read-only
  checkboxes. **Permissions**: owner and group names, read/write/execute
  checkboxes for owner/group/others plus setuid/setgid/sticky, the
  octal and symbolic mode, and what you can actually do with the item
  (Windows shows file-attribute checkboxes instead; ACL editing is not
  built yet). **Hashes**: SHA-256 and MD5 computed in the background
  with progress and cancel, copy buttons, and a verify field that
  checks a pasted digest. **Details**: MIME type, embedded metadata
  (EXIF / ID3 / FLAC / PDF), and your tags, rating, label, and comment.
  Edits are pending until **Apply** (or Enter); Esc discards them.
  Ctrl+1–4 switches tabs inside the dialog. Multi-select shows totals;
  rename, permissions, and hashes apply to single items.
- **Git badges** — in a Git work tree, changed items get a status pill
  (**M** modified, **A** added, **?** untracked, **R** renamed, **D**
  deleted, **U** conflict); folders aggregate the most severe badge
  inside them. Refreshed on navigation and F5; needs `git` on PATH.
- **Drag shelf** — Ctrl+Shift+D toggles a shelf panel for collecting
  files across folders: drag items onto it (dragging to the bottom edge
  reveals it), right-click → *Add to Shelf*, or drop files from another
  app onto it. Click chips to select a subset, right-click a chip to
  remove it, then **Copy Here** / **Move Here** into the current folder —
  or drag chips back out onto the listing to copy them there.
- **Drag out to other apps** — drag selected files (or shelf chips)
  past the window edge and drop them into another application (XDND on
  X11, `wl_data_device` on Wayland); the cursor shows whether the
  target accepts. Dropping files *in* from other apps works the same
  way, including onto the shelf. Copying also fills the primary
  selection, and middle-click pastes it. Large clipboard payloads use
  incremental (INCR) transfers on X11.
- **Paste clipboard as file** — Ctrl+Alt+V (or right-click menu) writes
  the clipboard into the current folder: an image becomes
  `Clipboard Image.png` (`.jpg`/`.bmp`/… by type), plain text becomes
  `Clipboard.txt`. A copied file list still pastes as files.
- **Search** — instant filename search with operators, e.g. `ext:pdf`,
  `size:>10mb`, `dm:today`, `!exclude`, `a|b`.
- **Search everywhere** — Ctrl+Shift+F searches your whole home folder
  from a persistent index that builds in the background on first launch
  (watch the status bar) and updates incrementally after that. Folder
  sizes are indexed too, so `size:>1gb folder:` finds space hogs.
  Enter opens a folder or reveals a file in its parent.
- **Content search** — the index also tokenizes small text, code, and
  markdown files (up to 1 MiB each), so `content:word` and
  `content:"exact phrase"` search inside files, ranked by match count
  with a highlighted snippet under each result. Camel-case and
  snake_case names are split, so `content:query` finds
  `parseQueryString`. Combine freely: `ext:md content:"launch plan"`.
- **Saved searches / collections** — in Search everywhere, Ctrl+S
  saves the current query as a named collection in the sidebar
  *SAVED SEARCHES* section (a smart folder: it re-runs live against
  the index every time you open it). Click to open, ✕ on hover to
  remove. A few defaults (Documents, Large files, Images) are seeded
  on first run. Collections persist in `library.toml` alongside tags.
- **Network locations** — sidebar *NETWORK → Connect…* (or command
  palette) browses SMB shares (`smb://server/share`), WebDAV, FTP,
  SFTP (`sftp://user@server/...`), and HTTP(S) directory listings
  in a virtual listing: Enter/double-click
  opens (files download to a temp folder first), Backspace goes up,
  Delete removes, Ctrl+Shift+N creates a folder, Ctrl+V uploads pasted
  local files, Esc disconnects. HTTP listings are read-only. Saved
  connections appear in the sidebar; **passwords are kept in memory for
  the session only and never written to disk**, so reconnecting after a
  restart asks again. SMB connections are signed whenever the server
  enables signing (including servers that require it) and encrypted
  when the session or share requires SMB 3.x encryption; the status
  line shows the dialect and signed/encrypted state. Settings →
  System can require SMB signing and/or encryption for every share,
  refusing connections that cannot do them.
- **Nearby sharing** — right-click → *Share Nearby…*: pick a nearby device,
  confirm the matching PIN on both ends, and transfer files over your
  local network at full speed, end-to-end encrypted. Works Windows↔Linux.
  While receiving, the dialog shows a **pairing QR code** (name, key
  fingerprint, address, and an expiring pairing token — not the PIN)
  the sender can scan instead of typing. The PIN and token rotate
  every 10 minutes and pairing locks for 5 minutes after 5 failed
  attempts; treat the QR like a credential until it rotates and do
  not share screenshots of it.
  Accepting a transfer **trusts that device's key** (trust on first use):
  trusted devices are badged in the list, can be allowed to **auto-accept**
  in Settings → Nearby, and if a known name ever presents a *different*
  key you get a loud key-mismatch warning. Transfers show progress with
  **Pause/Resume** (Ctrl+P) and **Cancel**; pausing holds the encrypted
  session, cancelling removes partial files.

- **Migration assistant** — on first run a four-step wizard helps you
  move in: (1) import bookmarked/pinned folders from Nautilus
  (`~/.config/gtk-3.0/bookmarks`), Dolphin (`user-places.xbel`), or a
  Windows Explorer `.reg` export you point it at (export the
  QuickAccess / User Shell Folders keys in regedit) — Windows paths
  are translated (`C:\Users\You\Documents` → `~/Documents`,
  `AppData\Roaming` → `~/.config`, other drives → `/media/you/D`);
  checked folders that exist are **pinned** in the sidebar *PINNED*
  section. (2) a Windows↔Linux path-equivalents table, (3) theme /
  accent / language, (4) optional default-file-manager and
  context-menu registration. Skip any time; reopen from the command
  palette (*Migration Assistant…*). Pin/unpin any folder later via
  right-click → *Pin / Unpin in Sidebar*.
- **Compare / sync folders** — right-click → *Compare / Sync
  Folders…* (or command palette; two selected folders, or current +
  dual pane, prefill the sides). The diff lists only-left / only-right
  / changed / same (optionally SHA-256 content comparison). Pick a
  direction (left→right, right→left, both ways), optionally *Delete
  extras (mirror)*, review the plan counts, then *Execute sync*.
  Deletes are permanent (not Trash) and need a second confirm click;
  both-ways conflicts are listed and skipped, never auto-resolved.
  Names that are not valid UTF-8 (legacy-encoded volumes) are compared
  and synced byte-exactly; they display percent-escaped (for example
  `bad-%FF.txt`) so distinct byte names never merge.
- **Auto-organize** — right-click a folder → *Auto-Organize Folder…*:
  toggle rule presets (Images → `Pictures/{year}`, Documents, Audio,
  Video, Archives, Installers, Code, Screenshots, old files, or
  by-extension), optionally recursive, *Preview plan* to see every
  move, then *Execute moves*. Collisions are unique-ified
  (`file (1).ext`), never overwritten; unmatched files are left alone.

## Keyboard shortcuts

Explorer shortcuts, verified against the app (issue #6). `Ctrl` is
the primary modifier; the Meta/Cmd key is accepted in its place.
Most shortcuts act on the file list and do nothing while a text
field, dialog, or the terminal pane owns the keyboard, except where
noted.

| Shortcut | Action |
|---|---|
| Ctrl+L | Focus address bar (selects all) |
| Ctrl+F | Focus search (current folder) |
| Ctrl+Shift+F | Search everywhere (global index) |
| Ctrl+S (in Search everywhere) | Save search as collection |
| Ctrl+T / Ctrl+W | New tab / close tab |
| Ctrl+Shift+T | Reopen last closed tab |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab |
| Ctrl+Shift+P | Command palette |
| Ctrl+A | Select all |
| Ctrl+C / Ctrl+X / Ctrl+V | Copy / cut / paste |
| Ctrl+Shift+C | Copy path |
| Ctrl+Shift+N | New folder |
| Ctrl+H | Show/hide hidden files |
| Ctrl+Shift+V | Toggle preview pane |
| F2 | Rename |
| F5 | Refresh |
| F6 | Switch pane (turns dual pane on if it was off) |
| Tab / Shift+Tab | Move keyboard focus between controls |
| Space | Quick Look (or activate the focused control) |
| Enter | Open selection (or activate the focused control) |
| Backspace | Up one folder |
| Alt+↑ | Up one folder |
| Alt+← / Alt+→ | Back / forward in tab history |
| Delete | Move to Trash (asks first if confirm-delete is on) |
| ↑ / ↓ (Shift extends) | Move selection |
| PageUp / PageDown (Shift extends) | Move selection by 10 |
| Home / End (Shift extends) | First / last item |
| Ctrl+1 / Ctrl+2 / Ctrl+3 / Ctrl+4 | List / Grid / Columns / Gallery view |
| Ctrl+` | Toggle terminal pane |
| Ctrl+, | Settings |
| Ctrl+Shift+D | Toggle drag shelf |
| Ctrl+Alt+V | Paste clipboard as file |
| Alt+Enter | Properties dialog |
| ← / → | Move selection (grid/gallery); back / drill in (columns) |
| Esc | Close dialog/overlay, clear search or keyboard focus; quit when nothing is left to clear |
| Ctrl+Z | Undo file operation (text fields: text undo) |
| Ctrl+Shift+Z / Ctrl+Y | Redo file operation (text fields: text redo) |
| Type letters | Type-ahead select in the file list |
| Alt+letter | Access keys focus controls (see `docs/ACCESSIBILITY.md`) |

Contextual shortcuts: while browsing inside an archive,
Ctrl+F searches the whole archive, Ctrl+E extracts the
selection, Ctrl+Shift+E extracts everything, Esc leaves
search results first and otherwise closes the archive. While connected to a network share,
Esc disconnects. In Quick Look, ←/→/↑/↓ move between items and
Space/Enter/Esc close it.

In text fields: Home/End, Shift+arrows to select, Ctrl+A select all,
Ctrl+Z/Ctrl+Y text undo/redo.

## Settings

Press **Ctrl+,** (or the ⚙ button, the command palette, or right-click →
*Settings…*). Changes apply immediately and save automatically:

- **Appearance** — Light / Dark / System / Glass theme (System follows
  your OS; Glass adds translucent chrome with opaque Settings,
  dialog, and menu panels so text stays readable),
  accent color, density (Compact / Comfortable / Spacious), font size,
  preview pane, dual pane, and **language** (System, English, Español,
  Français, Deutsch, Русский, 日本語, العربية). The main interface —
  sidebar, toolbar, menus, status bar, Settings — is translated, counts
  pluralize correctly, and sizes/dates/numbers use your locale's format.
  Arabic also mirrors the layout right-to-left (sidebar on the right).
  Deeper dialogs (nearby, network, properties, …) are still English for
  now. `CRABBY_LANG=es` in the environment overrides for one run.
- **Behavior** — show hidden files, confirm before moving to trash,
  verify copies, open items with a single or double click, and
  **Reduce motion** (hover/highlight states change instantly instead
  of fading; defaults from your OS animation preference).
- **Speed test** — command palette → *Speed Test…* (or right-click
  empty space → Tools → *Speed Test…*) measures folder open with
  100,000 synthetic entries, name search, and small-file copy on
  your machine. Fixtures are created in a temp folder and deleted;
  the dialog explains the warm-cache methodology and can copy the
  results (with methodology) to the clipboard.
- **Nearby** — device name shown to nearby devices, visibility
  (Everyone / Trusted only / Hidden — only Everyone announces on the
  network; manual address + PIN / pairing QR always works), the folder
  received files land in (blank = the folder you're looking at), and the
  **trusted devices** list: per-device auto-accept toggle and Remove.
- **Index** — search-index roots and excluded folders (comma-separated,
  `~` = home; blank roots = home), with *Apply & reindex*.
- **System** — shell integration, all off by default and fully
  reversible: *Default file manager* (folders open in CrabbyFiles), *Context menus* ("Open in CrabbyFiles" in
  Nautilus/Dolphin/Nemo on Linux, Windows Explorer on Windows),
  and on Windows *Thumbnail + preview handlers* (Explorer
  thumbnails via `crabby_shell.dll` beside the exe, included in
  the installer/zip; the toggle is hidden if the DLL is
  missing). The preview handler is implemented but not yet
  verified on real Windows. The same registration is available headlessly:
  `crabbyfiles --register-shell`, `--unregister-shell`,
  `--shell-status`. Details and exact files/registry keys:
  `docs/SHELL_INTEGRATION.md`. On Windows, Delete moves items to
  the real Recycle Bin. **GPU acceleration** (Auto / On / Off)
  presents frames through a Vulkan swapchain when a GPU/driver is
  available and falls back to CPU presentation otherwise;
  `CRABBY_GPU=0|1|auto` in the environment overrides for one run.
  Native Wayland sessions currently present on CPU (XWayland uses
  the GPU path).
- **About** — version, update controls (below), settings/data
  locations, portable-mode status, crash-log location.

## Plugins

Plugins are WebAssembly modules with a TOML manifest, run in a
built-in sandbox with capability permissions (a plugin can only do
what it declares and you grant). Install by copying a plugin folder
(`plugin.toml` + `plugin.wasm`) into
`~/.config/crabbyfiles/plugins/` (Windows:
`%APPDATA%\CrabbyFiles\plugins\`; portable mode:
`crabbyfiles-data/plugins/`), then run **Reload Plugins** from
the command palette. Plugin commands appear in the palette as
"<Plugin Name>: <Command>". Plugins get **no permissions until you
allow them** in the first-run consent prompt; the decision is saved
in `grants.toml` in the plugins folder, which can also restrict
each plugin to a subset of what it requests. Full ABI and an example
plugin: `docs/PLUGINS.md` and `examples/hello-plugin/`.

## Updates, crashes, and privacy

- **Updates** — Settings → About has *Check for updates*, an opt-in
  *Check on startup* toggle (off by default), and the update-server
  (signed manifest) URL. Honest current state: **no update server
  exists yet** in pre-release builds, so checks say exactly that.
  When a server is configured, the manifest is fetched over HTTPS
  and must carry a valid Ed25519 signature from the key pinned in
  the app; the download must match the signed SHA-256 before it is
  staged, and it installs on restart (the old binary is kept as
  `.old` until the following start). Details: `docs/UPDATES.md`.
- **Crash recovery** — if CrabbyFiles ever exits uncleanly
  (crash, kill, power loss), the next start offers *Restore
  previous session?* with your tabs and panes. A crash log is
  written locally to the data folder's `crashes/` directory.
- **Privacy** — no telemetry, no analytics, no crash uploads.
  The network is used only for things you start: nearby sharing,
  network locations you connect to, and update checks you enabled.
  See `docs/PRIVACY.md`.

Settings live in `~/.config/crabbyfiles/settings.toml` on Linux
(`%APPDATA%\CrabbyFiles\settings.toml` on Windows); the search index
and other data live in `~/.local/share/crabbyfiles/`. Unknown keys in
the file are preserved.

**Portable mode:** put a `portable.txt` file beside the executable (or set
`CRABBY_PORTABLE=1`) and config + data move to a `crabbyfiles-data/`
folder beside the executable instead — handy for a USB stick.

## Install

Choose the standalone file manager or the full suite for your platform:

| Platform | Crabby Files | Full suite |
|---|---|---|
| Windows x64 | [`crabby-files-0.2.0-windows-x64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-windows-x64.zip) | [`crabby-suite-0.2.0-windows-x64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-windows-x64.zip) |
| Linux x86_64 | [`crabby-files-0.2.0-linux-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-files-0.2.0-linux-x86_64.zip) | [`crabby-suite-0.2.0-linux-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-linux-x86_64.zip) |
| macOS Apple Silicon | [`crabbyfiles-macos-arm64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabbyfiles-macos-arm64.zip) | [`crabby-suite-macos-arm64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-arm64.zip) |
| macOS Intel | [`crabbyfiles-macos-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabbyfiles-macos-x86_64.zip) | [`crabby-suite-macos-x86_64.zip`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-x86_64.zip) |

For other standalone apps, see the [README download table](../README.md#download).
There is no published Windows installer for this version. Verify the
zip before extracting and running it against [`SHA256SUMS.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS.txt)
(Windows/Linux), [`SHA256SUMS-macos-arm64.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-arm64.txt) (macOS Apple Silicon), or
[`SHA256SUMS-macos-x86_64.txt`](https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-x86_64.txt) (macOS Intel). Use
`sha256sum <asset>` on Linux, `Get-FileHash .\<asset> -Algorithm SHA256`
in PowerShell, or `shasum -a 256 <asset>` on macOS. If the hash does not
match, download the same asset again instead of running it. A matching
checksum does not replace code signing.

On macOS, the beta is unsigned, not notarized, and not verified on a
real Mac. Move the app to Applications and right-click → Open on first
launch. See the [macOS install guide](../packaging/macos/INSTALL-MACOS.md).

To build and install from a checkout instead:

- **Linux:** Build with stable Rust and the libX11 development files.
  Run `cargo build --release && packaging/linux/install.sh` to install
  to `~/.local`. X11/XWayland and a system font are required at runtime.
  Use `--uninstall` to remove it or `--context-menus` to add
  Nautilus/Dolphin/Nemo entries.
- **Windows:** Build the unsigned Inno Setup installer locally using
  [the Windows installer notes](../packaging/windows/installer-notes.md).
- **macOS:** Build the unsigned `.app` with
  `packaging/macos/make-app.sh`. Gatekeeper may warn; real-Mac
  verification is pending. See the [macOS build and install guide](../packaging/macos/INSTALL-MACOS.md).
