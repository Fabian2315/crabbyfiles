# Crabby Shell

Taskbar, start-menu launcher, task manager, control center,
notification center, clipboard history, calculator and PNG
screenshot on the Crabby UI engine. Linux-first (`.desktop`
discovery, `/proc` processes).

Honest limits:

- Running-window list needs a WM protocol; the taskbar shows
  pinned + launched-this-session apps.
- Screenshot captures the shell's own framebuffer (desktop
  view), not other windows, until a real capture backend lands.
  Files are created `0600` and never overwrite.
- Clipboard history is in-memory, captured on demand via the
  platform clipboard. Sensitive-looking entries are masked in
  the panel and in agent lists; clicking still copies the real
  entry back. Detection is heuristic and cannot catch
  everything (a short plain password will not be masked).
- Notifications carry at most 3 validated action buttons.
  Action ids are opaque identifiers the host dispatches —
  never shell commands, paths or URLs.
- Tray: real StatusNotifierItem/Watcher over the session bus
  (shared `crabby-quicksettings` transport; `CRABBY_SHELL_SNI=0`
  disables). `IconPixmap`/`AttentionIconPixmap`/
  `OverlayIconPixmap` decode (bounded `a(iiay)` ARGB32,
  best-size candidate, stored at most 64px) and render for
  real on the taskbar/overflow; initial tiles are the
  fallback when no usable pixmap arrives. Click activates,
  right-click sends ContextMenu.
- Accessibility/input settings are applied to Crabby's own
  chrome (sticky/filter/mouse keys, dwell, pointer mapping,
  contrast/text/cursor/focus presentation, colour filters,
  magnifier, captions/announcer, on-screen keyboard) via
  `src/a11y_input.rs`. Speech recognition/synthesis are external:
  `crabby-shell voice-command` is the transcript dispatch surface.
- Unity LauncherEntry signals drive taskbar badges/progress;
  the DND schedule and Start pins/recommended persist in the
  data dir and are honoured live.
- The agent API (`src/agent.rs`) is a library facade with
  permissions, confirmation and audit — including separate
  `can_read_sensitive` and `can_screenshot` permissions, both
  off by default. It is not a network or MCP endpoint until a
  suite agent bus with caller authentication and real human
  confirmation exists.

Layout:

- `lib.rs` — app discovery, config, notifications, clipboard
  history + masking, calculator, screenshot PNG.
- `agent.rs` — semantic facade: masked notification/clipboard
  /app lists, evaluate, post/dismiss/activate notifications,
  clear clipboard, launch by name (argv returned to host),
  screenshot authorisation. Audit ring capped at 1000 entries
  with a dropped counter.
- `settings.rs` — control-center settings model/backends.
- `main.rs` — rendering and input; headless QA via
  `CRABBY_SHELL_RENDER=/path/out.ppm` and `CRABBY_SHELL_VIEW=`.
- `taskbar_pins.rs` / `notification_center_model.rs` /
  `settings_profiles.rs` (Leap-4) and `start_menu_model.rs` /
  `system_tray_model.rs` / `lock_screen_policy.rs` /
  `settings_change_history.rs` (Leap-5) — pure policy/model
  layers (pins/badges/jump lists, notification grouping,
  profiles/per-display, Start pins/folders/recommended/search
  ranking, tray overflow/clock agenda/DND, lock policy,
  settings journal undo/redo/diff/redacted export). They are
  library models the shell integrator wires to rendering and
  platform backends; they execute nothing and open no paths
  from stored ids. Lock policy is fail-closed: only an explicit
  authenticator success from a configured, available method
  unlocks, no credential material is stored, and previews
  default hidden. Real compositor lock, PAM/Windows Hello,
  tray protocol (StatusNotifier) and GUI wiring are still owed
  and are not claimed by these models.
