# Crabby Terminal

Tabbed terminal for PowerShell and bash on Crabby's own UI
engine — small, fast, no webview. Tier 1 standalone app;
manifest: `apps/terminal/app.toml` (schema:
`docs/APP_MANIFEST.md`), crate: `crates/crabby-terminal`,
binary/package id: `crabby-terminal`.

## What it does

- Real PTY tabs (forkpty on Linux/macOS, ConPTY on Windows):
  PowerShell and bash profiles on every OS; a profile that is
  not installed opens an explanatory tab instead of silently
  substituting another shell.
- Full VT grid: truecolor, scrollback with find
  (case/whole-word), split panes, drag/block selection,
  bracketed paste, sixel/kitty/iTerm2 inline images,
  shell-integration prompt marks, clickable links/paths.
- Session layout, font size and theme restore on start from
  an owner-only, bounded session file; profile import
  (report-only) from Windows Terminal / alacritty / kitty
  configs via `--import-profiles`.
- Chrome localized en/fr/de/es (`--locale`,
  `CRABBY_TERMINAL_LOCALE`, `CRABBY_LOCALE`, `LC_ALL`/`LANG`;
  unsupported `--locale` exits 2); shell output, profile
  names and engine diagnostics stay as written.
- Agent verbs (`terminal.health`, `terminal.list_profiles`,
  `terminal.list_tabs`, `terminal.read_output`,
  `terminal.read_scrollback`, `terminal.activate_tab`,
  `terminal.scroll_tab`, `terminal.close_tab`,
  `terminal.open_tab`, `terminal.run_argv`): health/metadata
  are read-gated counts and labels only (titles/cwd need the
  output grant), output reads are sensitive-gated and
  audited, and open/run/close need explicit confirmation of
  the exact argv. Shell-string execution, keystroke
  injection and settings changes are never offered to
  agents.

## Use

These are the defaults declared in
`crates/crabby-terminal/src/keybindings.rs`. `Ctrl` means Control
on every OS, including macOS; Cmd/Meta is a separate modifier.
The table applies with typing focus in the terminal; open cards
and chrome focus handle some keys first. See the platform limits
below for punctuation shortcuts.

| Shortcut | Action |
|---|---|
| Ctrl+Shift+T | Open a tab with the OS default profile (PowerShell on Windows, bash elsewhere) |
| Ctrl+Shift+W | Close the active tab; closing the last tab exits |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab, wrapping |
| Alt+1 through Alt+9 | Activate the numbered tab if it exists; Alt+9 means the ninth tab |
| Ctrl+Shift+U | Reopen the last closed tab at its old position with a fresh shell; process and scrollback are not restored |
| Ctrl+Shift+D | Duplicate the focused pane's profile and directory into a new tab with a fresh shell |
| Ctrl+Shift+R | Rename the focused pane's title; submitting an empty name clears the custom title |
| Ctrl+Shift+F | Toggle find in the active tab (the primary pane when split) |
| Ctrl+Shift+L | Cycle Dark → Glass → Light → Dark |
| Ctrl+Shift+O | Copy the focused pane's last command output using OSC 133 shell-integration marks; missing output/marks produce a notice |
| Ctrl+Shift+E | Export the focused pane's transcript to a new file in its working directory |
| Ctrl+Shift+C | Copy the current text or block selection; no selection produces a notice |
| Ctrl+Shift+V | Paste clipboard text into the focused pane |
| Ctrl+= / Ctrl+- / Ctrl+0 | Increase / decrease font size by one, or reset it |
| Ctrl+, | Toggle settings |
| Ctrl+Shift+X | Close the secondary split pane, regardless of which pane has focus |
| Ctrl+Up / Ctrl+Down | Reveal an OSC 133 prompt mark: Ctrl+Up chooses before the pane bottom; Ctrl+Down after its top |
| Shift+PageUp / Shift+PageDown | Scroll the focused pane up / down by one pane height |
| Alt+Shift+= | Toggle a side-by-side split, or reorient an existing split |
| Alt+Shift+- | Toggle a stacked split, or reorient an existing split |
| Ctrl+Shift+B | Toggle a bookmark at the focused pane's cursor line when live, or its top visible line when scrolled back |
| Ctrl+Shift+] / Ctrl+Shift+[ | Next / previous bookmark, wrapping |

Repeating a split shortcut in the same orientation closes the
secondary pane. Pasting uses bracketed paste only when the pane's
program enabled it; otherwise multiline text can run commands,
and the terminal shows a notice.

### Customize shortcuts

Put `keybindings.conf` beside the session file, or set
`CRABBY_TERMINAL_KEYBINDINGS` to its path (`off` disables loading
overrides). Each line is `action = chord`; blank lines and `#`
comments are supported. For example:

```text
find = Ctrl+Alt+F
paste = none
```

An override replaces that action's default chords; `none` unbinds
it. Action names are listed in `keybindings.rs` (`Action::name`).
Shell control keys such as Ctrl+C, Ctrl+D and Ctrl+Z are reserved.
Invalid, shell-reserved or colliding overrides are dropped. The
first configuration problem is shown in the status bar. Defaults
remain unless a valid override or explicit unbind replaces them.

## Honest limits

- Windows does not yet map punctuation key events to these
  shortcuts: `Ctrl+=`, `Ctrl+-`, `Ctrl+,`, `Alt+Shift+=`,
  `Alt+Shift+-`, `Ctrl+Shift+[` and `Ctrl+Shift+]`. They are
  declared defaults, but ordinary Windows punctuation keys cannot
  dispatch them.
- X11 supplies shifted punctuation, while the terminal does not
  fold `{`/`}` into `[`/`]`. Bookmark-jump shortcuts therefore
  depend on the keyboard layout and need real-layout verification.
- Real-Windows ConPTY + PowerShell verification still owed;
  macOS PTY/resize/signal proof also owed. No real-Windows
  or Mac claims from VM/CI evidence.
- Not yet released as a standalone download; no signing or
  store submission claimed. Associations are
  proposed-owner-confirm with `default_for = []`: a terminal
  claims no file types, and scripts are never executed by
  double-click through Crabby Terminal.
- Screen-reader proof with a real AT still owed;
  native-speaker review of fr/de/es chrome still owed.
