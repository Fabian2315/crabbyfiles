# CrabbyFiles guest agent — guest-side install

`crabby-guest-agent` runs **inside a Linux guest** and serves
the seamless-VM guest-agent protocol (windows, clipboard,
heartbeat, file transfer, drag-drop names, window control) to the host over the virtio-serial port
`org.crabbyfiles.guest-agent.0`. See
`docs/COMPATIBILITY.md` for the protocol and the honest
capability model: heartbeat is always real; windows and
clipboard are offered only when their seam files are
maintained. On X11 guests the agent enumerates windows and
reads/serves the clipboard natively (EWMH and the selection
protocol over the display socket), and on wlroots Wayland
guests enumerates windows (foreign-toplevel) and
reads/serves the clipboard (data-control) natively over
the compositor socket; clipboard contents are never
invented.

## Pieces

- `crabby-guest-agent` — the agent binary (second bin target
  of `crates/crabby-compat`). Dry run unless `--execute`;
  `--probe` reports the guest environment.
- `crabby-guest-sync.sh` — the seam operator. On X11 and
  wlroots Wayland it runs the agent's native enumerators
  (`feed --from x11` / `--from wayland`, real focus, no
  `wmctrl`/`swaymsg` needed); it also runs the native
  clipboard client (`clipboard --from x11` / `--from
  wayland` intake; host seam changes are served by a
  background agent process owning the selection, replaced
  whenever the seam changes); on
  Sway/Hyprland it pipes real enumerator output
  (`swaymsg -t get_tree`,
  `hyprctl clients -j`) into the agent's bounded feed
  producer, pipes clipboard-reader output (`xclip`,
  `xsel`, `wl-paste`) into the clipboard bridge, and applies
  host-originated seam changes with the matching writer.
  Fixed argv only — no eval, and the bridge's printed apply
  plan is validated but never executed as a shell string.
  A private last-applied copy prevents host/guest echo
  loops. Clipboard contents are never printed. It also
  syncs the drag-drop watched directory by name and
  applies host window focus/close requests from
  `window-control.seam`: the x11 feed applies natively
  via the agent (`window-control --apply x11`, EWMH
  client messages, no `wmctrl` needed), the wayland feed
  applies natively title-matched via the agent
  (`window-control --apply wayland --request focus:ID
  --title TITLE`, exact unique title match, since handle
  ids are connection-local), the hyprland feed applies
  title-matched via the agent
  (`window-control --apply hyprland --request focus:ID
  --title TITLE --hyprctl-bin PATH`, exact unique title
  match against a fresh `hyprctl clients -j`, dispatched
  by address, since feed ids are folded 64-bit
  addresses), the wmctrl feed via `wmctrl`, and the sway
  feed via `swaymsg`, where the feed id maps directly to
  the control tool.
- `systemd/crabby-guest-agent.service`,
  `systemd/crabby-guest-sync.service` — **user** units
  (never run these as root; the clipboard and window list
  belong to the graphical session). Seam state lives in
  `$XDG_RUNTIME_DIR/crabby-guest` at mode 0700, seam files
  0600. The agent unit also enables file transfer:
  host files land in
  `~/.local/share/crabby/guest-agent/files-inbox` (never
  overwriting an existing name), and regular files placed
  in `~/.local/share/crabby/guest-agent/files-outbox` are
  offered to the host and renamed `.sent` once the host
  confirms storage.

## Install (inside the guest)

```sh
cargo build --release -p crabby-compat --bin crabby-guest-agent
sudo install -m 0755 target/release/crabby-guest-agent /usr/local/bin/
sudo install -D -m 0755 packaging/guest-agent/crabby-guest-sync.sh \
    /usr/local/lib/crabbyfiles/crabby-guest-sync.sh
mkdir -p ~/.config/systemd/user
cp packaging/guest-agent/systemd/*.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now crabby-guest-agent.service crabby-guest-sync.service
```

The sync script auto-detects sway/Hyprland/wayland/x11 and
native-wayland/native-x11/xclip/xsel from the session
environment (`--clipboard wl` forces the piped
wl-paste/wl-copy path).
Override with a drop-in (`systemctl --user edit
crabby-guest-sync.service`) passing explicit flags, e.g.
`--feed sway --clipboard wl`, or `--feed none` /
`--clipboard none` to disable a seam (the matching cap is
then simply not offered).

One-shot check without systemd:

```sh
crabby-guest-sync.sh --once            # dry run: prints the plan
crabby-guest-sync.sh --once --execute  # one real sync cycle
crabby-guest-agent --probe
```

Note: with a native clipboard (`x11`/`wayland`),
`--once --execute` leaves a background serve process
owning the selection (up to its 24 h serve window, like
`xclip -i` forking). No pid is recorded; the next apply
takes ownership and the stale server exits on
SelectionClear, but until then it can outlive the seam it
serves if nothing else takes the clipboard. The loop
mode tracks and restarts its serve process if it dies.

Seam state is fail-closed: state/agent/tool paths must be
canonical absolute paths with no symlinked component, seam
files swapped for symlinks or non-regular files mid-loop
refuse the cycle, a malformed `window-control.applied`
refuses instead of replaying requests, and a duplicate
feed id resolves to no title (counted unapplied) rather
than a first-wins guess.

## Honest limits

- Evidence is fixture enumerator/clipboard bytes and fake
  tools in `packaging/test-packaging.py`; no live QEMU
  guest, real `wmctrl`/`swaymsg`/`hyprctl`, or real
  clipboard tool run has been verified yet (owed in
  `docs/TESTING_BACKLOG.md`).
- Drag-and-drop is names only: the sync loop offers files
  placed in the watched drop directory by base name and
  records host offers in `received.names`; contents are
  never materialized through this seam and no real
  file-manager drag events are captured.
- Window control is best effort: native Wayland handle
  ids are connection-local and Hyprland feed ids are
  folded 64-bit addresses, so wayland- and hyprland-feed
  requests apply title-matched only (exact unique title;
  zero/duplicate matches are refused inside the agent,
  still exit 0, and ids absent from the feed or with an
  empty title are counted unapplied, never guessed at).
  The host confirms via the focus/close announcements
  that follow an applied request. The native X11 and
  Wayland applies and the Hyprland title-matched apply
  have fixture/fake-agent evidence only; no live QEMU
  guest, real window manager, real compositor, or live
  Hyprland guest run has been verified yet.
- File transfer evidence is fixture files and socket hosts
  only; no live guest channel has carried a file yet.
- The native enumerators cover X11/EWMH and wlroots
  Wayland (foreign-toplevel) guests and the native
  clipboard covers X11 and wlroots Wayland
  (data-control) guests; compositors without those
  globals (GNOME/KDE) get an honest error naming the
  gap. No live guest display session has been verified
  yet — evidence is fixture X/Wayland servers in the
  unit tests.
