# Crabby Notifications

Standalone notification center for the Crabby suite: grouped
inbox, urgency, actions, snooze, expiry, history, per-app
permissions and focus / do-not-disturb modes — on the shared
Crabby UI engine (own platform/render/text/theme crates, pure
Rust, no frameworks, no webview, no new dependencies, no
emojis).

It is a member of the root workspace and wired into the agent
bus (`notifications.*`, including `post` and `health`).

## Run

```sh
cargo run --manifest-path crates/crabby-notifications/Cargo.toml
cargo run --manifest-path crates/crabby-notifications/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-notifications/Cargo.toml -- --store ~/notifications.crabby
cargo run --manifest-path crates/crabby-notifications/Cargo.toml -- --theme glass --dialog details --render out.png
CRABBY_NOTIFICATIONS_RENDER_STATE=history cargo run --manifest-path crates/crabby-notifications/Cargo.toml -- --theme dark --render out.png
```

Render states (`history`, `apps`, `dnd`) drive the frozen
demo through the real tab/toggle/focus paths for the
screenshot gallery; unknown names leave the demo untouched.

Inbox, history, permissions and focus settings persist to the
shared store (atomic write-temp-then-rename): `--store PATH`,
`$CRABBY_NOTIFICATIONS_STORE`, or the default
`~/.local/share/crabby/notifications.crabby`. The GUI,
`--serve-dbus` and `--post` all use that one file. Long-lived
holders (GUI, `--serve-dbus`) fingerprint the file and
three-way merge external writes in before saving, preserving
unsaved local edits; a corrupt/unreadable newer store fails
closed (no save) instead of being overwritten. All writers
serialize on an advisory lock file (`notifications.crabby.lock`
beside the store, held across load/merge/save, 5s bounded
wait then fail closed), so concurrent posters cannot lose
each other's writes in a check-to-rename race. `--demo` seeds
clearly labelled sample notifications and never touches a store.

## Posting from apps

Suite apps post through `crabby_notifications::Poster`
(in-process) or `post_to_store` (cross-process), or the CLI:

```sh
crabby-notifications --post --app-id crabby-backup \
  --app-name "Crabby Backup" --title "Snapshot verified" \
  --body "Integrity check passed" --urgency low --group job-1
crabby-notifications --summary   # counts only, no bodies
crabby-notifications --dump-a11y # semantic accessibility tree
```

Same app+group+title reposts within 60s coalesce in place.
Delivery still obeys per-app prefs and focus/DND. Chrome
localizes with `--locale en|fr|de|es` (content untranslated).

## Hardening (Leap-4)

Every ingress is bounded and panic-free on hostile input:
post/agent/D-Bus/CLI fields are capped before cloning (title
120, body 1000, actions 5, app id 128 chars; D-Bus action and
hint arrays truncated), control/bidi/invisible-tag characters
are stripped, and all time arithmetic is checked/saturating
(extreme timestamps, TTLs and snoozes cannot overflow). The
store parser caps file size (4 MiB), line length and field
counts, dedupes permission rows (first row wins, so a crafted
duplicate cannot unblock an app), clamps timestamps to
1970-2100, and skips malformed lines; serialization is capped
to the same counts the loader accepts, and `save` refuses to
write a store `load` would reject. Writes are atomic
(create-new 0600 temp + rename + fsync, symlinked store
parents refused; load is no-follow/non-blocking regular-file
only, first focus record wins, unknown source/urgency rows
are dropped rather than relabelled/escalated). Writers hold
the advisory store lock file (`<store>.lock`, 0600,
no-follow, symlink/fifo refused, never deleted, kernel
released on process death) across the whole
load/merge/fingerprint-check/rename sequence — `--post`,
the GUI and `--serve-dbus` alike — closing the former
check-to-rename race window between cooperating writers;
the fingerprint re-check + bounded retry remain as defence
against non-cooperating writers (old binary, hand edit),
and the GUI / `--serve-dbus` still merge external writes
three-way (deletion wins, permission/focus conflicts
resolve restrictively, id collisions keep both rows)
instead of load-once/save-blindly.
D-Bus `Notify`/`CloseNotification` require the
bus-authenticated unique sender, and only the creating
connection may replace or close its notification. A new
notification's claimed `app_name`/`desktop-entry` is
verified against the sender connection's bus-reported PID
(`GetConnectionUnixProcessID`) and executable
(`/proc/<pid>/exe`, start-time checked): only an exact
executable-name match keeps the claimed app identity and
its permission row. Mismatches, known proxies/interpreters
(`notify-send`, `python3`, portals) and unavailable
credentials are delivered under an `unverified-<exe>` app
id with `(unverified)` in the display name — never
inheriting the claimed app's focus/banner privileges. Queues are
capped everywhere: inbox 200, history 500, permissions 512,
schedules 16, banner queue 64, audit ring 1000, D-Bus event
log 256 / pending signals 1024. Audit and D-Bus event logs are
redacted (ids, app slugs and deliveries only — never titles,
summaries or bodies), agent search requires a non-empty query
and caps results, and `list_redacted` exposes metadata only.
Truncation/mutation sweeps over the store format run in tests.

## Window

Light, Dark and Glass themes (glass chrome only; dialogs and
the banner toast are opaque in every theme). Tabs:

- **Inbox** — notifications grouped by app, urgency stripe
  and chip, action buttons, snooze 15m, dismiss, details
  dialog; left column has the focus mode switch
  (Off / Do not disturb / Focus), quiet-hours toggle,
  summary counts, send-test, mark-all-read and clear-all
  (with a confirmation dialog that can keep critical items).
- **History** — closed items with close reason (dismissed,
  expired, cleared, action, suppressed), clearable behind a
  confirmation.
- **Apps** — per-app toggles: allowed, banners, banners in
  Focus, keep history, digest (opt an app out of the
  silenced-notification summary), sound (banner silently;
  see the sound rule below). The details dialog shows the
  sound decision recorded for that item.
- **Platform** — honest bridge status (see below).

Keyboard: Tab cycles tabs, Up/Down move selection, Enter
opens details, Delete dismisses, Esc closes dialog/toast.
Mouse wheel scrolls lists.

## Model rules

- Delivery is decided at post time from per-app permission,
  urgency, focus mode and quiet hours: banner, silent inbox,
  or suppressed (blocked apps; still recorded in history).
- Do Not Disturb banners only critical; Focus also banners
  allow-listed apps. Quiet hours (default 22:00-07:00, off)
  act as Do Not Disturb on schedule.
- Critical notifications never auto-expire. Others expire at
  their deadline or a 7-day default TTL; `expires_in_secs = 0`
  means never.
- `replaces_id` updates a live notification in place
  (freedesktop semantics). Actions are capped at 5, title at
  120 chars, body at 1000.
- Snoozed items leave the unread count and wake unread.
- Unknown apps are allowed on first post (OS convention) and
  appear in Apps to be tightened. This is separate from the
  agent API, which is deny-by-default.
- Silenced notifications (focus / DND / quiet hours /
  banners-off) also queue into a bounded, title-only digest
  (`src/digest.rs`): policy interval (default 1h), flush
  threshold (20) and max age (7d), per-app/total caps with
  oldest-non-critical eviction, grouped summary rendering
  (critical groups first, repeat counts, bounded body, no
  body text ever). Handling the live item (read, dismiss,
  action, clear, expiry) removes it from the digest;
  transient items never queue. The queue and policy persist
  in the shared store (`digestcfg`/`digest` lines, older
  binaries skip them) and three-way merge with deletion
  winning and policy conflicts resolving restrictively.
  This is the center-side queue for its own store; the shell
  crate's scheduled-digest planner is a separate surface and
  the two are not unified yet. Delivery is wired:
  `Center::deliver_due_digest` runs on the GUI tick (a due
  summary banners as one `crabby-digest` notification once
  no focus mode is in effect — automatic delivery defers
  under focus/DND rather than banner-ing into it), from the
  Inbox digest card's "Show digest now", from the CLI
  (`--digest status|flush|on|off`, `--digest-interval`,
  `--digest-threshold`, `--digest-max-age`), headlessly
  (`--digest-daemon` / `--digest-once`, see Honest limits),
  and from the
  agent facade (`digest_status` counts-only,
  `set_digest_policy`, `flush_digest`). The summary obeys
  its own Apps row (banners-off delivers silently, blocked
  drains nothing) and never re-queues itself. Per-app
  opt-out is the Apps "Digest" toggle
  (`AppPermission::digest`, `--digest-opt-out <app-id>`,
  agent `set_app_permission` field `digest`): opted-out
  apps never queue and opting out drops their queued
  entries; it persists as `digestoptout` store lines (older
  binaries skip them and keep the permission row) and a
  merge conflict resolves to opted-out.
- Sound is decided at post time and recorded on the item
  (`SoundDecision`): only a banner may make sound, the
  per-app Sound toggle (`AppPermission::sound`, default on,
  Apps tab, `--sound-off`/`--sound-on <app-id>`, agent
  `set_app_permission` field `sound`) beats critical
  urgency, focus/quiet/banners-off silencing is silent too,
  and the freedesktop `suppress-sound` / `sound-name` hints
  are consumed (wrong-typed or duplicated hints refused
  like the other consumed hints; the requested name is
  bounded/sanitised and stored with the decision). It
  persists as `soundoff` / `itemsound` store lines (older
  binaries skip them; a pre-sound store loads items as
  "no sound decision recorded", never a fabricated play)
  and a merge conflict resolves to sound off. Toggling
  applies to future posts only; live items keep the
  decision they posted with.
- The sound engine (`src/sound.rs`) plays that decision at
  every post site (GUI test post, `--serve-dbus` Notify,
  one-shot `--post`): a freedesktop theme sound when the
  sender named a resolvable one (strict name grammar,
  theme-root containment, size cap; unresolvable names fall
  back to the chime, never to an arbitrary path), else a
  pure-Rust synthesised chime (one/two/three tones by
  urgency, amplitude-capped). Playback spawns one
  allowlisted OS player with fixed argv and no shell —
  Linux `paplay`/`pw-cat`/`aplay` (raw PCM pipe or theme
  file), macOS `afplay`, Windows fixed-script SoundPlayer
  with the path via environment — coalesces bursts (one
  sound per 900ms, 300ms for critical), and reports honest
  outcomes (played via X / coalesced / no player / failed).
  `--sound-test low|normal|critical [--sound-name NAME]`
  auditions it; `--no-sound` or
  `CRABBY_NOTIFICATIONS_SOUND=off` disables it per process;
  demo/render never play. The D-Bus `sound` capability is
  advertised only when the engine is enabled and a player
  exists on the host. Volume / output-device selection:
  `--sound-volume 0..=100` and `--sound-device NAME`
  (env `CRABBY_NOTIFICATIONS_SOUND_VOLUME` / `_DEVICE`),
  applied exactly once per plan — player-side where
  supported (`paplay --volume/--device`, `pw-play`/`pw-cat`
  `--volume/--target`, `aplay -D`, `afplay -v`), otherwise
  by scaling the synthesised chime; combinations a player
  cannot honour (theme wav via Windows `SoundPlayer`,
  device selection on macOS/Windows) are labelled in the
  outcome instead of silently claimed. Volume 0 is silence
  (no player spawned, no `sound` capability).

## Semantic agent API

`crabby_notifications::AgentApi` is the non-pixel interface an
agent drives: `list`, `search`, `history`, `summary`,
`dismiss`, `snooze`, `invoke_action`, `clear_all`,
`set_focus`, `set_app_permission`, plus an `actions()`
catalog. Every capability starts **off** (deny-by-default,
including read, since bodies can hold message previews).
Destructive calls (clear all, invoke action, permission
changes) require explicit confirmation by default. Every
attempt, allowed or refused, lands in the audit log. It is a
library facade, not a network endpoint.

## Honest limits

- Linux D-Bus (`org.freedesktop.Notifications`) is wired
  opt-in (`--serve-dbus`, polite name ownership,
  ActionInvoked/NotificationClosed) and shares the store with
  the GUI. Windows toast (WinRT) and macOS
  (`UNUserNotificationCenter`) remain designed stubs:
  payload conversion is real and tested, transport is not,
  and stub entry points return errors. The Platform tab
  shows this in-product.
- Banners are drawn by this window, not the OS. Action
  buttons record the invocation; app callbacks are not wired.
- The store lock is advisory: it excludes cooperating
  Crabby writers, but a non-cooperating writer (old binary,
  hand edit) or a same-user process unlinking/recreating
  the lock file can still race it (detected by fingerprint
  re-check and merged on retry, not prevented), and it
  relies on the filesystem honouring `flock`/`LockFileEx`
  (network shares are best-effort).
- D-Bus app-identity verification is executable-name
  matching, not authentication: a same-user process can
  copy/rename its executable to match a claim, there is no
  `.desktop`-file/package-ownership check, legitimate
  variants (`firefox-esr` claiming `firefox`) and
  proxy-posted notifications (`notify-send`, portals,
  scripts) land as `(unverified)`, and on non-Linux Unix
  (no `/proc`) identity is always unverified. The
  freedesktop spec has no app authentication; this stops
  casual impersonation and privilege inheritance, it does
  not prove provenance.
- Sound playback depends on an allowlisted OS player being
  installed (`paplay`/`pw-cat`/`aplay`, `afplay`, or Windows
  PowerShell); without one the outcome is an honest
  "no allowlisted player" and nothing is heard. Theme
  sounds are oga/ogg/wav files handed to the player as-is
  (no decoding here); the built-in chime is the fallback.
  Playback is fire-and-forget from the GUI/D-Bus loop (the
  player is reaped on a helper thread and stopped past
  15s), so a player that fails after spawn is logged by
  exit status, not surfaced in the banner. Not yet verified
  on real Windows/macOS hardware or a real PipeWire/ALSA
  desktop.
- The digest delivers on the GUI tick, on an explicit flush
  (`--digest flush`, agent `flush_digest`), or headlessly:
  `--digest-daemon` (single-instance per store, bounded
  poll, wakes for a due digest, error backoff, counts-only
  logging) and `--digest-once` (one tick for cron/systemd
  timers, `--digest-dry-run` reports without writing) run
  the same expire/wake/non-forced-deliver tick against the
  shared store, so a summary due while the GUI is closed
  still lands. Nothing installs or supervises the daemon
  (no systemd unit / LaunchAgent / Windows service) and
  delivery is into the Crabby store, not an OS toast. The
  suite agent bus does not yet expose the facade digest
  verbs, and the shell scheduled-digest planner is not
  unified with this queue.
- Quiet-hours/schedule clock is DST-aware (`src/tz.rs`):
  pure-Rust TZif v1-v4 reader + POSIX footer rules over the
  host zoneinfo, resolved `--tz NAME` > `--offset-min` >
  `CRABBY_TZ_OFFSET_SECS` > `TZ` (name or POSIX rule) >
  `/etc/localtime` > fixed offset from system `date`. The
  GUI/D-Bus/post paths re-evaluate the offset every tick /
  post, so a DST transition applies without a restart.
  Limits: no bundled tzdata (hosts without zoneinfo files,
  e.g. stock Windows, fall back to the fixed offset unless
  `TZ` carries a POSIX rule), leap seconds are validated
  but not applied, and a POSIX DST name without start/end
  rules is refused rather than guessed.

See `docs/NOTIFICATIONS.md` for the full design.
