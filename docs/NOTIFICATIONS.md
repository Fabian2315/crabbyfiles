# Crabby Notifications

Standalone notification center on the Crabby UI engine (own
platform/render/text/theme crates, no frameworks, no new
external dependencies; the library is pure `std`). Crate:
`crates/crabby-notifications`, binary `crabby-notifications`.
It is a member of the root workspace.

This is the full center that supersedes the notification
basics inside Crabby Shell (tray badge + simple list): the
shell should eventually read unread counts and open this
center instead of owning its own list.

## What works

- **Inbox grouped by app**, newest group first, with unread
  dots, urgency stripe + chip (Low / Normal / Critical),
  relative times, thread (`group_key`) labels, per-group
  clear, and a details dialog (opaque in every theme,
  including Glass).
- **Actions** per notification (up to 5, deduplicated),
  snooze (15m from the card, 15m/1h from details), dismiss,
  mark read / mark all read, clear all behind a confirmation
  dialog that can spare critical items.
- **Focus modes**: Off, Do Not Disturb (only critical
  banners), Focus (critical + per-app allow-list). Quiet
  hours (default 22:00-07:00, off by default, wraps midnight)
  raise Off to Do Not Disturb on schedule; a manual mode
  always wins.
- **Delivery decision at post time**: banner, silent inbox,
  or suppressed. Blocked apps are suppressed but still
  recorded in history, so suppression is auditable, never
  silent data loss.
- **Digest of silenced notifications** (`src/digest.rs`):
  silent deliveries queue title-only (never bodies, never
  transient) under a policy (1h interval, 20-entry early
  flush, 7d max age, 500/100-per-app caps); handling the
  live item removes its entry. Delivery is wired through
  `Center::deliver_due_digest`: the GUI tick delivers a due
  summary as one `crabby-digest` notification (banner toast
  + inbox) once no focus mode is in effect — automatic
  delivery defers under focus/DND instead of banner-ing
  into it — the Inbox digest card flushes manually, the CLI
  exposes `--digest status|flush|on|off` plus
  interval/threshold/max-age retuning, and the agent facade
  exposes counts-only `digest_status`, confirmation-gated
  `set_digest_policy` and `flush_digest`. The summary obeys
  its own Apps row (banners-off = silent inbox, blocked =
  nothing drains) and never re-queues itself. Per-app
  opt-out (`AppPermission::digest`, Apps "Digest" toggle,
  `--digest-opt-out <app-id>`, agent field `digest`) never
  queues that app and drops its queued entries on opt-out.
  Queue + policy + opt-outs persist
  (`digestcfg`/`digest`/`digestoptout` store lines; older
  binaries skip the opt-out lines) and three-way merge
  (deletion wins, policy/opt-out conflicts restrictive).
  Headless delivery (`src/digest_daemon.rs`, 2026-12-22):
  `--digest-daemon` (single-instance advisory lock beside
  the store, bounded poll 5..=3600s waking early for a due
  digest, capped error backoff, clock re-resolved per tick,
  counts-only logging) and `--digest-once` (one tick for
  cron/systemd timers, `--digest-dry-run` writes nothing)
  run the GUI tick's exact order — expire, wake snoozes,
  non-forced `deliver_due_digest` — under the store lock,
  rewriting the store only when a tick changed it; a
  missing store creates nothing and a corrupt store is
  refused untouched. Still open: nothing installs or
  supervises the daemon (no systemd unit / LaunchAgent /
  Windows service), suite agent-bus wiring of the facade
  verbs, and unification with the shell crate's
  scheduled-digest planner.
- **History** of closed items with reason: dismissed,
  expired, cleared, action invoked, suppressed, replaced.
  Per-app "keep history" can opt an app out.
- **Per-app permissions**: allowed, banners, banners in
  Focus, keep history, digest. Unknown apps get a default-allow row
  on first post (OS convention) and show up in the Apps tab.
- **Expiry**: critical never auto-expires; others expire at
  their deadline or a 7-day default TTL. `replaces_id`
  updates a live item in place (freedesktop semantics).
- **Persistence** with `--store PATH`: inbox, history,
  permissions and focus settings in one escaped text file,
  atomic write-temp-then-rename (unique temp, `0600` on
  Unix), malformed individual lines skipped. The shared
  store is lock-serialized and three-way merged between
  cooperating writers; see "Shared store" below.
- **Themes** Light / Dark / Glass, same tokens as the
  explorer and suite apps. Glass is chrome-only; dialogs and
  the banner toast are opaque. No emojis; icons are
  vector-drawn (crab mark, bell, avatar initials, switches).
- **`--demo`** seeds clearly labelled sample data for visual
  QA; never the default, never mixed with a real store.
  `--render out.png` renders one frame headlessly;
  `--tab`, `--focus` and `--dialog` select the QA state.

## Shared store: locking, fingerprint, three-way merge

The GUI, `--serve-dbus`, `--post` / `post_to_store`, and
`persist::save` share one store file. Long-lived holders
(the GUI and the D-Bus server) hold a `StoreSync`: the last
on-disk state (`base`) plus a content fingerprint of it
(byte length + FNV-1a hash of the bytes, not mtime, so a
same-length/same-mtime rewrite is still detected). The GUI
gates its per-tick check on a cheap stat and re-checks the
fingerprint at least every 2 seconds; the server reloads
before serving each loop iteration. Neither reloads by
blindly replacing its center: a changed file is three-way
merged (`base` / local / disk), preserving unsaved local
edits, and every save merges first.

### Advisory lock file

Writers serialize on `<store>.lock`
(`persist::acquire_store_lock`), held across the whole
sequence that must not interleave: `StoreSync::open`
(fingerprint + load), `reload_if_changed`, `StoreSync::save`
(merge + fingerprint re-check + rename), `persist::save`,
and `post_to_store` (load + post + save). Plain read-only
`load` / `store_fingerprint` / `--summary` do not take the
lock; they rely on atomic rename for a complete old-or-new
file.

- The lock is the OS advisory lock on an open handle
  (`flock` / `LockFileEx` via `File::try_lock`), polled for
  at most `STORE_LOCK_TIMEOUT` (5 seconds). On timeout the
  operation fails closed with an error and writes nothing,
  rather than overwriting or hanging unboundedly.
- On Unix the lock file is created `0600` and opened
  `O_NOFOLLOW | O_NONBLOCK`; a planted symlink or fifo at
  the lock path is refused, never followed or blocked on,
  as is any non-regular lock file or a symlinked store
  parent component (macOS canonical `/tmp`/`/var`/`/etc`
  links exempt). After acquiring, the path is re-verified
  to still name the locked inode (device + inode); if it
  was swapped while waiting, the handle is dropped and
  acquisition retries within the same deadline.
- Crabby writers never read, rename, or delete the lock
  file: deleting it under a holder would let a third writer
  lock a fresh inode and split the lock domain. The kernel
  releases the lock when the holder's handle closes,
  including on process death, so a crash leaves no stale
  lock to clean up.
- Honest limits: the lock is advisory, so a non-cooperating
  writer (an old binary, a hand edit) can still rename the
  store underneath a holder; the fingerprint re-check then
  detects it and the merge/retry path (bounded, then an
  error) handles it. It depends on the filesystem honouring
  `flock`/`LockFileEx` (local filesystems do; some network
  shares are best-effort), the `0600`/`O_NOFOLLOW`/inode
  checks are Unix-only, and a hostile same-user process
  that unlinks/recreates the lock file after the inode
  check can still split the domain. It is mutual exclusion
  between cooperating Crabby writers, not a security
  boundary against a same-user process.

### Merge rules

`merge_centers(base, local, disk)` fails toward
privacy/restriction on true conflicts:

- A row changed on only one side takes that side, including
  its deletion. Delete-vs-modify deletes: an item/history
  row deleted on one side stays deleted even if the other
  side modified it.
- Both sides adding different rows under the same id (both
  allocated from the same base) keeps both, for live items
  and history alike: the disk row keeps the id it was
  already published under and the local row is reassigned a
  free id. (This is also why D-Bus ownership records bind
  app/title/creation time, not just the id; see below.)
- Both sides modifying one live item keeps the newer
  content (disk on a creation-time tie; on a tie, read is
  OR-merged and the later snooze wins). Both sides
  modifying one history row keeps the disk row.
- Permission conflicts merge restrictively: `allowed`,
  `banners`, `allow_in_focus`, and `keep_history` are
  AND-merged, so a block on either side wins. Focus
  conflicts take the stricter mode (Do Not Disturb over
  Focus over Off); a quiet-hours window enabled on either
  side stays enabled; a focus schedule enabled on either
  side stays enabled with the stricter mode. Merged counts
  are capped to the store format, keeping the newest rows
  and the most restrictive permission rows.

### Fail-closed reads

Only a genuinely absent store (no directory entry at all)
starts empty. A present-but-unreadable newer store fails
closed and is never treated as absent or overwritten: a
symlink (including a dangling symlink, which is not
"absent"), a fifo or other non-regular file, an oversized
store (4 MiB cap), or a bad header all error. Malformed
individual lines inside an otherwise valid store are still
skipped, so "corrupt" here means unreadable as a store, not
every hand-edited line. On a reload error the local center
and the sync fingerprint are left untouched: the GUI keeps
its local state, refuses to persist over the unreadable
store, and retries on a later tick; `--serve-dbus` stops
rather than overwriting it; `StoreSync::open` and
`post_to_store` return the error.

## Semantic agent API

`crabby_notifications::AgentApi` is the non-pixel interface an
agent drives: `list`, `search`, `history`, `summary`,
`dismiss`, `snooze`, `invoke_action`, `clear_all`,
`set_focus`, `set_app_permission`, and an `actions()` catalog
with per-action allowed/reason.

Permissions are **deny-by-default** — every capability,
including read, starts off, because notification bodies can
contain message previews and sign-in alerts. Destructive
calls (`clear_all`, `invoke_action`, `set_app_permission`)
require explicit confirmation by default. Every attempt,
allowed or refused, is appended to the audit log with an
undo note. The API is a library facade, not a network
service.

Note the deliberate asymmetry: app posting is default-allow
(OS convention, tightened per app in the Apps tab), agent
access is deny-by-default.

## Platform bridges

The Linux D-Bus server is wired (`src/dbus_server.rs`,
`--serve-dbus`, polite opt-in name ownership,
`ActionInvoked`/`NotificationClosed`; see also
`docs/SHELL_WM_CONTROL.md`); Windows/macOS remain stubs.
The GUI does not serve D-Bus itself: GUI and server are
separate processes with separate in-memory centers that
stay consistent through the shared store above, not one
merged center.

### Linux: freedesktop D-Bus server (wired, opt-in)

Target: own `org.freedesktop.Notifications` at
`/org/freedesktop/Notifications` on the session bus,
implementing `Notify`, `GetCapabilities`,
`GetServerInformation`, `CloseNotification`, and emitting
`NotificationClosed` / `ActionInvoked` signals (spec 1.2).

Already real in `src/platform_bridge.rs`:

- `DBusNotifyParams` -> `NewNotification` conversion: flat
  action pairs, urgency hint byte (0/1/2), category hint,
  `replaces_id`, `expire_timeout` semantics (-1 default,
  0 never, ms otherwise), body-markup stripping.
- Close-reason to freedesktop code mapping (1 expired,
  2 dismissed, 3 closed by call, 4 undefined).
- Conservative capability list (`body`, `actions`,
  `persistence`) and server identity constants.
- `DBUS_SESSION_BUS_ADDRESS` parsing (path and abstract).

Wire transport: Crabby's own pure-Rust D-Bus codec
(`platform::dbus`/`dbus_client`, no external crate) carries
auth, marshalling, name ownership and signal emission;
`dbus_server` dispatches Notify into `Center::post` and emits
signals on close/action/expire. Remaining: icons/image-data
(accepted and ignored, not advertised), and serving from
the GUI/shell process instead of the headless server.

#### Sender identity (Notify)

`Notify` and `CloseNotification` require the bus-authenticated
unique sender name (`:1.N`, stamped by the bus daemon in the
header); a well-known name or free-form sender is refused
with `AccessDenied`, and identity claimed in the body
(`app_name`, `desktop-entry`) never substitutes for it.

For each `Notify`, the transport resolves the sender
connection's credentials (cached per unique sender name,
failures cached too, cache bounded at 512 entries): it asks
the bus daemon for the sender's PID
(`org.freedesktop.DBus.GetConnectionUnixProcessID`, the
daemon's record from the socket credentials, 2-second
timeout) and, on Linux, reads `/proc/<pid>/exe`, checking
`/proc/<pid>/stat` start-time before and after the link so
a PID recycled mid-read is reported unknown instead of
attributing the new process's executable to the sender. On
non-Linux Unix there is no `/proc`, so the executable is
always unknown there.

Only a `Verified` verdict keeps the claimed app identity
and with it that app's permission row: the executable slug
must exactly match the claimed app id, the `app_name` slug,
the `desktop-entry` slug, or the desktop-entry's last
dot-component (`org.mozilla.firefox` -> `firefox`).
Suffix/prefix lookalikes (`evil-firefox`, `firefox-esr`
claiming `firefox`) do not verify. A mismatch, unavailable
credentials (no PID, process exited, unreadable exe,
non-Linux Unix), or a known proxy/interpreter executable
(`notify-send`, `python3`, portals, shells, ...) that does
not itself exactly match the claim is delivered under an
`unverified-<exe>` app id (`unverified-unknown` when no
executable is known) with `(unverified)` in the display
name. It gets its own default-allow permission row, which
the user can block, but inherits none of the claimed app's
privileges (allowed/banners/focus allow-list/history) and
does not pollute the claimed app's row; if that unverified
row is blocked, the post is suppressed like any blocked app.

Honest limits: this is executable-name matching, not
authentication. A same-user process can copy/rename its
executable to match a claim, legitimate variants and
proxy-posted notifications land as unverified, and there
is no `.desktop`-file or package-ownership check. The
freedesktop spec has no app authentication; this stops
casual impersonation and privilege inheritance, it does
not prove provenance.

#### Creator ownership (replace / close)

The creating connection owns its live notification. The
server records, per live id, the creator's unique sender
name bound to the item's app id, title, and creation time
at creation/last owner replace (so a shared-store merge
that reassigns a colliding id cannot transfer ownership to
whoever now holds that id). Only that connection may
`replaces_id` or `CloseNotification` the id:

- A `replaces_id` naming another sender's (or an ownerless
  store-loaded) notification is ignored and the post lands
  as a fresh item; copying an `app_name` cannot hijack it.
  The model additionally requires the replacing post's app
  id to match the live item's.
- A non-owner `CloseNotification` is a silent no-op with
  the same reply as an unknown id, so existence is not
  leaked; no signal or history entry is produced.
- Ownership is session-scoped and deliberately not
  persisted (unique names are meaningless across restarts):
  notifications loaded from the shared store have no owner
  connection, so bus clients cannot close or replace them,
  and owner records are pruned when items leave the inbox.

### Windows: WinRT toast (stub)

Toast XML payload generation (`windows_toast_xml`, with
escaping and action arguments) is real and tested. Not
wired: submission needs an AppUserModel ID registered via a
Start-menu shortcut, `ToastNotificationManager` COM calls,
and a COM activator for button callbacks. Mirroring Action
Center state back into history is also future work.
`windows_submit_toast` returns an error.

### macOS: UNUserNotificationCenter (stub)

Payload construction (`mac_payload`: identifier, category,
interruption level from urgency) is real. Not wired:
scheduling needs a signed `.app` bundle with a bundle
identifier, user authorization, category registration and a
delegate for action responses. `mac_schedule` returns an
error.

## Other honest limits

- Banners are drawn by this window, not the OS; there is no
  always-on-top overlay or shell integration yet.
- Action buttons in the GUI record the invocation in
  history only; the D-Bus server emits `ActionInvoked`
  (reachable headlessly via `--serve-dbus` stdin commands),
  but the GUI center is not connected to the bus, so a GUI
  click does not reach the posting app.
- Sound: per-app settings + recorded decisions are played
  by the sound engine (`src/sound.rs`: theme sound or
  synthesised chime via one allowlisted OS player, burst
  coalescing, `--sound-test` audition, `--no-sound` /
  `CRABBY_NOTIFICATIONS_SOUND=off` kill switch,
  `--sound-volume 0..=100` / `--sound-device NAME` volume
  and output-device selection (env
  `CRABBY_NOTIFICATIONS_SOUND_VOLUME` / `_DEVICE`, applied
  once per player plan, honest labels where a player
  cannot honour them, volume 0 = silence); D-Bus
  `sound` capability only when a player exists). No player
  on the host means an honest no-sound outcome; real
  Windows/macOS/PipeWire-desktop proof is still owed.
- Quiet-hours/schedules use a DST-aware local clock
  (`crates/crabby-notifications/src/tz.rs`, pure-Rust TZif
  v1-v4 + POSIX footer rules): `--tz NAME` (host zoneinfo,
  unloadable names error instead of silently substituting),
  `--offset-min` / `CRABBY_TZ_OFFSET_SECS` pin a fixed
  offset, else `TZ` (zone name or POSIX rule string), else
  `/etc/localtime`, else the legacy fixed-offset discovery.
  GUI, `--serve-dbus`, `--post` and `--summary` all resolve
  through the same `LocalClock`, re-evaluated per tick/post.
  No bundled tzdata: hosts without zoneinfo files fall back
  to the fixed offset. Leap seconds are validated, not
  applied (POSIX timestamps).
- Live session-bus evidence is still owed: sender-identity,
  ownership, and store-concurrency behaviour are covered by
  unit tests with fabricated credentials/messages and
  temporary stores, but a recorded run against a real
  session bus with real clients (and an incumbent daemon
  holding the name) has not been captured for this doc.
- The shell's built-in notification list still exists; this
  crate does not yet replace it (integration step below).

## Integration steps for the coordinator

1. Point Crabby Shell's tray badge at this center's unread
   count and open this app (or an embedded panel) from the
   tray, retiring the shell-local list.
2. Serve D-Bus from the GUI/shell process (or embed the
   server center) so GUI action clicks emit `ActionInvoked`
   to the posting app, instead of the headless server only.
3. Extract the shared suite `chrome` module (this crate
   carries its own copy, like the other suite apps).

## Notifications bundle (2026-12-17)

- Posting API for suite apps: `Poster` (in-process),
  `post_to_store` (cross-process shared store), CLI `--post`;
  60s same app+group+title coalescing; delivery obeys per-app
  prefs and focus/DND. Other lanes: resolve
  `default_store_path()` (an `Option`; `None` means no
  absolute store base is known) and call
  `post_to_store(&path, NewNotification::new(...), now)`, or
  shell out to `--post`; do not keep a private toast list.
- GUI, `--serve-dbus` and `--post` share one store file
  under the advisory `<store>.lock`, with content-
  fingerprint three-way merge on reload/save (see "Shared
  store" above); the GUI merges external writes on its
  tick, the server reloads before serving and saves after
  handled calls. No last-writer-wins between cooperating
  writers.
- Agent bus gains `notifications.post` (can_post, deny-by-
  default, confirmation required, 10/minute rate cap,
  attribution forced to Crabby Agent, never critical) and
  `notifications.health` (read-gated counts); `--summary`
  prints counts only. Store load is 4 MiB-capped, saves are
  atomic 0600 unique-temp; corrupt stores are never clobbered.
- Chrome i18n En/Fr/De/Es (`--locale`), content untranslated;
  semantic a11y tree (`--dump-a11y`, `inbox_tree`).
- Still owed: GUI-to-bus action callbacks,
  Windows/macOS transport, real AT bridge, shell tray reading
  unread from this center instead of its own list, and
  recorded live session-bus evidence (see honest limits).
