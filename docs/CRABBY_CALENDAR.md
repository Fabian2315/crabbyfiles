# Crabby Calendar

Month/week/day/agenda/year views, recurrence with exceptions,
reminders, ICS import/export (events, tasks, journal,
free/busy), CalDAV protocol and sync (auth negotiation:
Auto/Basic/Digest RFC 7616/Bearer RFC 6750 in
`src/dav_auth.rs`, plus RFC 6764 `/.well-known/caldav`
discovery; Bearer tokens mint/refresh from the shared OAuth
vault in `src/oauth_vault.rs` — blank token in the dialog
mints calendar-scoped tokens from the Crabby Mail sign-in
grant read directly from the shared OS keychain
(`src/keychain.rs`, Leap-21, identical addressing/backend to
Mail; rotation written back, revoked grants deleted, env
refresh token only as session fallback), cached with
rotation tracking; Microsoft accounts sync over Microsoft
Graph instead (`src/graph.rs`: no CalDAV endpoint exists for
Microsoft 365; Leap-22 delta sync persists the
`@odata.deltaLink` bound to account + Graph calendar +
local calendar + window, spends it host-pinned for
changes/`@removed` tombstones only, and falls back to an
honest full resync with in-window pruning on token expiry
(410/`syncStateNotFound`), window roll, or binding
mismatch; GUI create/edit/delete in the Microsoft-mapped
calendar queues persisted pending writes — delete needs a
confirming second click — replayed in order at the start
of a sync round, re-keying created events to `graph:<id>`,
keeping the queue intact on 401/403/429/5xx/transport
failure with the server delay surfaced, and dropping
already-gone 404 writes with a warning; a write is only
reported sent after Graph accepts it); mock-tested, no
live provider proof yet),
scheduling
assistant, availability and conflict planning, sharing/RSVP,
and a semantic agent facade. Pure Rust; the binary renders
with the Crabby UI engine.

## Presence (`src/presence.rs`)

- **Working location**: weekly pattern (home/office/custom/off)
  with per-date overrides, plan windows, and hybrid counts.
- **Out of office**: blocks with decline-new / decline-all /
  notify-only policy, invitation planning, existing-meeting
  conflict listing, and an auto-reply draft. Nothing declines
  an invitation or sends a reply automatically; the user
  confirms.
- **Focus time**: weekly focus windows expanded to concrete
  blocks and audited against real occurrences (planned vs
  intruded minutes, merged overlaps, protected percent, next
  focus block). All-day and cancelled events never intrude.
- **Day brief / next up**: location, away state, merged busy
  minutes, longest gap, planned focus, and a human countdown
  to the next occurrence.
- Profile serialization is a versioned, bounded, strict local
  text format (`crabby-presence 1`); unknown lines are an
  error, never silently dropped.
- Agent facade: `presence_day_brief`, `presence_focus_audit`,
  `presence_ooo_conflicts`, `presence_next_up` (read-only,
  audited). GUI surfaces for presence settings and the day
  brief, plus store persistence of the profile, are owed.

## Availability documents (`src/vavailability.rs`, Leap-15)

- RFC 7953 `VAVAILABILITY` with nested `AVAILABLE` periods:
  bounded parse/write (`BUSYTYPE`, `PRIORITY`, organizer,
  categories, TZID preserved as written, unknown properties
  verbatim), recurrence via the same RRULE text/expansion as
  events with EXDATE/RDATE applied.
- Merged free-span expansion clipped to the document window,
  busy complement, `is_available_at`/next-available, and
  validation diagnostics (inverted/overlapping/out-of-window
  periods). No periods means available for the whole window;
  neither means empty, never invented.
- `parse_ics` surfaces documents on `IcsImport::availability`;
  `--ics` import persists them in the store file
  (`meta-availability`, dedupe by UID). Agent facade:
  `preview_availability` (stateless ICS preview, audited;
  bus catalog wiring owed outside this crate).
- Honest limits: wall-clock frame as written (TZID not
  converted, like tasks/journal), no GUI surface, no CalDAV
  availability-collection wiring, no real-server proof.

## Calendar metadata + conference links (`src/calendar_meta.rs`)

- RFC 7986 VCALENDAR metadata: bounded parse/write of
  NAME/DESCRIPTION (LANGUAGE kept), UID, LAST-MODIFIED, URL,
  SOURCE, REFRESH-INTERVAL, COLOR, CATEGORIES, IMAGE;
  X-WR-CALNAME/CALDESC are read fallbacks only, unknown
  properties preserved verbatim.
- COLOR normalisation (hex + common CSS-name subset) and
  apply-to-local-calendar; subscription planning (webcal ->
  https, credential/non-web sources refused, refresh clamped
  5m..7d with failure backoff; plan only, no fetch); IMAGE
  display plans (remote never fetched here, inline capped).
- Per-event CONFERENCE with FEATURE/LABEL, URI safety
  (script/data/file refused; credentials/plaintext cautioned)
  and a safest/video-first join planner whose labels never
  leak the raw URI. No GUI join button, fetcher or image
  loading yet.

PARTICIPANT: `crates/crabby-calendar/src/participant.rs` parses/writes RFC 9073 PARTICIPANT components (unknown types/properties preserved) and plans a de-duplicated roster against ATTENDEE lines. Library/planner only; GUI roster and CalDAV server proof owed.

VALARM extensions: `crates/crabby-calendar/src/alarm_ext.rs` parses/writes RFC 9074 ACKNOWLEDGED, PROXIMITY and RELATED-TO (snooze) alarms and plans delivery (acknowledged never re-fires, proximity never fires on time alone, snooze cycles invalid). Library/planner only; no location source, OS notification, GUI surface, or CalDAV server proof yet.

JSCalendar: `crates/crabby-calendar/src/jscalendar.rs` converts RFC 8984 Event/Task/Group JSON to and from the local event model (recurrence rules/overrides, participants with participation status, locations, links, keywords, alerts, free/busy, all-day), with an explicit loss list for fields with no local equivalent (privacy, color, relatedTo, rscale/skip, task progress, extra locations/rules) and a top-level patch planner for JMAP-for-Calendars style updates. Leap-22 surfaces it: `--jscalendar in.json` imports (bounded, dedupe by id, losses printed; merges+persist with `--store`, in-memory alone), `--export-jscalendar out.json` exports per-calendar Groups, and the agent facade gains gated `import_jscalendar` (always confirms, additive, losses as warnings) / `export_jscalendar` (details grant, audited) verbs. Still no JMAP transport or real-server proof.

Timeline drag (Leap-24): week/day timed blocks drag to
move (including across days) and bottom-edge drag
resizes the end, with 15-minute snapping, clamping to
the visible 06:00-22:00 window, and a ghost preview
showing the drop time. A press that does not move stays
a click and opens the event; Escape cancels. Drops go
through the editor save path (persist + Microsoft
pending-write queue mirror). Recurring occurrences and
all-day events are refused by name and point at the
editor, which owns series/exception semantics; keyboard
users keep the editor path. Pure planner in
`src/views.rs` (`plan_drag`); real-desktop pointer proof
owed (TESTING_BACKLOG Calendar section).

## Leap-25: sharing/delegation, free-busy, series split (2026-12-19)

- **Sharing dialog**: sidebar Share opens an opaque modal
  for the selected calendar. Grants are local and persisted
  in store meta (`crabby-shares 1`, strict bounded format;
  corrupt records fail load by name rather than silently
  unsharing). Levels are Free/busy only, Viewer, and Editor
  (the delegate level), with optional 30/90/365-day expiry.
  Expired grants are retained and labeled expired. Revoke
  needs a confirming second click. Owner is not grantable
  locally because ownership transfer is a server/account
  operation. The dialog states plainly that no server
  permission changes: CalDAV ACL / Microsoft Graph sharing
  enforcement and interop are still owed.
- **Free/busy**: the sharing dialog previews the next 7
  days (busy-span count and minutes, titles never included)
  and exports `crabby-freebusy.ics` to Downloads as a
  VFREEBUSY document. Nothing is sent.
- **Recurrence editing**: occurrence detail gains "This and
  following" for recurring events. First click arms and
  explains; second click applies the existing atomic series
  split, persists, and opens the new series in the editor.
- **Agent facade**: `list_shares` (details grant, audited,
  sensitive), `grant_share` / `revoke_share` (always
  confirm, sensitive, Owner refused, previous/revoked grant returned
  for undo; bus undo restores), and `export_freebusy`
  (read-gated, audited, sensitive, 366-day cap, busy spans
  only). Agent-hosted grants live in the facade session;
  the GUI persists its own grants in store meta.
- New chrome strings are localized en/es/fr/de; detailed
  dialog notices remain English. Live CalDAV/Graph sharing,
  free-busy interop, and real-desktop proof are owed in
  TESTING_BACKLOG.

## Leap-26: presence, tasks, journal GUI + persistence (2026-12-19)

- **Presence dialog**: sidebar Presence opens an opaque
  modal with the day brief, working-location cycle for
  the focus date plus the Mon-Sun weekly pattern (each
  day cycles Office/Home/Off), next-7-days location
  counts, out-of-office entry (dates, message, delegate,
  decline-new/decline-all/notify-only policy) with the
  overlapping-meetings count stated and nothing declined
  or sent, OOO block removal, and focus-window entry
  (label, HH:MM range, Mon-Fri/daily/weekend) with a
  next-7-days planned/intruded audit. The profile
  persists in store meta (`meta-presence`, strict parse
  on load). Local presence only: nothing is published to
  any server and no auto-reply is sent.
- **Tasks dialog**: sidebar Tasks lists VTODO tasks
  sorted overdue-first with due/priority/status/
  recurring labels, paging, add (title, due date,
  priority cycle), complete/reopen (recurring tasks
  advance to the next occurrence), confirm-delete, and
  overdue count. Tasks persist in store meta as ICS
  (`meta-tasks`).
- **Journal dialog**: VJOURNAL entries newest-first with
  search, excerpt/status, add draft (title + text),
  publish (FINAL), confirm-delete, entry count and day
  streak. Entries persist in store meta as ICS
  (`meta-journal`). No CalDAV VTODO/VJOURNAL sync is
  claimed; that transport is still owed.
- **Agent facade**: `list_tasks` (descriptions only with
  the details grant), `add_task`, `complete_task`,
  `delete_task` (always confirms), `add_journal_entry`,
  `publish_journal_entry`, `delete_journal_entry`
  (always confirms), `presence_set_location`,
  `presence_add_ooo`, `presence_remove_ooo` (always
  confirms), `presence_add_focus`,
  `presence_remove_focus` (always confirms). All
  sensitive at the bus; undo restores ICS/field
  snapshots. The facade owns tasks/journal/presence
  lists explicitly; the GUI persists its own in meta.
  New chrome en/es/fr/de; detailed notices English.
  Live proof owed in TESTING_BACKLOG.

## Leap-27: CalDAV components + presence publishing (2026-12-19)

- **VTODO/VJOURNAL CalDAV sync**: tasks and journal sync
  in the same collection as events when the server's
  supported-calendar-component-set allows them; a kind
  the collection excludes stays local-only with a named
  warning and does not block event sync. Full listings
  query VTODO and VJOURNAL explicitly (a refused query is
  named, never read as "no tasks"); incremental rounds
  partition known component hrefs out of the event
  planner. Three-way per component: conditional upload
  (If-None-Match/If-Match, 412 = conflict), download via
  multiget, tombstone/full-absence delete-local (conflict
  if locally edited), local-delete propagation (the GUI
  delete was confirmed and sync is explicit; conflict if
  the server copy moved). Unknown calendar components are
  skipped by name. Component conflicts/failures hold the
  sync token for replay. State persists in store meta
  (`meta-caldav-components`, strict parse).
- **Presence publishing gates** (`src/presence_publish.rs`
  + Presence dialog Publish gates page): publishing is
  off by default, requires a named audience, and each
  field (location, focus, out of office, free/busy) is a
  separate opt-in; focus labels, OOO message, and delegate
  need further opt-ins, and custom location names never
  leave under any setting. Preview shows exactly what
  the audience would see (redacted); export needs a
  confirming second click and writes `crabby-presence.ics`
  (METHOD:PUBLISH + VFREEBUSY, busy spans only) to
  Downloads. Nothing is sent and no server publish
  protocol is claimed. Policy persists in store meta
  (`meta-presence-publish`, strict parse).
- **Agent facade**: `presence_publish_preview` (sensitive
  read, caller-supplied policy) and
  `presence_publish_export` (sensitive, always confirms,
  returns the gated ICS; nothing sent).

## Leap-28: CalDAV scheduling + WebCal subscriptions (2026-12-19)

- **CalDAV scheduling** (`src/caldav_schedule.rs`, RFC
  6638): principal PROPFIND discovery of
  `schedule-inbox-URL` / `schedule-outbox-URL` /
  `schedule-default-calendar-URL` / `calendar-user-
  address-set` / `calendar-user-type`, plus the
  `calendar-auto-schedule` DAV capability; freebusy-query
  as a VFREEBUSY `METHOD:REQUEST` POST to the outbox with
  Originator/Recipient headers and `schedule-response`
  parsing (per-recipient request-status, VFREEBUSY busy
  periods; "no busy periods" is never proof of
  availability); iTIP delivery POST to the outbox behind
  an explicit confirmation gate (it sends invitations to
  real people); schedule-inbox calendar-query listing
  (method/UID/summary/organizer per item). Every
  server-returned href is resolved against the configured
  origin and refused when it points elsewhere; the
  Authorization value is supplied per call by the GUI
  session and never stored or logged. Live scheduling
  runs through the GUI session; the agent facade exposes
  the parsers and the free/busy plan only.
- **WebCal subscriptions** (`src/webcal.rs` +
  Subscriptions dialog, sidebar Feeds): subscribe to a
  `webcal://`/`https://` feed as a read-only calendar.
  Credential-bearing and plain-HTTP (non-loopback) URLs
  are refused; no credential is stored. Refresh is a
  conditional GET (ETag/Last-Modified, 304 keeps events),
  redirects are followed only within the same origin
  (max 3), the response is size-capped, and the feed's
  `REFRESH-INTERVAL`/`X-PUBLISHED-TTL` hint is honoured
  inside a [5 minutes, 7 days] clamp. A successful fetch
  replaces the subscription calendar's events wholesale;
  a failed or unparseable fetch keeps the previous events
  and records the error. Subscriptions persist in store
  meta (`meta-webcal`, URLs re-validated on load); remove
  needs a confirming second click and deletes the
  calendar + events. Refresh runs on a worker thread.
- **Agent facade**: `schedule_discovery_parse`,
  `schedule_response_parse`, `freebusy_query_plan`
  (sensitive reads; nothing contacted or sent),
  `webcal_subscriptions` (sensitive read),
  `add_webcal_subscription` / `remove_webcal_subscription`
  (sensitive, always confirm; fetching stays in the GUI).

## Leap-29: VTIMEZONE generation, conflicts, import dedupe (2026-12-19)

- **VTIMEZONE generation + observance engine**
  (`src/tz_generate.rs`): STANDARD/DAYLIGHT observances
  are generated for UTC, America/New_York/Chicago/Denver/
  Los_Angeles, Europe/London/Paris/Berlin, Asia/Kolkata/
  Tokyo/Shanghai, Australia/Sydney and Pacific/Auckland
  (current civil rules projected from 1970, like the
  embedded table; no tz authority is fetched). Offset
  lookup documents and makes selectable the wall-time
  policies: a spring-forward gap shifts forward by
  default, a fall-back overlap resolves to the earlier
  instant by default. Local<->UTC conversion is wired to
  the event editor timezone picker. Export now includes a
  generated VTIMEZONE for non-UTC named zones; import
  parses foreign observances and keeps them attached,
  while a definition identical to the generated one
  canonicalizes back to the named zone so round-trips are
  stable. DST transitions are tested for 2024-2027.
- **Conflict detection + reschedule suggestions**
  (`src/editor_conflicts.rs`): overlap is assessed per
  calendar and per attendee, with all-day events and
  TRANSP:TRANSPARENT handled explicitly. The editor shows
  a conflict banner; the suggestion engine proposes
  ranked alternative slots that preserve duration, stay
  inside working hours, honour free-busy data when
  present, and say so honestly when no slot fits. The GUI
  panel applies a chosen suggestion; the agent verb is
  assess/plan only.
- **Import dedupe + conflict resolution**
  (`src/import_preview.rs`): an ICS import is previewed
  and each item classified new, duplicate (same
  UID+SEQUENCE), updated (higher SEQUENCE) or conflicting.
  Per item the user chooses keep existing, replace, or
  keep both (the incoming copy gets a new UID); bulk
  choices apply to a whole class, and applying produces a
  report summary. Nothing is silently overwritten.
- **Agent facade**: `timezone_convert`,
  `vtimezone_generate` (readonly), `conflict_assess`,
  `import_classify` (sensitive reads, assess/plan only).

## Leap-30: scheduling polls, event templates, occurrence scope (2026-12-19)

- **Scheduling polls** (`src/leap30.rs`): a local,
  iTIP-free poll model with candidate slots (UTC instants),
  invitees, per-invitee yes/if-needed/no votes (re-voting
  replaces), ranked tally (yes=2, if-needed=1, no=-2, then
  most yes, then earliest), best-slot selection,
  timezone-correct slot display per viewer zone, a
  deadline/reminder plan (local only, nothing sent), JSON
  export/import with caps and re-validation, and
  confirm-to-finalize into a real event that closes the
  poll. Invitations are not sent automatically. Polls
  persist in store meta JSON and are re-validated on load.
  The Polls dialog is the editor/results grid: vote as a
  selected invitee, switch viewer zone, finalize the best
  slot after a confirming second click.
- **Event templates + duplication** (`src/leap30.rs`):
  save an event as a template (title/location/description/
  duration/all-day/calendar/timezone/attendees/categories,
  relative reminder leads, and a simple recurrence shape
  of freq/interval/count; complex BYxxx/UNTIL recurrence
  is not preserved in a template), a template library
  dialog with confirmed apply-to-new-event, duplicate of
  a single event or a whole series (master + overrides,
  fresh UID, partstats cleared) with a date shift, and
  JSON import/export with validation. Templates persist
  in store meta and are re-validated on load; invalid
  rows are dropped, valid rows kept. The dialog save/
  duplicate actions currently act on the first store
  event; the model functions take any event id.
- **Recurring occurrence scope editor** (`src/leap30.rs`
  over the existing exception/split models): plan and
  confirmed apply for this occurrence only (EXDATE +
  RECURRENCE-ID override, same UID), this and following
  (series split with COUNT/UNTIL recomputation, EXDATE/
  RDATE migration, override re-homing, fresh UID; delete
  removes the split-off later series), and entire series
  (master edit/delete with exceptions keeping their
  RECURRENCE-ID). The scope dialog lists exceptions
  (cancelled vs override, original and new start) with
  revert-exception. ICS export/import round-trips EXDATE
  and RECURRENCE-ID in tests. The GUI apply-edit action
  currently demonstrates a location change; the model
  carries the full occurrence-edit fields.
- **Agent facade**: `poll_list`, `poll_assess`,
  `template_list`, `template_apply_plan`,
  `occurrence_scope_plan` (sensitive reads, assess/plan
  only) and `poll_finalize` (sensitive, always-confirm;
  creates the event, sends no invitation). Occurrence
  scope apply is not exposed to agents.

- **Categories, colours, calendar sets** (`src/leap31.rs`):
  a category book (six builtins) with WCAG contrast-checked
  label text, a standard palette and the Okabe-Ito
  colour-blind-safe palette, per-event assignment stored as
  the plain category name (ICS `CATEGORIES`), filter chips,
  and named calendar sets whose one-click apply switches
  local calendar visibility only. The book persists in
  store meta JSON and is re-validated on load (invalid rows
  dropped and counted; empty/corrupt restores builtins).
  Provider category sync is not claimed.
- **Working hours, OOO, locations, travel**
  (`src/leap31.rs` over existing presence/transition
  models): per-calendar working hours/days with a zone
  label; occurrences outside hours are flagged (all-day
  exempt, calendars without hours exempt). The
  out-of-office plan reuses OOO conflict detection, applies
  the decline-new/decline-all policy, renders a message
  template (`{start}`/`{end}`/`{delegate}`), and states
  that declines/auto-replies go to Crabby Mail for review —
  Calendar declines and sends nothing. Event locations are
  typed room/link/address (links are never fetched).
  Travel buffers widen events for conflict checks,
  distinguishing direct overlaps from buffer collisions,
  with "leave by" departure-reminder plans; nothing is
  moved automatically.
- **Agenda print/export + birthdays** (`src/leap31.rs`):
  a printable agenda grouped by day, all-day first, with
  category colours (falling back to calendar colour),
  typed locations and a caller-supplied zone label over
  stored wall times; plain-text and standalone HTML export
  escape all user strings and validate colours before
  styling. The GUI export action reports text/HTML byte
  counts; real OS printing and file writing are owed.
  Birthday/anniversary generation takes host-supplied
  contact-date records (name, kind, month/day, optional
  year) because the mail address book has no BDAY field
  yet; it creates annual all-day recurring events with
  age/years labels when the year is known, reminder
  defaults (1 day / 7 days), Feb 29 observed Feb 28 in
  common years, and dedupe against existing events.
- **Agent facade (Leap-31)**: `category_list`,
  `working_hours_assess`, `ooo_plan`, `travel_assess`,
  `agenda_assess`, `agenda_export_plan`, `birthday_plan`
  (sensitive reads, assess/plan only; `birthday_plan` runs
  on a cloned store and creates nothing).

## Leap-32: resources, sharing completion, year heatmap

- **Rooms & resources** (`src/leap32.rs`, persisted in
  store meta JSON, re-validated on load): directory with
  kind/capacity/location/features/booking address,
  bookings attached to events, overlap conflict detection
  (adjacent bookings are fine; force only after the
  confirming surface shows conflicts), per-resource
  availability timeline with free slots, and a
  booking-request plan with request text. iTIP-free local
  model: nothing is sent automatically and no resource
  server is claimed.
- **Sharing completion** (`SharingBook` over the Leap-25
  `ShareList`, persisted in meta): invitees with
  owner/editor/viewer/free-busy-only role and
  invited/accepted/declined/revoked/expired status,
  delegation (act-on-behalf requires editor+ and accepted
  status), permission decision preview per role
  (free-busy sees busy spans only; titles render as
  "Busy"), grant/revoke plans, and confirmed apply that
  keeps the invitee book and share list in sync. Local
  records only: no server ACL, no invite sent, exported
  copies cannot be recalled (stated in the revoke plan).
- **Year view + heatmap**: 12 mini months with density
  cells and today ring, click-through to month view;
  `year_heatmap` counts occurrences on local wall-clock
  start dates (multi-day capped at 31 days, cancelled
  excluded), intensity bands, busiest day, active days,
  longest/current streaks, category filter honoured.
- **Birthdays**: real records now come from the mail
  address book (BDAY/ANNIVERSARY) bridged by the host via
  `contact_dates_from_records`; the Leap-31 GUI demo
  records are labelled "(demo)".
- **Agent facade (Leap-32)**: `resource_list`,
  `resource_assess`, `resource_book_plan`,
  `sharing_assess`, `sharing_plan`, `year_heatmap_assess`
  (sensitive reads, assess/plan only) and
  `resource_book_apply`, `sharing_apply` (sensitive,
  always-confirm).

## Leap-33: picker/invitee, attachments/search, planner/travel, escalation

- **Booking picker + invitee creation**
  (`src/leap33.rs` + `src/leap33_gui.rs`, `--dialog picker`):
  choose event + resource, conflict count shown before the
  confirming click (force only after conflicts are shown);
  new-invitee creation validates calendar/address/role,
  refuses Owner and duplicates, and is a local record only
  (no invite sent, no server ACL).
- **Event attachments + advanced search**
  (`--dialog attach`): file references or inline small files
  (32/event, 256 KiB inline each, 1 MiB inline total),
  unsafe `javascript:`/`data:text/html` references refused,
  RFC 5545 ATTACH URI and inline base64 forms, scan state
  honest `unknown` unless a host scanner recorded
  clean/flagged. Structured filters (text/attendee/location/
  category/calendar/date range/only-busy/include-cancelled)
  with saved filter sets; persisted in store meta JSON and
  re-validated on load. GUI attach adds a reference; inline
  attach is model/agent/JSON level.
- **Week planner + travel** (`--dialog planner`): move/
  resize plan model with conflict re-check, stale-plan
  guard, sequence bump and recurring-series note; keyboard
  alternative (Left/Right 15 min, Up/Down a day,
  Shift+Left/Right resize). GUI target is the next event
  from focus. Travel mode shows home + travel zone labels
  via the embedded tz table; all-day and floating events
  are never converted and unresolved zones are labelled;
  departure/arrival leg model validates IATA airport codes.
- **Reminder escalation** (`--dialog escalate`): every
  reminder per event gets a pending/snoozed/dismissed/
  overdue row; snooze raises the escalation level, dismiss
  persists and stays listed. Persisted with attachments,
  saved filters and travel mode as one re-validated
  Leap-33 state record.
- **Agent facade (Leap-33)**: `booking_picker_plan`,
  `event_attachment_list`, `event_search_filter`,
  `planner_move_plan`, `travel_dual_zone`,
  `reminder_escalation_list` (sensitive reads, assess/plan
  only) and `invitee_create`, `event_attachment_add`
  (reference only, no file read/write), `planner_move_apply`,
  `reminder_escalation_apply` (sensitive, always-confirm).

## Leap-34: meeting load, focus blocks, RSVP, series health

- **Meeting load** (`src/leap34.rs` + `src/leap34_gui.rs`,
  `--dialog load`): per-day union meeting minutes (overlaps
  not double-counted), back-to-back count (<=5 min gap),
  longest free gap in work hours, first/last times, work-
  share. Visible calendars, wall-clock; all-day and
  transparent/free events never count.
- **Focus blocks** (`--dialog focusblocks`): free blocks
  of 2h+ in work hours (weekdays), longest first; booking
  creates a busy "Focus time" event after re-checking the
  slot is still free, with a confirming click.
- **RSVP tracker** (`--dialog rsvp`): upcoming events with
  accepted/declined/tentative/pending from stored
  PARTSTATs, stale flag (pending and starting within
  3 days), and free-alternative slot suggestions near the
  selected event (suggestions only, nothing moved/sent).
- **Series health** (`--dialog series`): orphan
  RECURRENCE-ID overrides with no master, EXDATE/override
  exception load, series ending within 30 days; problems
  listed before healthy series.
- **Agent facade (Leap-34)**: `meeting_load`,
  `focus_blocks`, `rsvp_tracker`, `conflict_alternatives`,
  `series_health` (sensitive reads) and
  `focus_block_apply` (sensitive, always-confirm).
