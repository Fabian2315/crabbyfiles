# Crabby Calendar

Month / week / day / agenda calendar on the Crabby UI engine (own
platform/render/text/theme crates, pure Rust, no frameworks, no
webview, no new dependencies, no emojis — icons are drawn shapes).
Light / Dark / Glass themes; glass is chrome-only, dialogs and the
search card are opaque overlays.

## Run

```sh
cargo run --manifest-path crates/crabby-calendar/Cargo.toml -- --theme light
cargo run --manifest-path crates/crabby-calendar/Cargo.toml -- --ics my.ics
cargo run --manifest-path crates/crabby-calendar/Cargo.toml -- --store ~/calendar.crabby
cargo run --manifest-path crates/crabby-calendar/Cargo.toml -- --render out.png
cargo run --manifest-path crates/crabby-calendar/Cargo.toml -- --once
cargo run --manifest-path crates/crabby-calendar/Cargo.toml -- --export-ics out.ics
```

By default it opens your persistent local store
(`CRABBY_CAL_DATA_DIR`, else the per-OS app data dir:
`%APPDATA%\CrabbyCalendar`, `~/Library/Application
Support/CrabbyCalendar`, `$XDG_DATA_HOME/crabby-calendar` or
`~/.local/share/crabby-calendar`) and autosaves every change;
a first run creates it with one Personal calendar. `--demo`
opens clearly-labelled sample data (badge in the header)
anchored to `--date` (default today, UTC); `--render` also
uses demo data unless `--store`/`--ics` is given, so
screenshots never show your events. `--store PATH` uses that
file instead. `--ics` alone imports in memory (labelled);
`--ics` with `--store` merges the import into the store,
de-duplicated by UID, and persists it. `--week-start mon|sun`
sets the first day of week (also a sidebar toggle, persisted).

## Core (`src/lib.rs`, pure std)

- `datetime` + `tz` + `vtimezone` — civil date/time math;
  timezone model: UTC, fixed offsets, floating wall time are
  exact; common named IANA zones (50+ in the embedded table)
  convert with real DST rules, including spring-forward gaps and
  fall-back overlaps; a `VTIMEZONE` definition in an imported
  document resolves its TZID from its own STANDARD/DAYLIGHT
  observances (RRULE/RDATE onsets, TZOFFSETFROM/TO, gap/overlap
  policies, southern-hemisphere and seconds offsets) and travels
  with the event through recurrence, export, and persistence;
  named zones with neither are preserved but labelled **offset
  unresolved** (nothing fakes a conversion). Embedded-table
  historical rule changes are not modelled — current rules only;
  a document's own VTIMEZONE may carry historical rules.
- `reminders` — delivery state machine over the computed
  triggers: fire-once dedupe per occurrence, snooze presets
  (incl. tomorrow 9 AM), dismiss, missed-after-grace handling,
  persisted state.
- `sync_session` — CalDAV round bookkeeping: ETag/dirty state
  transitions (edit-during-upload safe), conflict recording and
  keep-local/keep-remote/keep-both resolution, sync-token
  advance only on full success, exponential backoff, persisted.
- `model` — calendars with colours/visibility, events, reminders,
  recurrence (DAILY/WEEKLY/MONTHLY/YEARLY, INTERVAL, COUNT, UNTIL,
  WKST week-start anchoring, BYDAY incl. ordinal `2TU`/`-1FR`,
  BYMONTHDAY incl. `-1`, BYMONTH, BYYEARDAY and BYWEEKNO yearly
  rules — week 1 is the first WKST-aligned week with at least
  four days in the year, `-1` is the last week, week 53 occurs
  only in 53-week years — BYSETPOS selection within each period,
  BYHOUR/BYMINUTE/BYSECOND times of day, EXDATE/RDATE), search,
  reminder scheduling, conflict detection. Sub-daily
  frequencies (HOURLY/MINUTELY/SECONDLY, Leap-5) are modelled
  with the RFC 5545 expand/limit table (BYMINUTE/BYSECOND
  expand HOURLY, BYSECOND expands MINUTELY, other BYxxx parts
  limit, BYSETPOS selects within a period; ordinal BYDAY
  under a sub-daily FREQ is rejected with a warning, and the
  GUI form preserves such rules as Custom). Expansion is
  bounded (Leap-2):
  at most 50,000 occurrence starts per event per query (a rule
  naming every second of every day reports its chronologically
  first starts, and `validate` flags it), 250,000 per store
  query, 100,000 reminder firings, 10,000 conflict pairs;
  relative reminder leads are bounded to one leap year.
- `views` — month (6x7 grid, chip overflow), week/day timelines
  with overlap columns, agenda grouping.
- `ics` — RFC 5545 import/export: unfolding (BOM and bare-CR
  documents tolerated, orphan continuations rejected), escaping,
  quoted parameter values with RFC 6868 caret encoding, strict
  DATE/DATE-TIME/DURATION values, DATE/floating/UTC/TZID times,
  VTIMEZONE definitions (import resolves custom TZIDs; export
  re-emits definitions for definition-carrying zones), RRULE
  (duplicate parts, out-of-range BY values, and COUNT+UNTIL
  together are rejected; BY lists dedupe), EXDATE/RDATE,
  VALARM relative/absolute triggers with REPEAT/DURATION,
  75-octet folding. Component nesting is validated (mismatched
  END, VEVENT outside VCALENDAR, unclosed components, and
  content after END:VCALENDAR are errors; VALARM inside a
  skipped VTODO is skipped with it). Import is bounded: 32 MiB
  document, 100,000 events, 4 MiB unfolded line, 10,000
  properties and 256 alarms per event, warnings truncated with
  an explicit note. Export sanitises URI/CN/TZID values so a
  stored field cannot inject ICS lines, and the CLI export
  writes atomically (temp file, fsync, rename). Unsupported
  RRULE parts import the event without recurrence plus a
  warning instead of failing. Merge import plans before it
  applies and resolves duplicate ids inside one import by
  highest SEQUENCE.
- `jscalendar` — RFC 8984 Event/Task/Group import/export.
  Conversion losses are reported by name, never silently
  dropped (descriptionContentType, locale, useDefaultAlerts,
  excludedRecurrenceRules, location coordinates, enclosure
  links, participant comment/expectReply/extra roles, alert
  acknowledged state, and similar). Known limits: JSCalendar
  has no RDATE or fixed-offset zone, so extra occurrence dates
  and fixed-offset/custom zone definitions ride vendor
  properties (`crabbyfiles.com:rdates`,
  `crabbyfiles.com:vtimezone`) that other implementations
  ignore — Crabby round-trips are exact, foreign readers lose
  the extra dates and see only the zone name. Recurrence
  overrides beyond exclusions need separate component import
  and are loss-reported. Corpus:
  `tests/vtimezone_jscalendar_corpus.rs` (issue #827).
- `agent` — semantic facade: occurrence/summary reads, audited
  details reads, create/update/delete behind permissions +
  confirmation.
- `persist` — lossless local store file (`crabby-calendar-store
  v1`, line-oriented, strict load, atomic write-temp-fsync-rename):
  every calendar/event field round-trips, including recurrence,
  EXDATE/RDATE, reminders, attendees, status and timezone kind
  (named zones round-trip; legacy `named` records re-resolve
  against the embedded tz table on load).
- `caldav_sync` — live CalDAV sync: HTTPS transport over the
  foundation TLS 1.3 client (plain HTTP refused except
  loopback test servers), discovery (principal -> home-set ->
  calendar list), RFC 6578 sync-collection rounds (initial
  empty-token sync, then incremental rounds carrying the
  persisted sync token; full calendar-query listing fallback
  for unsupported reports — remembered — expired tokens,
  truncated replies, and ETag-relearn rounds, with the token
  captured before a fallback listing), conditional PUT/DELETE,
  calendar-multiget downloads, content-hash local-edit
  detection, conflict recording for explicit Keep mine / Keep
  server / Keep both resolution, response caps, same-origin
  redirects, password scrubbed from errors. The token advances
  only when a round applies cleanly (no conflicts, every listed
  download applied); otherwise the next round replays the same
  changes idempotently. Non-VEVENT members that sync-collection
  cannot filter out (VTODO/VJOURNAL, attachments) are skipped,
  not treated as failures. Mock-server tested; no real CalDAV
  server proof yet.
- `demo` — labelled sample data; `png` — headless screenshot writer.
- `exceptions` — detach/cancel/restore a single recurring occurrence
  (EXDATE + standalone edited copy, atomic validation, reminders/
  attendees/timezone preserved); recurrence summary in the sidebar.
  No persisted series-to-detached linkage field yet.
- Detached instances: `RECURRENCE-ID` overrides suppress the
  master occurrence at store level (single, `STATUS:CANCELLED`,
  and `RANGE=THISANDFUTURE` tails, which may carry their own
  RRULE and round-trip through ICS/store persistence), even
  when master and override arrived as separate components with
  no EXDATE. Detach/cancel/split fail closed on occurrences a
  future tail covers; editing the tail component itself is the
  supported path. `GMT`/`Etc/GMT±n` resolve as fixed offsets
  (never DST) and Windows TZIDs resolve via the embedded table.

## GUI wiring

- Event detail dialog: Edit (series fields; recurrence,
  attendees, location, notes and exceptions are preserved,
  exceptions shift with a moved start), Delete series, and
  for recurring events Cancel occurrence / Detach & edit /
  Restore excluded, all persisted.
- Reminder delivery: due reminders surface in a banner with
  Snooze 10 min / Dismiss; delivery state persists in the
  store file. This is in-app only — no OS notifications yet.
- CalDAV: the sidebar Sync card opens configuration (server
  URL, username, local calendar) and Sync now runs one round
  on a background thread. The password is held for the
  session only (or `CRABBY_CALDAV_PASSWORD`) and never
  written to disk; server/username/discovered collection,
  ETags, hashes, conflicts and the sync token persist in the
  store file. The post-sync summary says when a round was
  incremental.
  Header and sidebar always show the honest sync state
  (local only / configured / synced / error / conflicts).

## Not yet (honest stubs)

- CalDAV sync is one configured calendar; authentication
  is Basic (app passwords), RFC 7616 Digest (MD5 / SHA-256 /
  SHA-512-256, each with `-sess`; strongest offered wins),
  or Bearer token (no OAuth flow to obtain one), and
  conflicts resolve in the CalDAV dialog rather than a dedicated merge UI. No
  Google/iCloud-specific flows, no invitation sending (the
  ICS invitation document can be built, nothing sends it),
  no OS notifications for reminders, no full IANA database
  (embedded common-zone rules only). Event editing covers
  title/date/start/duration/calendar/reminder; location,
  notes, attendees and recurrence editing are not in the
  form yet (existing values are preserved on save).

## Agent API

`src/agent.rs` is a semantic facade for agents/automation,
following the suite pattern: explicit permissions, confirmation
for control actions, and an audit entry for every control attempt
and sensitive read. Descriptions and attendee addresses need
their own `can_read_details` grant (default off; withheld from
summaries/search and audited when read, including ICS export).
Deleting an event series always requires explicit confirmation
(there is no trash; the audit entry records enough to recreate
it). The audit log is a 1,000-entry ring (stated in `health`
limits, not a complete history); search queries and agent
create/update title/location/description fields are capped. Create never overwrites an existing series; there is no ICS
import or invitation verb. Library facade only, not a network
service or MCP endpoint, until a suite agent bus with caller
authentication exists.


## Leap-4 continued: VJOURNAL (2026-12-18)

`src/journal.rs`: RFC 5545 journal entries — bounded
parse/write in a VCALENDAR (DRAFT/FINAL/CANCELLED, multiple
DESCRIPTION blocks, TZID preserved, categories, organizer/
attendees/url/related-to, unknown properties and nested
components preserved verbatim), publish/cancel lifecycle,
date/search/category queries and writing streaks. Honest
limits: library model only — no GUI surface, no CalDAV
journal-collection wiring, no real-server proof yet.

## Leap-5: sub-daily recurrence + recurring tasks (2026-12-18)

`FREQ=HOURLY/MINUTELY/SECONDLY` import, expand, export, and
persist (through the same RRULE text) instead of warning and
dropping the recurrence; see the `model` bullet above for the
expand/limit semantics and bounds. `src/tasks.rs`: a `VTODO`
`RRULE` is now modelled (it previously round-tripped
unmodelled inside `extra`; an unparseable rule still stays
verbatim there) with occurrence queries and
complete-and-advance (next instance with DTSTART/DUE shifted
and COUNT decremented). Honest limits: tasks remain a
library model — no GUI surface, no CalDAV task-collection
wiring, EXDATE/RDATE on tasks unmodelled (verbatim in
`extra`), and no real-server proof for either feature.

## Leap-6: task EXDATE/RDATE (2026-12-18)

`src/tasks.rs`: `VTODO` `EXDATE`/`RDATE` modelled
(multi-value, `VALUE=DATE`, RDATE `PERIOD` starts; a line
with any unparseable value stays verbatim in `extra`),
honoured by occurrence expansion (including RDATE-only
tasks) and complete-and-advance (skips excluded successors,
prunes past values), with `skip_occurrence` /
`add_occurrence` helpers and validation. Agent verb
`task_occurrences` previews VTODO ICS text statelessly
(bus catalog wiring owed outside this crate). Honest
limits: tasks remain a library model — no GUI surface, no
CalDAV task-collection wiring, no real-server proof.

## Leap-7: task dependencies + CalDAV task sync planner (2026-12-18)

`src/tasks.rs`: `RELATED-TO` modelled (RFC 5545 `PARENT`
default, RFC 9253 `CHILD`/`DEPENDS-ON`; unknown RELTYPE
stays verbatim in `extra`), with `task_blocked_by` (missing
or open dependencies block, named), `ready_tasks`, and
`task_dependency_cycles` (bounded DFS). CalDAV
task-collection sync planner `plan_task_sync`: conditional
upload (If-Match ETag / create-only), download, delete only
for previously-synced uids, both-changed conflict, and
unchanged decisions from local tasks, remote resources, and
last-synced content hashes (`task_content_hash`, FNV-1a
change detection only); resource hrefs percent-encode uids.
Agent verb `task_dependencies` previews ICS text statelessly
(bus catalog wiring owed outside this crate). Honest
limits: planner performs no I/O — live CalDAV task transport
round and real-server proof owed; no task GUI surface or
screenshots yet.

## Leap-9: free/busy scheduling assistant (2026-12-18)

`src/scheduling.rs`: multi-attendee meeting scheduling on top of
the existing single-user free-slot finder and VFREEBUSY export.
Each attendee carries busy periods (UTC instants), a timezone,
working hours, and required/optional standing;
`find_meeting_slots` scores granularity-aligned candidates in
each attendee's own local time (DST-correct via the embedded tz
rules) — a required attendee who is busy, outside working
hours, or in an unresolvable zone disqualifies a slot (least-bad
conflicting slots only on explicit request), while optional
attendees, tentative overlaps, edge-of-day starts, and lateness
only lower the score, and packing against existing meetings
raises it. `explain_slot` gives the same per-attendee verdicts
for one proposed time. Strict, bounded VFREEBUSY import
(`parse_freebusy`: all four FBTYPEs, period end or duration,
METHOD PUBLISH/REQUEST/REPLY, unknown non-X- properties and
nested components rejected, X- preserved) plus
`write_freebusy_document` export; imported VFREEBUSY was
previously skipped. Tentative holds (`HoldBook`:
place/release/confirm/expire, per-person overlap refusal) read
as BUSY-TENTATIVE in searches and VFREEBUSY export.
`SchedulingAssistantModel` is the tested UI model (localized
en/es/fr/de rows, selection, a11y labels); agent verbs
`find_meeting_slots`, `parse_freebusy`, `place_tentative_hold`,
`release_tentative_hold`, and `list_tentative_holds` (bus
catalog wiring owed outside this crate). Honest limits: no
server contact (no CalDAV free-busy-query REPORT, no iTIP
send), one daily working-hours window per attendee (no lunch
breaks/per-day exceptions), holds persist in the store file
since the 2026-12-18 swoop (`meta-holds`, strict bounded
format, agent load/save-to-meta, active count in the
sidebar/header sync label), and since Chunk 3 (2026-12-18) the GUI dialog paints the
assistant model: Find a time in the event form, ranked
slots from local calendars + tentative holds, window and
conflicting-slot controls, Apply writes the slot back into
the form (attendees constrain working hours only until
free/busy import is wired in; screenshots owed).

## Leap-10: inbound iTIP processing (2026-12-18)

`src/itip.rs`: incoming `METHOD:REQUEST/REPLY/CANCEL/ADD/
PUBLISH` documents are planned against the local store
instead of blindly imported — SEQUENCE comparison (stale and
duplicate versions ignored, same-sequence-different-content
flagged for review with a field-level change list), organizer
authority checks (a sender who is not the organizer, or a
reply claiming someone else answered, needs review), attendee
reply recording, and occurrence cancellations. Proposals
apply only on explicit user confirmation; nothing declines,
accepts, or sends automatically. `COUNTER`/`DECLINECOUNTER`
are reported unsupported, not approximated. Outbound
`METHOD:CANCEL` (SEQUENCE bumped) and `METHOD:REFRESH`
documents can be built as review drafts. Honest limits: no
transport (mail/CalDAV scheduling delivery owed), attendee
PARTSTAT is recorded on the proposal but the store still
persists addresses only, no GUI review surface yet.

## Leap-15: VAVAILABILITY (2026-12-18)

`src/vavailability.rs`: RFC 7953 availability documents.
Bounded parse/write of `VAVAILABILITY` with nested
`AVAILABLE` periods (`BUSYTYPE`, `PRIORITY`, organizer,
categories, TZID preserved as written, unknown properties
verbatim in `extra`), recurrence on periods through the
same RRULE text/expansion as events (EXDATE/RDATE applied),
merged free-span expansion clipped to the document window,
busy complement, `is_available_at` / next-available, and
validation diagnostics (inverted/overlapping/out-of-window
periods). A document with no periods means available for
its whole window; with neither, expansion is empty, never
invented. `parse_ics` surfaces documents on
`IcsImport::availability` instead of skipping them, the
`--ics` import persists them in the store file
(`meta-availability` record, dedupe by UID), and agent verb
`preview_availability` previews ICS text statelessly (bus
catalog wiring owed outside this crate). Honest limits:
wall-clock frame as written (TZID not converted, like
tasks/journal), no GUI surface, no CalDAV
availability-collection wiring, no real-server proof.

## Calendar metadata + conference links (2026-12-18)

`src/calendar_meta.rs`: RFC 7986 properties Crabby Calendar
used to drop. Bounded parse/write of the VCALENDAR metadata
block (`NAME`/`DESCRIPTION` with LANGUAGE, `UID`,
`LAST-MODIFIED`, `URL`, `SOURCE`, `REFRESH-INTERVAL`,
`COLOR`, `CATEGORIES`, `IMAGE`; `X-WR-CALNAME`/`X-WR-CALDESC`
read fallbacks, never written; unknown properties verbatim),
COLOR normalisation (hex + common CSS-name subset) with
apply-to-local-calendar, subscription planning from
SOURCE + REFRESH-INTERVAL (webcal -> https, credential and
non-web sources refused, interval clamped 5m..7d with
failure backoff; a plan, never a fetch), IMAGE display plans
(remote never fetched here, inline data: size-capped), and
per-event `CONFERENCE` entries with FEATURE/LABEL, URI safety
(script/data/file refused, credentials/plaintext cautioned)
and a join planner (safest, then video-first; display labels
never leak the raw URI). Honest limits: library model only -
no GUI join button, subscription fetcher or image loading;
CSS colour table is a subset; LAST-MODIFIED kept as written.

## PARTICIPANT components (2026-12-18)

`src/participant.rs`: bounded RFC 9073 `PARTICIPANT` parse/write
(UID required, PARTICIPANT-TYPE incl. unknown types preserved,
CALENDAR-ADDRESS/EMAIL/NAME/DESCRIPTION/LOCATION/GEO/COLOR/
IMAGE/CONTACT/URL/STATUS/timestamps/SEQUENCE, unknown properties
verbatim, escaped + 75-octet-folded output) and a roster planner
reconciling participants with classic `ATTENDEE` addresses into
one de-duplicated list (matched / participant-only / attendee-only,
duplicate UID/address warnings, contacts/sponsors marked as not
expecting RSVP, display labels never leak raw calendar-address
URIs). Honest limits: library/planner only, no GUI roster or
invitation sending, no CalDAV server proof for RFC 9073.

RFC 9074 VALARM extensions (ACKNOWLEDGED/PROXIMITY/snooze RELATED-TO) parse/write/planning live in `src/alarm_ext.rs`; library/planner only, no location source or OS notifications yet.
