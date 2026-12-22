# Crabby Notes

Standalone notes app for the Crabby suite: notebooks, tags,
pin/archive/trash, per-note reminders, markdown notes with
checklists, full-text search, attachment metadata, local
persistence and markdown import/export — on the shared Crabby UI engine (own
platform/render/text/theme crates, pure Rust, no frameworks, no
webview, no new dependencies, no emojis).


## Run

```sh
cargo run --manifest-path crates/crabby-notes/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-notes/Cargo.toml -- --store ~/notes.crabby
cargo run --manifest-path crates/crabby-notes/Cargo.toml -- --theme glass --render out.png
cargo run --manifest-path crates/crabby-notes/Cargo.toml -- --store ~/notes.crabby --import-dir ~/notes-export
cargo run --manifest-path crates/crabby-notes/Cargo.toml -- --store ~/notes.crabby --sync-folder ~/Sync/crabby-notes
```

With no `--store`, seeded demo notes are shown (labelled
"DEMO DATA") and nothing is saved. With `--store PATH`, notes
persist to that local file (atomic unique-temp create_new 0600
write, fsync, rename; bounded 128 MiB load) and autosave on
change. UI preferences — theme, sort order, open inspector
panel, sidebar view, chrome locale, the selected note, the
window size and the note-list scroll offset — persist in a
`<store>.prefs` sidecar with the same atomic 0600 write;
explicit `--theme`/`CRABBY_NOTES_THEME`,
`--locale`/`CRABBY_NOTES_LOCALE` and
`--window WxH`/`CRABBY_NOTES_WINDOW` win over it, a saved
notebook/tag/note that no longer exists falls back to All
Notes / first listed, a saved scroll offset resolves against
the live list (never past its end, selected note kept
visible), unknown lines from a newer build are preserved
verbatim, and a corrupt sidecar is reported and left
untouched (preferences are session-only that run). Saved
window sizes are strict canonical `WxH` within 720x480 to
8192x8192 — anything else is corruption, never silently
clamped; resize/scroll-only changes save after a 700ms
debounce (flushed on close/Ctrl+S) so a drag does not rewrite
the sidecar every tick. Window position is not persisted:
the platform window config has no position API. The search
query is never persisted.

## Window

Windows-familiar three-pane layout — navy navigation pane
(Library incl. Reminders / Notebooks / Tags / Archived /
Trash), note-card list
with search, paper editor — in Light, Dark and Glass themes. In
Glass only the chrome is translucent; the editor paper stays
opaque. Icons are drawn vector shapes; the crab mark is drawn,
not an image or emoji.

- Click views, notebooks, tags and notes; tick checkboxes in the
  editor to update checklist state in the markdown source.
- Search is full-text (title/tags/body, prefix matching,
  `#tag` / `tag:` filters, `"phrases"`, `-exclusions`, field
  filters `is:pinned|archived|unfiled`, `has:attachment|image|
  checklist|incomplete-checklist|link`, `notebook:<name-or-id>`,
  `before:`/`after:` and `created-before:`/`created-after:`
  dates, `has:reminder`, `is:reminder-done`,
  `due-before:`/`due-after:` reminder dates, `words:>N`
  comparisons, AND semantics).
- Search results are ranked and show the match snippet and
  score on each card.
- Organize chip (Ctrl+O) opens the organize inspector: list
  sort order (recently edited/created, title A-Z, longest;
  pinned always first, current order shown in the list header),
  new note from a template (meeting, daily journal, project,
  reading — ordinary markdown notes with a template tag), move
  the selected note to Unfiled or any notebook (four targets
  per page, Previous/Next paging), rename/delete
  tags store-wide (busiest first, three per page with paging;
  delete is two-click; renaming
  onto an existing tag merges), delete the viewed notebook
  (two-click; its notes become Unfiled, never deleted), and a
  library-health line (live notes, words, broken links,
  orphans).
- Reminders: one per note (due instant + done flag). The
  Reminders sidebar view lists pending reminders soonest-due
  first with overdue/due-soon counts; cards show the due time
  (red when overdue). The Remind chip (Ctrl+R) opens the
  inspector: presets (in 1 hour / tomorrow / next week), a
  graphical date picker (Monday-first month grid with
  adjacent-month days, prev/next month and year, Today jump,
  hour/minute steppers; picking writes the same
  `YYYY-MM-DD HH:MM` UTC value the typed custom-time field
  below it consumes, so typed entry still works and there is
  one source of truth), snooze 1 day, mark done/not done,
  clear, and every pending
  reminder click-to-open. Due times are labelled UTC (the app
  has no timezone database; presets are relative to now).
  While Notes is closed, the headless reminder daemon
  delivers due reminders into the shared Crabby Notifications
  store: `crabby-notes --store PATH --reminders-daemon`
  (polls, single instance per store) or `--reminders-once`
  for cron/systemd timers (`--dry-run` reports only). Each
  occurrence fires once via a strict `<store>.reminder-ledger`
  sidecar (delivery failure retries next tick; a notification
  suppressed by per-app permission/DND/digest rules is
  recorded, not retried); occurrences overdue past
  `--catch-up-days` (default 7) are recorded skipped-stale
  instead of delivered; title-only by default
  (`--include-excerpt` / `--generic-title` adjust). The
  daemon never edits the notes store or marks reminders done,
  and nothing installs/supervises it — without it running,
  overdue reminders wait in the view/badge on next launch.
  Done reminders stay
  on the note (visible, reopenable) but leave the view;
  duplicating a note does not copy its reminder.
- History / Links / Library chips (Ctrl+H/L/E) open inspector
  panels: revision history with restore / restore-as-copy /
  pin / snapshot (restoring a revision whose title differs
  rewrites inbound `[[wiki links]]` to the restored title and
  reports the count in the status line, exactly as a rename
  does), outgoing + backlinks + related notes with
  broken-link and orphan health, and library totals with an
  attachment audit and export-all-markdown (never overwrites
  an earlier export folder).
- Pin / Archive / Trash / Export (markdown) from the editor
  toolbar; Ctrl+N new note, Ctrl+F search, Ctrl+S save,
  Up/Down move in the list, Delete trashes the selected note.
- Keyboard / assistive tech: Tab and Shift+Tab move through
  every control (theme radios, sidebar views, New Notebook,
  New Note, search, note list, title, editor actions, Add Tag,
  inspector tabs, body, checklist boxes, open panel controls)
  with a visible focus ring; arrows move within the view /
  note / theme / panel-tab groups with selection following
  focus; Enter/Space activates through the same paths as a
  click. Controls register names/roles/states via
  `push_semantic`; the semantics tree is published to the
  AT-SPI bridge on Unix (Action / EditableText / Selection
  commands route back through the same activation paths).
  Not yet verified with a real screen reader (Orca).
- Click the title or body to edit with a full cursor
  (arrows/Home/End, undo/redo, word delete).
- Library panel is the import picker and folder sync: type
  any import folder path (empty keeps the historical
  `crabby-notes-import/` beside the store), and any sync
  folder path (empty = `crabby-notes-sync/` beside the
  store). Enter in either field runs it. `--locale
  en|fr|de|es` localizes the chrome (84-key catalog: sidebar,
  search, editor actions, all inspector panels including
  Organize and Remind); note content is never translated.

## Core (`src/lib.rs`)

- `model` — `Store`, `Note`, `Notebook`, `Attachment` metadata,
  views (incl. Reminders, due-ordered), lifecycle, reminders
  (set/clear/done/snooze, overdue/due-soon/upcoming states and
  counts, range-validated), tag normalisation plus store-wide tag
  rename (merge-aware) / delete, sort orders, note templates,
  library stats, checklist progress, revision history
  (auto-snapshot before each edit session, coalesced over
  120 s so typing mints one revision, capped at 50 unpinned
  per note; labelled + pinned revisions, snapshots carry
  attachment records and restore brings them back,
  restore-as-new-note re-allocates attachment ids, restore
  snapshots the pre-restore state so it is itself undoable;
  LCS line diff with an attachments-changed flag), seeded
  `demo_store` (every note labelled demo).
- `markdown` — subset parser to structured `Block`/`Span`
  (ATX + setext headings, paragraphs, bullet/ordered/checkbox
  lists, run-length-aware fenced code and code spans, quotes,
  rules, GFM tables with alignment, standalone images;
  bold/italic/code/strike/links/reference links/inline
  images/autolinks/escapes inline), plain-text/excerpt/
  word-count, checkbox toggling in source, and the canonical
  `blocks_to_markdown` serializer (parse -> serialize -> parse
  is stable; serialize is idempotent). Raw HTML stays inert
  literal text and link/image destinations outside
  http/https/mailto/tel/`note:`/relative (incl. entity- or
  control-character-obfuscated `javascript:`/`data:`) are
  neutralised to plain label text. Front matter is stripped
  at import (`persist`), not by the block parser, which
  preserves a leading `---` block as content. Tables and image
  cards render in the editor.
- `attachments` — SHA-256 integrity verify/backfill, dedupe
  groups, body-reference scanning, orphan + missing-reference
  audit, storage accounting, quota check, safe file naming.
- `search` — inverted index (ordered postings, so term/prefix
  and exclusion lookups are range scans, not vocabulary scans;
  build/upsert/remove touch only the note's own tokens) with
  field-weighted ranking and token-centred snippets; trashed
  notes excluded, archived flagged. Case folding is Unicode
  lowercase plus `ß` -> `ss` and `ς` -> `σ`; accents are not
  stripped (`cafe` does not find `café`), and phrases match
  adjacent tokens within the title or within the body (a phrase
  spanning the title/body boundary does not match).
- `persist` — strict line-oriented store format (v2, with
  revision records, exact per-tag records, validated
  revision-attachment records and optional validated
  `note-reminder` records; v1 files and older v2 files
  without revision attachments / reminders still load) with atomic private save / bounded load, record and
  field caps, duplicate-record and unsafe-attachment
  rejection; markdown export with front matter (`create_new`
  0600, never overwrites or follows planted symlinks,
  attachment copy symlink-safe and capped) and import that
  also accepts plain markdown (first `# heading` or file name
  as title), single-note and whole-directory, with folder
  entry/file/byte caps and symlinked markdown refused.
- `transport` — folder sync transport: manifest + content-
  addressed, hash-verified note blobs + best-effort attachment
  copies in any directory (local/USB/replicated folder);
  three-way merge with conflict copies, tombstone deletes,
  sync-state sidecar beside the store. No network protocol
  and no app-level encryption of the folder (see
  `SYNC_DESIGN.md` limits).
- `i18n` — En/Fr/De/Es chrome catalog (84 keys),
  completeness-tested.
- `agent` — semantic facade: metadata reads, audited body reads
  behind their own permission, create/update/tag/trash/restore
  behind permissions + confirmation, revision history
  (metadata list on `can_read`; revision body/diff reads audited
  behind the body grant; snapshot / restore / restore-as-new-note
  / pin as confirmed control verbs, refused on trashed notes,
  restore snapshotting the pre-restore state and rewriting
  inbound wiki links when the restored title differs), and
  organize verbs: `list_tags`, `library_stats` (body-derived
  totals withheld without the body grant), `list_templates`,
  `rename_tag` / `delete_tag`, `delete_notebook` (notes
  unfile), `move_note`, `duplicate_note`,
  `create_from_template`, and reminder verbs `list_reminders`
  (metadata only, titles like `list_notes`), `set_reminder`,
  `clear_reminder`, `set_reminder_done` (confirmed control,
  refused on trashed notes, exact-undo tokens on the bus) —
  all wired into the suite agent bus
  (`crabby-agent` notes section) with undo tokens where an
  exact inverse exists.
- `png` — dependency-free PNG writer for headless screenshot QA.
- `links` — `[[Title]]`/`[[Title|alias]]`/`[[Title#Heading]]` wiki
  links (run-length-aware code spans/fences excluded, escaped
  `\[[...]]` is literal, table-escaped `[[Title\|alias]]`
  parses), backlinks, broken/ambiguous link report, orphans,
  tag co-occurrence, related notes — graph queries resolve
  through a one-pass title index, so they stay linear-ish in
  vault size; editor footer strip shows the link summary.
  Renaming onto an existing title still rewrites inbound links
  to that title, after which resolution is honestly ambiguous
  (duplicate titles are allowed; backlinks are then
  unattributable). Renaming a note rewrites
  inbound link targets in live (incl. archived) notes, preserving
  alias/heading/whitespace and leaving code untouched; each
  rewritten note is snapshotted first and `updated_at` is not
  bumped. The rewrite is skipped and reported when the old title
  is ambiguous or the new title is empty / cannot be a link
  target (`[ ] | #`); trashed notes are left as written. In the
  GUI the rewrite runs once when title editing finishes (Enter,
  click/Tab away, selection change, Ctrl+S), never per keystroke;
  agent `update_note` renames the same way and audits the count.
  Restoring a revision whose title differs from the current one
  rewrites inbound links to the restored title through the same
  shared path (`links::restore_revision_rewriting_links`) in
  both the GUI History panel and agent `restore_revision`, with
  the same ambiguity / empty / unsafe-title skips reported;
  restoring a trashed note in the GUI restores its content but
  leaves inbound links as written (its links do not resolve in
  Trash; the agent refuses trashed notes outright).

## Agent API

`src/agent.rs` follows the suite pattern: explicit permissions,
confirmation for control actions, and an audit entry for every
control attempt and sensitive read. Note bodies need their own
`can_read_body` grant (default off; excerpts withheld and bodies
unsearched without it, reads always audited; body-derived search
filters such as `words:>N` and `has:image` are refused in either
polarity without it). There is no purge or empty-trash verb
(trash/restore only) and no attachment/import verbs (filesystem
stays user-only); `export_notes` is a bounded in-band export.
The facade is wired into the suite agent bus (`crabby-agent`
notes section, including history and organize verbs); it is not
a network service or MCP endpoint.

## Hardening (Leap-4 shared/security)

- Every file read is bounded and race-safe: capped reads open
  `O_NONBLOCK` (a swapped-in FIFO cannot block) and, where
  symlinks are refused (import markdown, attachment
  sources/destinations, sync manifest/blobs/state),
  `O_NOFOLLOW`, with an fstat re-check on the opened handle.
  The user-chosen `--store` path still follows symlinks.
  Saves are atomic unique-temp `create_new` 0600 + fsync +
  rename, and a save that would produce a store the loader
  rejects (oversized title/body/tag from any mutation path)
  is refused with the existing file untouched.
- Aggregate budgets, not just per-file caps: import, export
  and folder-sync attachment copies (10k files / 1 GiB), sync
  pull blob bytes (128 MiB, refused before anything applies).
  Over-budget attachments are reported missing, never silently
  dropped or overwritten. Sync saves the store before
  advancing sync state.
- Hostile markdown/search complexity: inline delimiter lookup
  is position-indexed, inline nesting is depth-capped (32),
  table width is capped (64 columns, wider degrades to
  paragraph text), wiki-link parsing is a single linear scan
  (hostile opener runs included), phrase matching is KMP over
  the token stream, and search queries are bounded (8 KiB /
  128 clauses / 32-token phrases; input past the bounds is
  ignored). Search/link scale is proof-tested on deterministic
  synthetic fixtures (4,000-note corpus phrase/exclusion/prefix;
  3,000-note vault rename + restore rewrite); a real imported
  vault at the 200,000-note store cap is not yet measured, and
  the index keeps per-note token streams in memory.
- Agent facade: control-verb inputs are capped at the store
  format's field caps (refused + audited, so an agent cannot
  create an unloadable store), audit retention is capped
  (1,000 entries, details truncated), and full-text search
  audits query length only, never query text.

## Hardening (Leap-5 release readiness)

- No-clobber store open: a fresh store is created only when
  nothing is at `--store`; a corrupt/truncated/unreadable file,
  a directory, or a dangling symlink there is refused and left
  byte-identical for repair (never replaced by an empty store).
  A note record without its body record is corruption, not an
  empty note.
- Save validation mirrors every loader rule (attachment record
  validity, reminder range, unique ids, referential integrity,
  `next-id` ahead), so no mutation path — GUI, import, sync
  apply, agent — can persist a store that bricks on relaunch.
- Import: front-matter timestamps are exact-width RFC 3339
  with real calendar days and a capped epoch (hostile values
  are dropped, never overflow); folder import preflights the
  store caps (notes/notebooks/attachments/serialized bytes)
  before inserting anything or copying attachment files.
- Sync: the state sidecar must carry its device record (a
  truncated sidecar is corrupt, not a fresh device);
  `save_state` refuses to write a sidecar the loader would
  reject (e.g. an overlong `CRABBY_NOTES_DEVICE`); a sync round
  preflights device-id validity and known-id/manifest caps
  before mutating or publishing; blobs require each singleton
  record exactly once with strict 0/1 flags; conflict-copy
  titles truncate to the store title cap. Atomic writes fsync
  the parent directory.
- Editor undo/redo snapshots are byte-budgeted (8 MiB per
  buffer), not just count-capped, so editing a near-cap note
  cannot pin ~100 whole-buffer copies.

## Not yet (honest stubs)

- Reminders fire while the app is closed only while the
  headless daemon (or a scheduled `--reminders-once`) runs;
  delivery is into the Crabby Notifications center, not an
  OS-native toast, and no systemd unit / LaunchAgent / Windows
  service is installed or supervised yet. Custom instants:
  since Chunk
  3 (2026-12-18) the Remind panel accepts a typed
  `YYYY-MM-DD HH:MM` UTC time (strict real-calendar parsing)
  beside the presets + snooze; arbitrary instants also via
  the agent `set_reminder` verb. No graphical date picker. Recurring
  reminders landed 2026-12-18: daily/weekly/monthly/yearly
  with interval, optional remaining-count/until and an
  anchor day (Jan 31 -> Feb 28 -> Mar 31); marking done
  advances to the next future occurrence, skipping missed
  ones. The Remind panel cycles repeat off/daily/weekly/
  monthly/yearly (interval/count/until via the agent
  `set_recurring_reminder` verb); the rule round-trips the
  store file, markdown front matter and folder-sync blobs,
  and `is:reminder-repeating` searches it. Times are UTC,
  so repeats do not follow local DST.
- No network sync protocol (folder transport only, folder not
  encrypted by the app; see `SYNC_DESIGN.md`).
- Preferences persist only beside a real `--store` (demo mode
  saves nothing). Window size and list scroll persist;
  window position does not (no platform position API yet).
- Folder sync refuses libraries past the sync-state cap
  (100,000 notes) or manifest cap (200,000 records incl.
  tombstones) rather than writing unloadable state; the store
  itself holds up to 200,000 notes.

## Tests

```sh
cargo test --manifest-path crates/crabby-notes/Cargo.toml
```

## Sync design

`SYNC_DESIGN.md` + `src/sync.rs`: local-first manifest/blob sync
(stable sync ids, SHA-256 content addressing, vector clocks,
three-way merge with conflict copies, 90-day tombstones). Core logic plus the
folder transport (`src/transport.rs`) are implemented and
unit-tested, including a two-store pull/conflict/delete
round-trip and tampered-blob refusal, with hostile-manifest
caps, sync-id grammar, remote-note validation and idempotent
conflict apply. No live sync service, network protocol, or
folder encryption is claimed. Revision snapshots carry
attachment records (metadata only; files beside the store are
never copied by a snapshot).
