# Crabby Notes and Crabby Media — release state

Both apps run on the Crabby UI engine (own platform/render/text/theme
crates, pure Rust, audited dependencies only, no C/frameworks/webview,
no telemetry). Light, Dark and Glass themes; shared density/text-scale
settings drive title bars, rows, cards and controls. Screenshots live
in `screenshots/apps/notes/` and `screenshots/apps/media/`.

## Crabby Notes (`crates/crabby-notes`)

- Three panes: notebooks/tags/views, note cards, editor. Markdown
  preview (headings, lists, checklists, tables, code, links),
  full-text search with `#tag` filters, pin/archive/trash/restore,
  duplicate (Ctrl+D), markdown export (never overwrites an earlier
  export), wiki-link/backlink/related strip, attachment metadata.
- Editing is cursor-based (`editing::EditorBuffer`): arrows,
  Home/End, line motions, Ctrl+Backspace word delete, undo/redo
  (Ctrl+Z / Ctrl+Y, typed runs coalesce). While editing the body it
  shows the markdown source with the cursor; Esc returns to the
  rendered preview. Title editing is single-line with a cursor.
- Edits autosave to the `--store` file after a short debounce
  (atomic write); Ctrl+S saves immediately. Demo mode (`--demo`, the
  default without `--store`) is labeled and never saved.
- "+ Notebook" creates a notebook and renames it inline (Enter/Esc
  finishes); "+ Tag" adds a tag to the selected note. Permanent
  delete from Trash requires a confirming second click.
- Honest gaps: no rich-text WYSIWYG (source editing + preview is the
  model), no cloud sync (a local sync manifest/merge planner exists
  in `sync.rs` but no transport is wired), attachments are metadata
  plus integrity checks — files are not embedded or opened from the
  GUI yet, and revision history exists in the model/agent API but has
  no GUI panel yet.

## Crabby Media (`crates/crabby-media`)

- Library scan of real folders, search, Songs/Videos/Albums/Artists/
  Playlists/Recently played/Smart playlist views, queue with
  shuffle/repeat, seek, volume/mute, subtitle sidecar selection
  (CC pill cycles), cover art, waveform/spectrogram analysis strip.
- Pure-Rust decoding: WAV/AIFF/FLAC/Ogg Vorbis/FLAC, MPEG Layers
  I/II/III; AVI/MP4 demux with Motion JPEG/raw frames. Output is
  ALSA-direct, a player pipe, or honest decode-only; the transport
  label always names the active path. The no-folder demo catalog is
  labeled demo data with stub output.
- Action chips under the view title: Play, Play next, Add to
  playlist / Remove, New playlist, Next playlist. Lists scroll
  (wheel, PageUp/PageDown, scrollbar with position label). Search is
  click-to-focus (Ctrl+F); Space toggles playback only when search
  is not focused; M mutes; Left/Right seek 10 seconds.
- Session persistence (`persist.rs`): playlists, recently played
  with counts, queue + position, volume/mute and shuffle/repeat are
  saved locally (atomic text file, tracks by path) and restored on
  the next launch **paused** — real folders never autoplay. Entries
  whose files left the library are dropped and counted in the status
  line. `--state PATH` / `CRABBY_MEDIA_STATE` overrides the location,
  `--no-state` disables it. Unknown CLI options are an error.
- Honest gaps: Ogg Opus is indexed but not yet playable (CELT
  synthesis is not bit-exact at high rates), inter-frame video codecs
  (H.264 etc.) are indexed-only and labeled as such, AAC in MP4 is
  not decoded, there is no tag editing, no playlist rename/reorder
  GUI yet (model supports it), and no network streaming or telemetry.

## Notes Leap-34: health panel, tag taxonomy, hubs, rollup

- **Library health** (`src/leap34.rs`, Health panel /
  `CRABBY_NOTES_RENDER_STATE=health`): deterministic
  0-100 score aggregating orphan notes, broken wiki-link
  targets, duplicate-title groups, stale (180d+),
  untagged, empty and unfiled notes over the existing
  `links` primitives; issue rows click through to the
  note. Trashed notes are excluded and never edited.
- **Tag taxonomy**: near-duplicate tag suggestions
  (plural/singular, `-`/`_`/separator variants, edit
  distance 1 typos) with the larger tag as target;
  merging needs a second confirming click (GUI) or
  always-confirm (agent) and retags live notes only.
- **Hub notes + rollup**: most-linked notes by
  inbound+outbound wiki links; checklist completion and
  reminder pending/overdue rollup.
- **Agent facade (Leap-34)**: `note_health`,
  `tag_taxonomy`, `hub_notes`, `checklist_rollup`
  (sensitive reads) and `tag_merge_apply` (sensitive,
  always-confirm).
