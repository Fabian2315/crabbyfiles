# Crabby Search

Spotlight-like unified search overlay for the Crabby suite:
apps, files, settings, actions, calculator and clipboard in
one keyboard-first list with fuzzy ranking, recents/frequents
(frecency), a preview pane, and a semantic agent API — on the
shared Crabby UI engine (own platform/render/text/theme
crates, pure Rust, no frameworks, no webview, no new
dependencies, no emojis; Light/Dark/Glass with glass chrome
only and opaque preview paper).

The crate is intentionally standalone for now: it carries its
own empty `[workspace]` table so it builds without touching
the root workspace. Suite integration only needs to add
`crates/crabby-search` to the root members list (and drop that
table and this crate's `Cargo.lock`). Full design and honest
limits: `docs/SEARCH_OVERLAY.md`.

## Run

```sh
cargo run --manifest-path crates/crabby-search/Cargo.toml
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --store ~/search-history.crabby
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --clipboard-store ~/clipboard.crabby
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --saved-searches ~/saved-searches.crabby
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --saved-searches ~/saved-searches.crabby --saved-list
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --index-cache ~/crabby-search-index.bin
cargo run --manifest-path crates/crabby-search/Cargo.toml -- --theme glass --query terminal --render out.png
```

Type to search. Prefixes scope results: `app:` `file:` `set:`
`act:` `clip:` `saved:`, `>` for actions, `=` for calculator
(bare math like `128*46` works too). Up/Down select, Enter
runs, Tab cycles category, Ctrl+1-9 quick-runs, Ctrl+S
saves the current query as a saved search (name typed in
the search field, Enter saves, Esc cancels), Delete
removes a selected saved search after a confirm press,
Ctrl+Z undoes, Esc clears then closes. Destructive actions need a second
Enter to confirm. Category chips carry facet counts for the
current query (zero-count categories render disabled but
stay clickable); the row under them shows how the query was
understood (scope, terms, phrases, exclusions, operators,
conversion), diagnostics for a broken operator with a
clickable fix, and an empty result list explains itself with
widening-rewrite and typo-suggestion chips - click one or
press its Alt+1..8 number to apply the rewritten query.

## Honest provider status

Every result carries its source label in the UI; nothing
pretends to be wired when it is not.

| Provider | Status today |
|---|---|
| Apps | Catalog of Crabby suite apps plus OS installed-apps enumeration. Enter launches via the validated host plan (allowlisted suite binary; `gio launch`/bare program for installed apps). |
| Files | **Live bounded scan** of home document folders (depth 3, 4000 entries, names + metadata only) or `--scan-root` by default; with `--index` / `--index-cache PATH` the **persistent CrabbyFiles index** (crawl once, mtime-pruned incremental update, operator + content search: `ext:` `size:` `modified:` `path:` `kind:` `content:`, ranked by name/content/recency, capped at 60k entries / 2k content docs for the overlay, truncation reported). Demo mode uses a labelled fixture. Enter opens folders in CrabbyFiles and files in their default app via the host plan. |
| Settings | Catalog of all 59 Shell Settings core pages (`src/settings_catalog.rs`, hand mirror of `settings_core::CORE_PAGES` with honest backend-status labels; legacy alias keywords merged, legacy slugs still openable); Enter opens the exact page in Crabby Shell Settings via its `crabby-settings://<core-id>` deep link (host plan). |
| Actions | Theme switching and clear-recents work in-overlay (clear is undoable); lock/sleep/restart/shut down/screenshot/terminal/empty-trash/new-folder run via the validated host plan (destructive ones behind confirmation; demo dry-runs). |
| Calculator | Fully real: own evaluator, Enter copies the result. |
| Clipboard | **Live Crabby Clipboard store** with `--clipboard-store PATH` (read-only, never rewritten; refreshes when the store file changes, so new copies appear and deleted entries stop showing without a restart; body-text matching; copy-back works). If the primary store is unreadable the last-good backup copy is used and the provider note says so; if the store is deleted its entries are cleared; if it becomes unreadable the last loaded entries stay, labelled. Sensitive-looking entries are excluded entirely — never shown, searchable, or copyable from Search, on the first load or any refresh. By default Search reads the canonical clipboard store (`$XDG_DATA_HOME/crabby/clipboard-history.crabby` on Linux, `~/Library/Application Support/Crabby/` on macOS, `%APPDATA%\Crabby\` on Windows; `CRABBY_CLIPBOARD_STORE` honoured, `--no-clipboard-store` opts out); the Clipboard app does not yet default to that path, so until it does the provider is live-but-empty unless the env/flag points at the store it writes. `--demo` uses labelled demo entries. |

| Saved | **Live saved-searches store** at the canonical default (`saved-searches.crabby` beside the clipboard store above; `CRABBY_SEARCH_SAVED_SEARCHES` or `--saved-searches PATH` overrides, `--no-saved-searches` opts out) (named queries, atomic line-format persistence, refreshes when the store file changes so external edits appear and a deleted store clears; a foreign file is never parsed or overwritten and mutations refuse by name; an unreadable store keeps the last loaded entries, labelled). Enter applies the saved query and records the run (nothing else executes); Ctrl+S saves the current query under a typed name; Delete removes the selected saved search behind a confirm press (undoable). Headless: `--saved-list`, `--saved-add NAME QUERY`, `--saved-remove NAME`, `--saved-run NAME`. With no usable per-user data directory (or opted out) the provider is honestly not wired and shows no entries; `--demo` uses a labelled fixture (mutations in memory only). A saved name/query that looks like a credential is marked sensitive for agent reads. |

There is no global hotkey or background indexer/watcher yet;
the scan/index happens once at startup (indexing is
synchronous, with progress/cancellation in the library API,
and a failed update keeps serving the previous index). The agent API
is a library facade with permissions (query / execute /
clipboard / sensitive), confirmation for destructive actions,
audit, and undo — not a network endpoint.

## Core (`src/lib.rs`)

- `model` — categories, items, provider trait, fuzzy scoring
  with match highlighting, multi-token AND, frecency history
  with persistence, ranked engine, query prefixes.
- `settings_catalog` — all 59 Shell Settings core pages
  mirrored for Search (id/title/bundle/backend status/
  keywords, legacy alias keywords merged, legacy slugs
  still openable, unknown/hostile page ids refused).
- `providers` — apps/settings/actions catalogs, calculator,
  clipboard (live store with change refresh and labelled
  backup recovery/demo/injected/not-wired), files (live scan or
  fixture), each with an honest `SourceStatus`.
- `file_search` — indexed files provider over the persistent
  `crabby-core` index (open-or-build with cache validation,
  incremental/full refresh, ranked operator/content search,
  fuzzy fallback) plus the saved-search store model (named
  queries, atomic line-format persistence).
- `saved_searches` — the saved-searches surface over that
  store: shared handle (provider + overlay keys + agent
  verbs mutate one store), stamp-refresh on query, foreign
  file refusal, rollback on write failure, demo/not-wired
  honesty, sensitive marking for credential-shaped
  names/queries. Applying a saved search only rewrites the
  query and records the run.
- `explain` — Search Leap-3: query explanation (scope/terms/
  phrases/exclusions/operators), category grouping + facet
  counts, bounded result pagination, and typo-correction
  suggestions drawn only from candidate titles. Wired into
  the agent facade as `explain_query` (see `agent` below)
  and rendered in the overlay as query-understanding chips
  (see `overlay_chips` below).
- `query_recovery` — query diagnostics + zero-result recovery:
  validates a query against the operator grammar the index
  really implements (invalid/empty values, near-miss operator
  names with a rewritten fix, contradictory ext/kind/size/date
  filters, term caps), and plans ordered widening rewrites
  built only from the user's own tokens. Also behind the
  agent `explain_query` verb and the overlay chips.
- `overlay_chips` — the overlay rendering model for
  `explain` + `query_recovery`: facet-count category labels
  (zeros disabled, capped counts marked `60+`), explanation
  chips, diagnostic chips with clickable fixes, and
  zero-result recovery chips (relaxations, typo suggestions
  from non-clipboard/non-sensitive titles only, clear-filter
  when the filter alone emptied the list). Scope prefixes
  are stripped before diagnosis and re-attached to every
  rewrite, labels are sanitised/bounded, and a chip can only
  rewrite the query or clear the filter - never execute.
- `calc` — arithmetic evaluator (`+ - * / % ^`, parens,
  percent, `pi`/`e`, sqrt/abs/round/floor/ceil/ln/log10/trig).
- `agent` — semantic facade: query/execute/undo behind
  permissions, clipboard withholding + sensitive masking,
  destructive confirmation, audit; catalog executes return a
  validated host plan with `wired: false` until the host spawns it.
  `explain_query` wires `explain` + `query_recovery` behind
  the same gates: parse summary, facet/group counts over
  visible results (clipboard counts as 0 without permission,
  capped counts flagged), diagnostics always, relaxations
  and typo suggestions only on zero visible results, with
  suggestion words drawn only from titles the caller may
  already see (clipboard needs `can_read_clipboard`,
  sensitive titles need `can_read_sensitive`).
  `list_saved_searches` (can_query) and
  `save_saved_search` / `delete_saved_search`
  (can_execute + confirmation, undoable, audit counts
  only — never the query) operate on the shared store
  handle; without one they refuse as not wired.
  Executing a saved-search result returns `apply_query`
  and records the run.
- `store_paths` — canonical default store locations for
  saved searches + clipboard (per-OS bases, env overrides,
  opt-outs, hostile bases refused, no cwd fallback).
- `png` — dependency-free PNG writer for screenshot QA.

## Tests

```sh
cargo test --manifest-path crates/crabby-search/Cargo.toml
```
