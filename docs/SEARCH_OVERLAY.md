# Crabby Search Overlay

Spotlight-like unified search for the Crabby suite, in
`crates/crabby-search/` (root workspace member, path
dependencies only, zero new external
dependencies, pure Rust on the Crabby UI engine: own
platform/render/text/theme crates, no C, no frameworks, no
webview, no emojis — icons are drawn vector shapes).
Navy/crab/paper palette, Light/Dark/Glass; glass is chrome
only, the preview pane stays opaque paper in every theme.

## What it does

- One ranked list over six providers: **apps, files,
  settings, actions, calculator, clipboard**, behind a
  `Provider` trait (`id/label/category/status/note/items`).
- **Fuzzy ranking**: exact > prefix > word-prefix > substring
  > subsequence, with consecutive-run and word-boundary
  bonuses, spread/length penalties, keyword matches at 3/4
  weight, subtitle at 1/2, a small per-category nudge, and
  multi-token AND (`crabby terminal`). Matched letters are
  highlighted in the title.
- **Recents/frequents**: executing records frecency
  (frequency + recency with ~30-day decay, capped so it
  reorders near-ties without burying exact matches). Empty
  query shows recents first, then suggestions. History
  persists with `--store` (line format, ids only).
- **Keyboard-first**: type to search (focus is always the
  query), Up/Down, PageUp/PageDown, Enter runs, Tab/Shift+Tab
  cycles category chips, Ctrl+1-9 quick-runs the numbered
  rows, Alt+1-8 applies a fix/recovery chip, Ctrl+K clears,
  Ctrl+Z undoes, Esc clears then closes.
  Destructive actions require a second Enter to confirm.
- **Query prefixes**: `app:` `file:` `set:` `act:` `clip:`,
  `>` actions, `=` calculator; bare math (`128*46`,
  `sqrt(144)`, `50%`) is detected automatically.
- **Query-understanding chips** (`src/overlay_chips.rs`):
  category chips carry facet counts over the unfiltered
  top-60 (zero-count categories disabled-looking but still
  clickable, capped counts marked `60+`); a row under them
  shows scope/terms/phrases/exclusions/operators/conversion
  as parsed, diagnostic chips for broken/contradictory
  operators with a clickable fix, and an empty list explains
  itself (headline reason) with widening-rewrite,
  typo-suggestion (non-clipboard/non-sensitive titles only)
  and clear-filter chips. Click or Alt+1..8 applies a chip;
  chips only rewrite the query or clear the filter, never
  execute. Scope prefixes are stripped before diagnosis and
  re-attached to rewrites; labels are sanitised and bounded.
- **Preview pane**: heading, category + honest source chips,
  description, metadata (kind/size/modified for files, etc.),
  and the action button whose label says whether Enter acts
  or only explains.

## Honest provider status (shown in the UI, enforced in code)

| Provider | Status | Reality |
|---|---|---|
| Apps | Catalog + host plan | 20 Crabby suite apps with keywords; Enter launches the installed suite binary via the validated host plan (`agent::host_plan`, allowlisted id-to-binary map, sibling/`PATH` resolution; missing binary is an honest error, demo dry-runs). |
| Installed apps | Live / Not wired yet | OS enumeration (`src/installed_apps.rs`): Linux `.desktop` (XDG dirs incl. Flatpak/Snap exports, `NoDisplay`/`Hidden`/`OnlyShowIn` honored, `Exec=` reduced to the bare program name — arguments never stored), macOS `.app` bundles (`Info.plist` display name/bundle id, background `LSUIElement` skipped, binary-plist fallback to bundle name), Windows Start Menu `.lnk`/`.url` name-only (targets/URLs never read). Bounded (2,000 apps / 512 dirs / depth 4 / 256 KiB per entry), first-root-wins dedupe, control-char sanitized, truncation reported in the note. Enumeration never executes anything; Enter launches via the host plan (`gio launch` of the absolute `.desktop` entry, else the bare enumerated program with no arguments). |
| Files | Live scan / Live index / Demo data | Default: real bounded walk at startup: home `Documents`/`Downloads`/`Desktop` (or `--scan-root`), depth 3, 4000-entry cap, names + size + mtime only. With `--index` / `--index-cache PATH`: the persistent CrabbyFiles index (`src/file_search.rs` over `crabby-core`) — crawl once, cache validated against roots, mtime-pruned incremental update on reopen (full refresh also sees in-place edits), operator search (`ext:` `size:` `modified:`/`dm:` `path:` `name:` `kind:` `content:"phrase"`), ranked by name quality + content occurrences + recency with score breakdown, fuzzy fallback for plain typing, overlay caps 60k entries / 2k content docs with truncation reported in the provider note, progress + cooperative cancellation in the library API (cancelled refresh keeps the previous index). `--demo` swaps in a labelled fixture. Enter opens via the host plan: folders in CrabbyFiles, files in their default app (`xdg-open`/`gio open`/`open`, CrabbyFiles `--select=` fallback); relative/`~` paths never plan. |
| Settings | Catalog + host plan | All 59 Shell Settings core pages (`settings_catalog.rs` mirrors `settings_core::CORE_PAGES`: title, bundle, honest backend-status label, Shell keywords plus legacy alias keywords, so `wifi` → Wi-Fi & Ethernet and `appearance`/`wallpaper` → Theme & accent); Enter spawns `crabby-shell --open-settings=crabby-settings://<core-id>` (allowlisted core ids + legacy slugs only, unknown/hostile refused) and closes the overlay on success. Stored/sibling/locked pages are labelled as such in subtitle and preview, never upgraded. The catalog is a hand mirror until a shared crate owns it; count/bundle/backend census are test-pinned. |
| Actions | Mixed | Theme switching and clear-recents are real inside the overlay (clear is undoable). Lock/sleep/restart/shut down/screenshot/terminal-here run fixed allowlisted argv chains via the host plan; empty trash and new folder are host filesystem plans behind the destructive confirmation. Demo dry-runs everything. |
| Calculator | Live | Own evaluator (`+ - * / % ^`, parens, postfix percent, `pi`/`e`, sqrt/abs/round/floor/ceil/ln/log10/sin/cos/tan); Enter copies the result via the platform clipboard. No units/variables — that is Crabby Calculator's job. |
| Clipboard | Live store / Demo data / Not wired yet | With `--clipboard-store PATH`, real Crabby Clipboard history via `crabby-clipboard`'s public load API (read-only, never saved back; corrupt/sensitive/duplicate drops reported by count in the provider note), refreshed when the store file changes: new copies appear and removed entries stop showing without restarting the overlay. Sensitive-looking entries are excluded at the provider boundary — no result field carries them and a secret-substring query matches nothing. Body-text token matching with provider rank hints; caps 50 (empty query) / 100 (query). By default the canonical clipboard store is read (`$XDG_DATA_HOME/crabby/clipboard-history.crabby` Linux, `~/Library/Application Support/Crabby/` macOS, `%APPDATA%\Crabby\` Windows; `CRABBY_CLIPBOARD_STORE` honoured, `--no-clipboard-store` opts out; the Clipboard app does not yet default to that path, so until it does the provider is live-but-empty unless env/flag points at its store). Opted out / no usable per-user base: no entries, labelled not wired. Demo entries under `--demo`; injected entries still accepted for host integration. Refresh is stamp-checked on query/note/status (primary + backup file identity/length/mtime), not a filesystem watcher: a store that appears after startup goes live, a deleted store clears its entries, an unreadable primary recovers from the last-good backup with the note saying so, and a store that becomes unreadable keeps the last loaded entries, labelled, until a readable store replaces it. |

| Saved | Live store / Demo data / Not wired yet | Named queries over `SavedSearchStore` (`src/saved_searches.rs` shared handle: provider, overlay keys and agent verbs mutate one store). At the canonical default (`saved-searches.crabby` beside the clipboard store; `CRABBY_SEARCH_SAVED_SEARCHES` / `--saved-searches PATH` overrides, `--no-saved-searches` opts out): atomic line-format persistence, stamp-refresh on query (external edits appear, deleted store clears, unreadable store keeps last loaded entries labelled, a foreign file is never parsed or overwritten and mutations refuse by name, write failures roll back). Enter applies the saved query and records the run — nothing else executes; Ctrl+S saves the current query under a name typed in the search field; Delete removes the selected saved search behind a confirm press (undoable). Headless `--saved-list` / `--saved-add NAME QUERY` / `--saved-remove NAME` / `--saved-run NAME` against the same path. `saved:` prefix + Saved chip scope results. Opted out / no usable per-user base: no entries, labelled not wired. Demo fixture labelled, mutations in memory only. Credential-shaped names/queries are marked sensitive for agent reads; saved queries are never federated. |

The bounded file scan skips credential-named entries
(`credentials.json`, `*.pem`, ...) and never lists or descends
symlinks, so a planted link cannot widen the scan. Executing
never pretends: catalog items become a validated host plan
(allowlisted programs/args, nothing from query text); the GUI
spawns it and closes on success or stays open with the honest
failure, demo dry-runs, and the agent
`Execution { wired: false, host_plan }` hands the plan to its
host. There is **no global hotkey, no background
indexer/filesystem watcher (indexing is synchronous at
startup/refresh), and no window translucency beyond the
Glass theme's painted chrome** yet.

## Semantic agent API (`src/agent.rs`)

Library facade over the same engine/ranking as the GUI,
following the suite pattern (crabby-clipboard/crabby-services):

- Permissions: `can_query` (default on), `can_execute`,
  `can_read_clipboard`, `can_read_sensitive`,
  `require_confirmation` (all default off/on-safe). A shared
  `SessionQuota` (request/mutation caps + grant expiry) is
  enforced on query/execute/undo; query text (512 chars),
  result limit (100) and the audit ring (10,000) are capped.
- On the suite agent bus, `search.query` is a **sensitive**
  verb (not covered by `readonly`): file results are scoped
  to the host's granted roots with `Deny` carve-outs excluded
  (no roots = no file names), the installed-apps inventory is
  present only with the host flag
  `--allow-search-installed-apps`, and clipboard is not wired.
- `query(text, limit, now)` — ranked `ResultView`s carrying
  category, provider, honest status label, score, verb,
  `wired` and `destructive` flags. Clipboard results are
  withheld without `can_read_clipboard`; sensitive-looking
  entries stay masked without `can_read_sensitive`.
- `execute(id, confirmed, now)` — destructive actions need
  confirmation; copy/theme/clear-recents really act (host
  applies `copy_text`/`theme`); catalog items return
  `wired: false` plus the validated `host_plan` for the host
  to perform. Every attempt is audited; frecency records intent.
- `undo(now)` — restores recents after clear-recents, and
  the prior saved-searches store after a save/delete.
- Saved searches: `list_saved_searches` (can_query),
  `save_saved_search` / `delete_saved_search`
  (can_execute + confirmation, undoable, audit counts
  only — never the query) over the shared store handle
  the host wired in; without one they refuse as not
  wired. Executing a saved-search result returns
  `apply_query` and records the run. The suite agent bus
  does not expose these verbs yet (catalog surface).
- `actions()` / `providers()` — capability and honest-status
  discovery. Not a network endpoint; needs the suite agent
  bus with caller authentication before exposure.

## Run / test / screenshots

```sh
cargo run  --manifest-path crates/crabby-search/Cargo.toml -- --demo
cargo run  --manifest-path crates/crabby-search/Cargo.toml -- --store ~/search-history.crabby
cargo run  --manifest-path crates/crabby-search/Cargo.toml -- --clipboard-store ~/clipboard.crabby
cargo test --manifest-path crates/crabby-search/Cargo.toml
cargo run  --manifest-path crates/crabby-search/Cargo.toml -- \
  --theme glass --query terminal --render out.png
```

`--render` implies demo data (deterministic, labelled) and
supports `--query`/`--select` for state screenshots. QA shots
live in `~/workspace/crabbyfiles-marketing/batchc-search/`
(Light/Dark/Glass recents, results+preview, calculator,
files).

## Integration checklist (coordinator)

1. Add `crates/crabby-search` to root workspace members; drop
   the crate's empty `[workspace]` table and its `Cargo.lock`.
2. Crabby Shell: global hotkey + overlay window placement
   (app launching, settings deep links and system actions now
   run from the standalone overlay via the host plan).
3. CrabbyFiles indexer: done as opt-in (`--index` /
   `--index-cache`); remaining: background indexing + watch
   updates so it can become the default without blocking
   overlay startup. Saved-searches UI surface done
   (2026-12-23, chief lane 5: Saved category/provider,
   Ctrl+S/Delete/Enter-apply in the overlay, headless CLI,
   agent verbs); remaining: a canonical default
   saved-searches store location shared by Search/shell,
   and suite-bus exposure of the saved-search verbs.
4. Crabby Clipboard store: done as opt-in (`--clipboard-store`,
   sensitive entries excluded, refreshes when the store
   changes, backup recovery labelled). Remaining: a canonical
   default store location shared by Clipboard/Search/shell.
5. ~~OS installed-apps enumeration~~ done (Leap 4, see table);
   remaining: real Windows/macOS enumeration proof on hardware,
   binary-plist parsing, and launching via shell integration.

## Unit-conversion quick answers (2026-12-18)

`crates/crabby-search/src/unit_convert.rs` answers
`5 km in miles`, `100 °F to °C`, `1 GiB in MB`, `72 mph to kmh`
across length, mass, volume, time, temperature (affine),
data (decimal KB/MB and binary KiB/MiB kept distinct and
labelled), speed, area, energy, and pressure. Currency is
deliberately not converted: rates need a network source and a
timestamp, so those queries stay ordinary search text, as do
cross-dimension and malformed queries. Wired (2026-12-18, chief lane 5): `UnitConversionProvider`
in every provider assembly (demo/live/indexed), Calculator
category, rank-hinted as an exact quick answer, copy-on-Enter
copies the answer with its unit, preview shows long form,
factor/affine rule, inverse and related units; `convert:` /
`unit:` / `units:` scope prefixes, fractions (`1/2 inch in
mm`) and scientific notation parse, agent execute rebuilds
from the `convert:` id, and `explain_query` reports the
conversion answer. Settings catalog expanded to 21 pages
aligned with the shell's 16 categories, each carrying a
`crabby-settings://<page>` deep link that the shell resolves
(`crates/crabby-shell/src/settings_deeplink.rs`,
`--open-settings=<link>` / `--settings-page=<slug>` opens
Settings on that category; row-focus segment validated and
scrolls that row into view via the registry deep link;
unknown rows land on the category with an honest status).
Overlay Enter performs that handoff itself via the host plan
(allowlisted slugs, `crabby-settings://` deep link, close on
success, demo dry-run).
