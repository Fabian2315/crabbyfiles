# App manifest — `apps/<slug>/app.toml` schema

One manifest per standalone Crabby app. Everything per-app that used to
be hand-maintained — identity, icon, installer config, store listing,
website page data, update channel — is **generated from this file**,
not written 19 times. This is Phase B of the standalone-apps plan
(one monorepo, one shared engine, one manifest per app; tiering is
about launch effort, not availability — anyone can install any single
app alone).

Manifests live at `apps/<slug>/app.toml` for the 19 suite apps.
Validate and generate with the stdlib-only tool:

```
python3 tools/app-manifest/app_manifest.py check           # validate all 19 + drift gate + claims audit
python3 tools/app-manifest/app_manifest.py check-generated # drift gate + claims audit only
python3 tools/app-manifest/app_manifest.py summary         # one line per app
python3 tools/app-manifest/app_manifest.py test            # seeded false-green suite
python3 tools/app-manifest/app_manifest.py generate files
```

`check` is validate + roster pin + drift gate + claims audit +
README table; `check-generated` is the same minus the README table.
The seeded suite (`tools/app-manifest/test_app_manifest.py`, also
`app_manifest.py test`) is wired into both
`.github/workflows/packaging.yml` (same step as
`app_manifest.py check`) and `packaging/test-packaging.py` (proof19;
it previously ran nowhere and could rot unwired). Both wirings pin
a test-count floor (53) and a skip-free OK, because an emptied or
all-skipped suite still exits 0 under unittest — rc0 alone would be
false-green. `test-packaging.py` additionally pins every
packaging.yml checker step as an exact uncommented `run:` command,
so commenting a step out or suffixing `|| true` fails the pin.

`generate <slug>` writes `apps/<slug>/generated/website-page.json` and
`listing-metadata.json`. Generated output is never hand-edited; change
the manifest and regenerate. All 19 apps' generated pairs are
committed under `apps/<slug>/generated/`, and the drift gate
(`check-generated`, also part of `check`, which the packaging
integration gate and `packaging/test-packaging.py` run) regenerates
every pair in memory and byte-diffs it against the committed files:
a missing, stale, extra, symlinked, or non-regular generated entry
fails, as does an `apps/` directory with no manifest. The gate never
writes; fix drift by regenerating, never by hand-editing JSON.

## Tiers

| Tier | Meaning | Apps |
|---|---|---|
| 1 | Flagship: own launch, full page, listings everywhere | files, browser, mail, pdf, archive, terminal, paint, notes, media, office |
| 2 | Utility: own page + download, announced with suite releases | calendar, viewer, editor, tasks, backup, store |
| 3 | Companion: page + bundled download, rides with the suite | calculator, clock, clipboard |

Naming is **Crabby + function** everywhere (Crabby Files, Crabby
Viewer, Crabby Editor, Crabby Tasks, …). Package/binary IDs are
`crabby-<slug>`.

## Schema (schema_version = 1)

All fields below are **required** unless marked optional. The validator
enforces presence; "owner fill-in" fields must exist but carry an
explicit status until Roshan fills them — silence is not a value.

### `[app]` — identity

| Field | Type | Notes |
|---|---|---|
| `name` | string | `Crabby X` display name. |
| `slug` | string | Lowercase `[a-z][a-z0-9-]*`; must equal the directory name; unique across apps. |
| `tier` | int | 1, 2 or 3 (see above). |
| `pitch` | string | One line, 20–160 chars. Real capability only — no invented features. |
| `category` | string | One of the validator's known categories (extend the set in the tool when adding an app). |
| `accent` | string | Canonical uppercase `#RRGGBB`, unique per app. Current values are **proposals** pending owner/brand confirmation (recorded in `[owner] todo`). |
| `icon_master` | path | Canonical repo-relative SVG master, unique per app: script/style/processing-instruction-free, positive `viewBox` (or width/height), at least one drawing element, committed regular file (no symlink/hardlink). ico/icns/png sizes are generated from it (generation owed, see below). |

### `[binary]` — crate / package identity

| Field | Type | Notes |
|---|---|---|
| `package_id` | string | Must be `crabby-<slug>`. This is the installer/listing/update identity. |
| `crate_path` | path | Existing crate directory; must exist. |
| `crate_name` | string | Must match `name` in that crate's `Cargo.toml` — checked, so renames can't drift silently. |
| `binary_name` | string | Must equal `package_id`. |

Known drift, recorded honestly in the manifests: Files' crate is
`crabbyfiles` (`crates/app`, on `crates/core`), Viewer's is
`crabby-image-viewer`, Editor's `crabby-text-editor`, Tasks'
`crabby-task-manager`. Their `package_id`s are the target
`crabby-<slug>` form; whether to rename crates or keep crate ids as
package ids is an owner decision in each manifest's `[owner] todo`.
The other 15 crates already match `crabby-<slug>`. This exception
list is pinned in the tool (`KNOWN_SUITE_ID_DRIFT`): the claims
audit fails on any other crate/package naming drift, and on an
exception left behind after a crate rename makes it stale.

### `[associations]` — file associations / defaults

| Field | Type | Notes |
|---|---|---|
| `status` | string | `proposed-owner-confirm` until registered with an OS. |
| `extensions` | string[] | Lowercase, no leading dot. Proposed set, from what the app actually opens. |
| `mime_types` | string[] | Proposed MIME types. |
| `default_for` | string[] | Types the app claims as **default** handler. Pinned empty: owner decision per platform, unmade; a manifest edit alone must not claim it (update the pin in the tool and this doc when decided). |

### `[platforms]`

| Field | Type | Notes |
|---|---|---|
| `targets` | string[] | Non-empty subset of `windows`, `linux`, `macos`. |
| `status` | string | Honest release state, pinned to reality: `released-prerelease-unsigned` (all 19 apps since v0.2.0, 2026-12-19, Windows+Linux), nothing `released-signed`. A manifest edit alone must not mint a release; update the pin and this doc when one ships. |

### `[listing]` — store/directory metadata

| Field | Type | Notes |
|---|---|---|
| `short_description` | string | Listing one-liner (defaults to the pitch). |
| `long_description_status` | string | `owner-fill-in` until hand-written. Tier 1/2 long copy is real writing, never generated boilerplate. |
| `long_description` | string, optional | The hand-written long copy (200–4000 chars). Required exactly when `long_description_status = "hand-written"`, forbidden while `owner-fill-in`. Included in generated listing/website JSON only when present. Currently hand-written for 15 apps; still `owner-fill-in` for archive, files, media, office. |
| `keywords` | string[] | Search keywords for listings/directories. |
| `license` | string | `MIT`. |
| `homepage` | URL | Suite hub. |
| `page_url` | URL | `https://crabbyfiles.com/apps/<slug>`. |
| `support_url` | URL | One repo, per-app labels (`app:<slug>`) — not 19 trackers. |

### `[website]` — page data

| Field | Type | Notes |
|---|---|---|
| `path` | string | Must be `/apps/<slug>`. |
| `screenshots_dir` | path | One app's canonical gallery dir under `screenshots/` (not the `screenshots/apps` container, no ancestor/descendant overlap with another app's gallery). Must hold a real Light/Dark/Glass trio: every `*-light.png`/`*-dark.png`/`*-glass.png` under it is a regular, non-hardlinked PNG with a valid IHDR header. Missing/empty is an error, never a warning. |
| `page_status` | string | Pinned: `live-as-homepage` (Files), `planned` (the other 18); no `/apps/<slug>` page is `live` yet. |

### `[release]` — version / update channel

| Field | Type | Notes |
|---|---|---|
| `version_source` | string | `crate Cargo.toml` — the crate is the version truth. |
| `current_version` | semver | Must equal the crate's `Cargo.toml` version — checked. Bump both together. |
| `update_channel` | string | Must be `<slug>-stable`. One update mechanism in the shared engine; per-app channels. |
| `tag_prefix` | string | Must be `<slug>-v` (e.g. `pdf-v0.2.0`). |

### `[limits]` — honest limits

`honest_limits` (string[], non-empty, enforced): what the app does
**not** do, stated plainly — unsigned builds, unproven interop,
narrower format/codec coverage, not-yet-released status. Listing and
page copy must not contradict this list. This is the anti-hype field;
an empty one fails validation.

### `[owner]` — decisions only Roshan can make

`todo` (string[], non-empty, enforced): accent confirmation,
package-id renames, default-handler claims, long-description
writing, and anything else that must not be guessed. Generators
surface this list; they never resolve it, and emptying it does not
resolve it either.

## Validation rules (enforced by `app_manifest.py check`)

Schema v1 is **closed and type-strict**: manifest fields feed
installer/listing/website generators, so unknown sections/keys,
wrong types (including `tier = true`), and merely plausible values
are errors. Adding a field is a schema change in this doc and the
tool together.

- `schema_version == 1`; every required section/key present; no
  unknown sections or keys; sections are tables, strings are
  strings, lists are lists of strings without duplicates.
- The manifest set is exactly the documented 19-app roster above
  (slug, tier, display name, category pinned in the tool): deleting
  an app, swapping tiers, or renaming an app fails every command,
  not just `check`. Slugs unique, well-formed, and equal to their
  directory names; display names unique. Uniqueness is
  case/Unicode-normalization-insensitive for names, icons,
  galleries, and crate paths/names (aliases that are one file on
  macOS/Windows count as duplicates), and gallery/crate claims may
  not overlap ancestor/descendant.
- `tier ∈ {1,2,3}`; name follows `Crabby X`; pitch 20–160 chars;
  category known; accent canonical uppercase `#RRGGBB`, unique;
  icon master is an existing canonical repo-relative SVG as above
  (absolute, repo-escaping, or aliased `./`/`../`/`//` paths
  rejected — same for `crate_path` and `screenshots_dir`).
- Human copy (pitch, descriptions, honest limits, owner todo) is
  clean: no control/bidi/zero-width/NBSP masking, padding, doubled
  spaces, emoji/symbol glyphs, or markdown/HTML metacharacters;
  keywords are canonical lowercase, at most 12; platform targets
  are in canonical windows/linux/macos order; a hand-written long
  description has at least 30 distinct words (padded copy fails).
- `package_id == binary_name == crabby-<slug>`; `crate_path` exists
  and is claimed by exactly one manifest; `crate_name` and
  `current_version` match the crate's `Cargo.toml`.
- Status fields use fixed vocabularies **and are pinned to the
  state actually reached**: associations
  `proposed-owner-confirm` only (nothing registered), platforms
  all 19 `released-prerelease-unsigned` since v0.2.0 (nothing
  signed), website Files
  `live-as-homepage` / others `planned` (no app page live),
  `default_for` empty, long description
  `owner-fill-in|hand-written`. Reaching a new state updates the
  pin in the tool and this doc together; vocabulary alone never
  grants the claim.
- Listing identity is pinned: license `MIT`, homepage the suite
  hub, `page_url` exactly `https://crabbyfiles.com/apps/<slug>`,
  support the one repo tracker. No free-form URLs into listings.
- Platform targets valid; `website.path == /apps/<slug>`;
  screenshots gallery holds a real PNG Light/Dark/Glass trio
  (error if not — there are no validator warnings left).
- `tag_prefix == <slug>-v`; `update_channel == <slug>-stable`;
  `version_source == crate Cargo.toml`; version is strict semver;
  `honest_limits` is a non-empty list of non-empty strings.
- Extensions match `[a-z0-9][a-z0-9+_-]*` (lowercase, no dot);
  MIME types are well-formed `type/subtype`; `default_for` entries
  are extensions the app lists, claimed by at most one app.
- Committed `generated/*.json` must match the generator byte for
  byte for every app (a missing generated pair is drift too);
  hand-edits and stale regeneration fail `check`. Extra files in
  `generated/`, a symlinked `generated/` or generated file, and an
  `apps/` directory with no manifest also fail — unclaimed or
  linked-in metadata is not generated metadata.
- Claims audit against what actually ships: each manifest's
  `crate_name` must be the binary and package of its row in
  `packaging/suite-apps.tsv` (the single installer catalog; row id
  is the slug except the four documented naming-drift apps; the
  catalog display name equals the manifest name except those four,
  whose display names are pinned), and the crate must build that
  binary — an explicit `[[bin]]` of that name with an existing
  in-crate entry file containing `fn main` and required-features
  that are defined features (or optional dependencies) included in
  `default`, or the implicit `src/main.rs` entry point (also
  containing `fn main`) with autobins not disabled. The `fn main`
  check is lexical, not rustc. Status and
  URL vocabularies, icon/crate existence, and association
  extension/MIME format are pinned by the schema rules above.
  What this cannot prove offline: that a pitch or association
  claim matches a running binary's real capability (manifest
  MIME sets are deliberately wider than the catalog's desktop
  `MimeType` registration subset, so they are format-checked, not
  subset-checked). Capability claims stay review + honest-limits
  territory until a store/website consumer exists to verify
  against; no capability was invented to make this audit pass.
- The README app table agrees with the manifests: one row per app,
  name/pitch/tier/status/icon/page slug exactly as manifested.
  Rows hidden in HTML comments, `<pre>` blocks, or backtick/tilde
  code fences do not count as published rows.

## What this does not do yet (owed, testing-at-end)

Recorded here and in the PR; per the testing-at-end rule these are
owed before the pipeline is called done:

- Icon generation: SVG master → ico/icns/png size sets per app.
- Installer generation from manifests (Inno/MSIX, AppImage/deb/AUR,
  dmg) + SHA256SUMS — Phase C proof on one Tier 2 app first.
- Website hub + `/apps/<slug>` page rendering from generated JSON.
- Listing submission (winget/Store/AUR/Flathub/Homebrew) — gated on
  the signing/store-identity decision, as with Files today.
- Owner fill-ins in each `[owner] todo` and `[listing]
  long_description_status` (archive, files, media, office).
- ~~Wiring `tools/app-manifest/test_app_manifest.py` into
  `.github/workflows/packaging.yml` and `packaging/test-packaging.py`~~
  done proof19, with test-count/skip floors; `check` alone still
  does not run the seeded suite.
