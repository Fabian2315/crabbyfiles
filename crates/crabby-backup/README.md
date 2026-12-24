# Crabby Backup

Local snapshot backup on the Crabby UI engine (own platform / render /
text / theme crates, pure Rust, no C, no frameworks, no webview).
Navy / crab / paper suite styling, Light / Dark / Glass, opaque
dialogs, no emojis.

## What works

Core library (`src/lib.rs`), all exercised by unit tests against real
temp directories:

- **Job model** — name/slug, sources, destination, schedule
  (manual / hourly / daily / weekly, UTC model with `next_after`),
  retention (keep-last-N and/or keep-days), excludes, enabled flag.
  Validation rejects a destination inside a source or vice versa,
  and rejects a malformed exclude pattern by name.
- **Exclude patterns** (`src/excludes.rs`) — path-aware globs on
  each entry's path relative to its source root, directories
  included (previously patterns only ever matched file/link names,
  so a `target` exclude never stopped `target/` contents being
  backed up). A bare name (`target`, `*.tmp`, `.DS_Store`) matches
  at any depth and prunes a matching directory's whole subtree —
  not recorded, not recreated empty on restore, counted once in
  the run report. `docs/*.md` matches that path at any depth,
  `/build` anchors to the source root, `build/` matches
  directories only (a symlink to a directory is not one), `**`
  spans whole segments, and within a segment `*` / `?` / `[...]`
  work as usual; matching is case-sensitive. A later `!pattern`
  re-includes (last match wins): `build/` then `!build/keep.txt`
  backs up exactly that file, descending into the excluded
  directory to find it and recording the directory only because
  something under it was kept. The source root itself is never
  excluded. Set them with repeatable `exclude <pattern>` jobs-file
  lines or `--add-job --exclude <pattern>` (which replaces the
  `*.tmp` / `.DS_Store` defaults).
- **Snapshot manifest** — plain-text `manifest.txt` per snapshot:
  every file's relative path, size, mtime and SHA-256 (foundation's
  audited pure-Rust `crypto::Sha256`), plus an `empty-dir` record
  for each directory holding no backed-up file in its subtree
  (truly empty, nested empties each listed, an empty source root,
  or a directory whose only content was excluded/skipped).
  Readable and diffable in any editor; unsafe paths (`..`,
  absolute), duplicates and empty-dir records contradicting the
  file list are rejected on parse. Manifests written before
  `empty-dir` records existed have none and parse byte-identically
  (same canonical text, so the parent-digest chain is undisturbed);
  the next backup of such a job starts recording empty dirs.
  Every directory the scan walks (source roots, intermediate
  folders, empty directories) also gets a `dir` record with its
  modification time and permission mode (Windows read-only flag
  maps to `0555`/`0777`); a folder chmod shows in the run diff
  and in snapshot compare as `dir modes ~N`, an mtime-only touch
  does not (folder mtimes move with their contents; the fresh
  value is recorded either way). Manifests written before `dir`
  records parse byte-identically and restore without directory
  metadata. Contradictory `dir` records (duplicate, same path
  as a file/link, under a file/link) are rejected on parse.
- **Incremental backup + deduplication** (`src/dedup.rs`) — scan +
  hash, diff against the previous snapshot (added / changed /
  deleted / unchanged), then store content in the job's
  content-addressed chunk store (`<job-id>/chunks/<2-hex>/<62-hex>`):
  content-defined chunking (gear-hash rolling boundary, 16 KiB min /
  256 KiB max, ~64 KiB average) splits each file, chunks are kept
  once under their SHA-256, and the manifest records ordered
  `chunk` references per file. Unchanged files reuse the previous
  references, duplicate files and unchanged regions of edited large
  files (boundaries resync after an insertion) are stored once;
  run reports count new vs reused chunk bytes. Built in a
  `.partial-` folder and renamed into place, so an interrupted run
  never looks complete. Each run also journals a `checkpoint.txt`
  in the partial (one record per fully-ingested file, batched
  fsync): after a crash/kill/power loss the next run of the same
  job shape (sources + excludes fingerprint) adopts the partial,
  completes it under the interrupted snapshot id, and reuses
  checkpointed files without re-ingesting when the fresh scan
  hash matches and every recorded chunk is still present
  (`resumed_files`/`resumed_bytes` in the run report, CLI suffix,
  history note; partial listing shows the checkpointed count).
  Changed sources, missing chunks, and foreign/corrupt
  checkpoints fall through to normal ingest or a fresh partial;
  non-matching partials are never adopted or deleted implicitly.
  Cooperative cancel and ordinary errors still remove the
  partial. Partials and catalog health are operator-visible:
  `--partials <job-dir>` lists interrupted backup/import
  partials with checkpoint state, `--catalog-check <job-dir>`
  reports chain issues/warnings, partials, unparseable
  snapshot dirs and non-directory entries by name, and
  `--discard-partials <job-dir> [--min-age-secs <n>]`
  explicitly discards partials under the job lock (symlinks
  and malformed names refuse by name; chunks stay in the
  store). Agent facade mirrors: `partial_snapshots` /
  `catalog_check` reads, prune-gated `discard_partials`.
  GUI dialog and bus registration remain owed. The scan still hashes every source -- resume saves
  the second read (chunking) of already-ingested files.
  Symlinks are preserved as links, never followed: verbatim
  target (relative/absolute/dangling) plus file/dir kind in a
  `symlink` manifest record, materialized under `files/` where
  the OS allows (manifest-only `stored=0` where it refuses, e.g.
  Windows without symlink privilege); non-UTF-8 targets and
  special files (FIFO/socket/device) are skipped and counted.
  Hard links are preserved as one inode, not two copies: paths
  sharing an inode (Unix device+inode, link count > 1) record
  the first sorted path as primary and a `hardlink` record on
  each secondary (which still carries its own size/hash/chunks,
  so it verifies and restores alone); restore lands a secondary
  as a staged hard link to the hash-verified restored primary,
  re-links an identical-but-separate existing secondary as a
  metadata-only action on Unix, and falls back to a verified
  byte copy when the primary is not restored or sits on another
  filesystem. Duplicate content in separate inodes is never
  merged. Detection is Unix-only (no stable Windows file
  identity in std); a Unix-made manifest still restores its
  links on Windows.
  All-zero chunks are stored and restored as holes
  (seek-skipped on restore, `set_len` at ingest; legacy plain
  files skip zero runs too), so a sparse source does not
  allocate its zero regions again where the filesystem
  supports holes (NTFS needs a sparse flag std cannot set);
  the restore report counts `sparse_bytes`. Chunks are still
  read and hash-verified before any hole is skipped.
  Manifests
  written before dedup have no `chunk` records: those files stay
  plain under the snapshot's `files/`, parse byte-identically
  (parent-digest chain undisturbed), and verify/restore as before;
  the next backup migrates the job to chunked storage.
- **Chunk garbage collection, plan-first** — `plan_gc` /
  `--gc-plan <job-id>` reports chunks no manifest references
  (plus missing referenced chunks and unrecognized store entries,
  which are never deleted); `execute_gc` / `--gc-execute <job-id>`
  prints the plan, re-plans, and deletes only chunks still
  unreferenced. Retention pruning never deletes chunks implicitly.
  GC refuses (fail-closed) when a `.partial-` snapshot exists or
  any snapshot manifest is missing/unparseable, since the
  referenced set would be unknowable.
- **Verify** — re-hash every file in a snapshot (chunked files are
  re-assembled from the store, hash-verifying every chunk and the
  whole file; missing/corrupt chunks are named); reports missing
  and corrupt files by name, recorded empty directories missing
  from `files/`, stored symlinks missing/retargeted there, and
  unlisted files/directories/links present there.
  Restore assembles chunked files to a temp file and verifies the
  manifest hash before anything lands at the destination.
- **Restore, plan-first** — `plan_restore` classifies every file
  (copy / overwrite / skip / keep-both-rename / fail), every
  recorded empty directory (create / already present / blocked),
  every recorded symlink (create / replace-different-link
  under Overwrite / skip identical / keep-both-rename / fail)
  and every recorded directory's metadata (apply / already
  matching / blocked) before anything is written; identical
  target files and links always skip. Directory mode/mtime is
  stamped after all contents land, deepest first, so a
  read-only folder never blocks its own restore; the sticky
  bit is kept, setuid/setgid are recorded but never applied.
  A drifted pre-existing folder is a metadata-only repair under
  every policy, like a drifted file. `execute_restore` refuses
  a plan containing conflicts under the fail policy,
  cross-checks every link and directory-metadata action
  against the snapshot manifest (no fabricated links, no
  fabricated chmod), and never deletes a file/directory to
  make room for a link. A file or symlink blocking an empty
  directory's or a recorded directory's path (or an ancestor)
  blocks the whole restore under every policy, Overwrite
  included: making room would mean deleting or following it.
  Selective restore can pick empty directories by exact path
  or prefix, alone or with files, and stamps a folder's
  metadata only when the folder itself is selected (restoring
  one file never restamps its parent); compare reports
  empty-dir additions/removals (a directory that gains files
  leaves the empty set) and folder mode changes.
- **Encrypted exports** (`src/encryption.rs`, v1; `src/envelope.rs`,
  v2) — seal any file as `.crabenc`: PBKDF2-HMAC-SHA256 (600k
  iterations) + HKDF, chunked ChaCha20-Poly1305 AEAD with
  authenticated header, chunk counters and final flag
  (reorder/truncate/tamper all fail). Decryption renames into place
  only after full authentication, so a wrong password never leaves
  partial plaintext. v2 is envelope encryption: a random
  per-envelope data key wrapped into a password slot and an
  optional recovery-key slot (256-bit key, checksummed base32,
  shown once, never stored), so password rotation and recovery
  slot add/replace/remove re-wrap only the header — payload bytes
  are copied verbatim — while `reseal_envelope` rotates the data
  key itself after suspected compromise. Authenticated metadata
  binds a sealed snapshot bundle to its snapshot id, job id and
  manifest SHA-256, cross-checked before import on open.
  Snapshot folders and the chunk store themselves stay plain;
  encryption is the export layer. Leap-49 wires it for users:
  `--envelope-seal` / `--envelope-seal-snapshot` /
  `--envelope-open` / `--envelope-open-snapshot` /
  `--envelope-inspect` / `--envelope-verify` /
  `--envelope-rotate-password` / `--envelope-recovery-add` /
  `--envelope-recovery-remove` / `--envelope-reseal` /
  `--envelope-migrate` (v1 to v2), credentials only from
  `--password-env`/`--password-file` (and `--new-password-*` /
  `--recovery-key-*`), never argv; generated recovery keys
  print exactly once; outputs refuse to overwrite.
  Split shares (Leap-34 completion, `src/shamir.rs`):
  `--recovery-shares-split <t>of<n>` splits the recovery
  key (env/file only) into printable Shamir GF(256)
  threshold shares with split-id + checksum binding;
  `--recovery-shares-combine <file>` reconstructs from
  any t (duplicate/mixed/insufficient/typo shares refuse
  by name); `--recovery-share-inspect <file>` prints
  non-secret share facts only. The agent
  facade reads headers via `envelope_inspect` (no credential
  through the facade); a GUI envelope dialog and bus
  registration remain owed. PBKDF2 is not memory-hard (Argon2
  needs the ADR 0002 dependency process first).
- **Diff detail + restore dry run** (`src/diffplan.rs`, Leap-9) —
  moved-file detection over the compare diff (deleted/added
  paired by exact SHA-256 + size, deterministic path-order
  pairing with ambiguous duplicate groups reported, mode/mtime
  change flags; a move-plus-edit stays delete + add), entry
  kind changes (file/symlink/empty-dir), largest changes, and a
  bounded report (`--diff <id> [--diff-from/--diff-to]
  [--diff-limit]`, default previous -> latest). New
  `KeepNewer` conflict policy: overwrite only when the snapshot
  copy's recorded mtime is strictly newer than the target file;
  newer/equal/unknown-age targets and different existing
  symlinks (links record no age) are kept, and execute
  re-checks the age justification before writing. It is the
  fifth restore-dialog policy (en/es/fr/de label) and the
  default for `--restore-plan <id> --destination <dir>
  [--policy keep-newer|overwrite|skip|keep-both|fail]
  [--restore-snapshot <id>]`, a dry run that writes nothing and
  reports counts, bytes to write/replaced, net space delta,
  peak extra space (staged-temp aware; volume free space is
  not probed), kept-newer decisions with reasons, and blocked
  paths (exit 1 when any). Agent verbs `diff_snapshots` /
  `restore_dry_run` are read-only, audited, bounded; a
  KeepNewer plan containing overwrites needs `can_overwrite`
  to execute, like an Overwrite plan.
- **Compare + selective restore** (`src/compare.rs`) — diff any two
  snapshot manifests (added/changed/deleted/unchanged, per-source
  grouping; manifest-deep, Verify is the re-hash check) and plan a
  subset restore by exact paths or source prefixes with a
  bytes/overwrite/conflict estimate and unmatched-selection
  reporting, classified by the same `plan_restore` safety rules.
- **Scheduling decisions + GFS retention** (`src/planning.rs`) —
  `assess_job`/`assess_jobs` classify each job Disabled / Manual /
  NeverRun / Due / Overdue / NotDue from its schedule and last
  *successful* run in the history log, counting missed occurrences
  (capped) with a grace window and a catch-up policy (run once vs
  skip missed; replaying each missed snapshot is deliberately not
  offered). `plan_gfs_retention` thins snapshots by
  daily/weekly/monthly buckets plus keep-last, with a reason per
  kept snapshot; the newest and future-dated snapshots are never
  pruned. Pruning still goes through the existing apply step and
  never runs implicitly.
- **Daemon tick + persisted jobs** (`src/daemon.rs`) — strict
  line-format jobs file (parse fails closed on any malformed
  line), atomic save, per-job lock file, run-due-once for a host
  scheduler (`--daemon-once`). Not an installed OS service.
- **Tamper-evident chain** (`src/integrity.rs`) — each manifest
  records the SHA-256 of its parent manifest's canonical text;
  rewriting or splicing/rolling back a parent snapshot breaks
  the child's link and `verify_chain` reports it. This is not a
  signature: a writer who rewrites every manifest defeats it.
- **History log** — append-only `history.log` per job (backup /
  failed / verified / restored / pruned).
- **Job editor backend** (`src/editor.rs`) — validated job
  drafts (name/sources/destination/schedule/retention/excludes/
  enabled) with atomic jobs-file create/update/enable-disable.
  Editing preserves the job id so snapshots stay attached;
  deleting a job is plan-first with a confirmation token and
  removes only the jobs-file entry, never snapshot data. A
  malformed existing jobs file is never clobbered.
- **Progress + cancellation** — `run_backup_with_progress`
  reports Scanning/Ingesting/WritingManifest/Done with file and
  byte counts; the callback returning `false` cancels between
  files, removes the `.partial-` folder, records the failure in
  history, and leaves written chunks for plan-first GC.
- **i18n** (`src/i18n.rs`) — 186-label message catalog
  (en/es/fr/de) over foundation locale fallback + CLDR plurals
  for the window chrome, panels, detail/stat cards, restore
  and health dialogs, editor, status lines and AT labels.
  `--locale <tag>` is strict (shipped catalogs only, error
  otherwise) and beats `$CRABBY_BACKUP_LOCALE` /
  `$CRABBY_LOCALE` / `$LANG`, which fall back leniently.
  `--version` prints the crate version. RTL locales are
  detected but the layout is not yet mirrored. Long
  diagnostic detail (manifest/verify/chain summaries, job
  schedule/retention labels, demo data) stays English.
- **Retention pruning** — pure decision function plus an apply step
  that only removes manifest-bearing snapshot folders directly under
  the job's `snapshots/` directory (empty directories inside go
  with the snapshot), never the newest, and never runs implicitly
  during a backup.
  A snapshot pinned in the job's restore-tags book
  (`--restore-tags <job-dir> --tags-pin <snapshot-id>`, Leap-42)
  is never pruned — pin wins over keep-last/keep-days, kept
  candidates are named in history, and an unreadable
  restore-tags book refuses retention fail-closed rather than
  pruning blind. `--tags-unpin <snapshot-id>` ends the
  protection; pinning a non-snapshot id refuses.

- **Template instantiate / set apply** — recorded job
  templates (Leap-37) and backup sets (Leap-38) materialize
  into real jobs: `--job-templates <dir>
  --template-instantiate-apply <template>=<job> --jobs
  <path>` and `--backup-set <dir> --set-apply <name> --jobs
  <path> [--set-strategy refuse|skip|rename]`. Created jobs
  are disabled and no backup runs. Schedule labels use the
  jobs-file grammar, retention labels must read
  `keep <keep-last>[/<keep-days>]`, paths must be absolute
  or `~/...`; anything else refuses by name and writes
  nothing (set apply is all-or-nothing).

Snapshot layout:

```text
<destination>/<job-id>/snapshots/<yyyymmdd-hhmmss>/manifest.txt
<destination>/<job-id>/snapshots/<yyyymmdd-hhmmss>/files/<empty dirs; legacy plain files>
<destination>/<job-id>/chunks/<2-hex>/<62-hex>   (content-addressed chunk store)
<destination>/<job-id>/history.log
```

## GUI

With a jobs file present the window shows **real jobs**: job rows,
detail, last-diff stats and history come from the persisted jobs,
their snapshots and `history.log` on disk, and Back up now /
Verify / Restore plan / Health act on the selected job. Restore
writes to `<destination>/<job-id>-restore` (shown in the plan
dialog before anything is written). Create a job with:

```sh
crabby-backup --add-job Documents --source ~/Documents --destination /media/backup/crabby \
  --exclude 'target' --exclude '/build/**' --exclude '!build/keep.txt'
# jobs file: $CRABBY_BACKUP_JOBS, else ~/.config/crabby/backup-jobs.txt
# (--jobs <path> overrides; the file is plain text and editable)
crabby-backup --daemon-once ~/.config/crabby/backup-jobs.txt  # host scheduler tick
```

**New job / Edit job / Enable-Disable** open an in-window
editor (name, sources separated by `;`, destination, excludes,
schedule text with a Cycle-kind button, retention, enabled;
inline validation errors; two-step delete that removes the
job only, snapshots stay on disk). Creating a job from demo
mode writes the real jobs file and switches to real jobs.
Backups run on a worker thread with a progress bar and Cancel
button; cancellation keeps no snapshot. The editor is fully
keyboard/AT reachable (Tab order, text fields publish
name/value, AT SetText replaces a field; caret is
end-of-field only, no selection model yet).

The job list shows three jobs at a time and pages/scrolls past
them: Previous/Next buttons with a `4-6 of 7`-style range label
and scrollbar, mouse wheel over the list, Up/Down, PageUp/PageDown
and Home/End. Selection, detail, history and the action buttons
always act on the selected job, on whichever page it sits.

Without a jobs file the window shows clearly labeled **demo jobs**
(Documents / Photos / Projects); "Run demo backup" performs a real
incremental backup of sample files under the system temp folder
(`crabby-backup-demo/`) and Verify / Restore / Health operate on
that snapshot. A malformed jobs file is reported in the status
line and demo mode is labeled; it is never silently ignored.

```sh
cargo run -p crabby-backup -- --theme light
cargo run -p crabby-backup -- --render out.png
# render states: CRABBY_BACKUP_RENDER_STATE=health|restore-plan|
# restore-empty|verified|restored|restore-conflict|jobs-error|
# editor-new|editor-edit|editor-error|backup-progress|a11y-focus
crabby-backup --list-jobs
crabby-backup --enable-job <id>   # or --disable-job <id>
crabby-backup --delete-job-plan <id>   # then --delete-job <id>:<token>
crabby-backup --verify-job <id>   # latest snapshot, exit 1 if unhealthy
# screenshot QA past page one: CRABBY_BACKUP_RENDER_JOB=4 (index)
cargo run -p crabby-backup -- --once
cargo test -p crabby-backup
```

## Leap-1 finalization (2026-12-17)

Manifest completion (`apps/backup/app.toml` hand-written long
description + generated listing/website JSON), i18n depth
above, the four read verbs above, and restore-safety
hardening: manifest parsing is linear-time (hash-set duplicate
and namespace-contradiction checks; the previous pairwise
scans were quadratic on multi-million-file snapshots) with
bounded manifest/history reads, `execute_restore` cross-checks
every action (files and empty dirs included) against the
snapshot manifest and snapshot id, history appends refuse a
planted symlink and the jobs file is created owner-only.
See `GAPS.md` for the honest-limits list.

## Honest limits / not yet

- No OS scheduler registration or installed service: a host
  (shell service, cron, Task Scheduler) must call
  `--daemon-once` periodically. Schedule times are UTC.
- No folder picker yet: editor paths are typed (or set via AT
  SetText); `--add-job` and editing the jobs file still work.
  Exclude patterns
  are one list for all of a job's sources (no per-source lists)
  and match case-sensitively on every platform.
- No compression or network destinations. Progress/cancel
  exists (worker thread + footer bar); cancellation is checked
  between files, so one huge file ingests to completion first.
  A snapshot folder
  alone is not self-contained: move/copy the whole `<job-id>/`
  folder including `chunks/`, or chunked files verify as missing.
  Chunk existence is trusted by size at ingest; Verify re-hashes
  every chunk, which is where store bit-rot is caught. Backup,
  GC, restore and retention of the same job serialize on a
  per-job inter-process lock; a `.partial-` snapshot also makes
  GC refuse.
- Manifests are digest-chained and Ed25519-signed
  (`--sign-manifest`, Leap-23; Leap-25 auto-sign custody: a
  `signing-key-file` jobs-file line signs every new snapshot
  before it lands, `--generate-signing-key` creates the seed
  owner-only, and the GUI Bundle dialog exports/inspects/
  two-step-imports `.crabbundle` files); signed snapshots
  export as signed `.crabbundle` files whose signature is
  verified on inspect/import (Leap-24, `--require-trusted`).
  Snapshot folders are plain, encryption is the `.crabenc`
  export layer (v1 password-only; v2 envelope with recovery-key
  slot and re-wrap rotation, CLI-wired in Leap-49; GUI dialog
  owed). See `GAPS.md`.
- Deduplication is per job: two jobs backing up the same content
  each keep their own chunk store.
- Directory mode/mtime is recorded and restored (see above),
  with limits: ownership and xattrs are not recorded; the
  snapshot's own `files/` folders do not carry the recorded
  metadata (a read-only snapshot folder would fight retention
  pruning), so Verify counts the `dir` records but cannot
  re-check them against disk; directory mtimes are not applied
  on Windows (std cannot open a directory handle there; the
  read-only flag still maps from the recorded mode). A
  directory whose contents were all excluded or skipped
  symlinks is recorded and restored as empty, with its
  metadata.
- Screenshot PNGs use stored (uncompressed) zlib blocks: correct
  but ~2.6 MB at 1180x760 before palette quantization.

## Agent API

`src/agent.rs` is a semantic agent facade (suite pattern):
default read-only jobs/snapshots/history/verify/restore-plan
plus health (due state, latest snapshot, chain soundness),
compare (manifest diff counts/summary), gc-plan and
retention-plan (both plan-only, delete nothing; GC execute is
deliberately not an agent verb); backup/restore/prune control
with confirmation, plus create/update/enable/delete job
behind a separate `can_manage_jobs` grant (deny-by-default on
the agent bus; delete removes no snapshot data). 17 `backup.*`
verbs are wired on the bus. Restore is
two-step (plan is stored inside the facade, executed once,
never agent-fabricated), `Overwrite` restore needs a separate
`can_overwrite` grant, and retention pruning needs a separate
`can_prune` grant. Restore refuses symlink destinations,
out-of-target destinations, and stale plans before writing.
Every control attempt is audited. Library facade only, not a
network endpoint/MCP server, until a suite agent bus with
caller authentication exists.
