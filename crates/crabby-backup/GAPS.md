# Crabby Backup — honest gaps

What exists (all in `crates/crabby-backup`, pure Rust audited
deps only, no C/frameworks/webview, no telemetry, no emojis):
local snapshot jobs with path-aware excludes, content-defined
chunk deduplication, plain-text digest-chained manifests,
symlink/hard-link/empty-dir/dir-metadata preservation, verify
(re-hash), plan-first restore with conflict policies and
manifest cross-checked execution, selective restore, compare,
GFS retention planning, plan-first chunk GC, self-contained
snapshot bundles (`.crabbundle`: manifest + every referenced
chunk/legacy file, hash-verified export/inspect/import,
plan-first, lock-serialized; Leap-3), cross-snapshot
timeline (file version history, deleted-file recovery
candidates, point-in-time listing and restore-to-time
planning, churn, unique-chunk growth and quota forecast,
parent-chain health; Leap-4, wired into the agent facade in
Leap-5 as read-only audited verbs `file_history` /
`deleted_files` / `timeline_search` / `most_changed` /
`storage_forecast`, bounded to 1,000 rows, and completed in
Leap-6 with `churn` / `chain_health` (exact totals, bounded
lists) / `point_in_time` / `restore_to_time_plan` (plan only,
bounded actions, exact counts); bus registration landed
Leap-7..11; Leap-27 (chief/bos-next12) wires the GUI Timeline
dialog (read-only report lines — chain/growth/churn/
most-changed/deleted — plus typed file-history path,
en/es/de/fr, Light/Dark/Glass; nothing restores from it);
Leap-28 (chief/bos-next13) replaces the typed-only path
with a file picker (candidates from every snapshot incl.
deleted/recoverable, most-changed first, type-to-filter,
click or Up/Down, exact-path history only, en/es/de/fr)
and wires agent/bus `backup.timeline_report` (sensitive
read, bounded lines + exact total, audited) plus the
previously facade-only `backup.daemon_status` /
`orchestration_plan` (runs nothing) / `plan_repair`
(stateful) / `execute_repair` (confirmation, plan-bound);
Leap-7 added the read-only
`--timeline <id>` CLI report — chain health, growth, churn,
most-changed, deleted/recoverable, optional `--timeline-file`
history, `--timeline-at` point-in-time + restore-to-time plan
vs latest, `--timeline-quota` forecast, bounded rows), scheduling due
assessment, daemon tick, per-job inter-process lock with
plan/confirm break, encrypted `.crabenc` exports, in-window job
editor, progress/cancel, en/es/fr/de chrome (233 labels),
strict `--locale`, `--version`, diff detail with moved-file/
kind-change detection plus the `KeepNewer` conflict policy and
restore dry-run report (Leap-9: `--diff`, `--restore-plan
--policy`, agent `diff_snapshots` / `restore_dry_run` read-only
verbs, on the bus since Leap-26; move detection is
manifest-deep, move-plus-edit is delete + add, target free
space is not probed), and restore-drill planning with persisted
per-job drill history (`drill-history.log`, Leap-15:
`--drill-plan` / `--drill-record` CLI + agent cadence from
real records + detail-panel drill row in the GUI; unsigned
local evidence; drill verbs on the bus since Leap-13/14),
confirmation-gated agent
verbs (`backup.*`, 17 on the bus) with separate overwrite /
prune / job-management grants. Leap-16: repair execution
(`integrity::execute_repair`, CLI `--repair-plan` /
`--repair-execute <job>:<snapshot>`): lock-held, fresh-plan
intersection only (stale/fabricated actions skipped), donor
bytes re-hashed at copy time, legacy files rewritten
atomically, damaged chunked files healed by restoring
missing/corrupt chunks into the job chunk store from verified
donor bytes (healing every snapshot sharing the chunk),
empty dirs/symlinks recreated (Unix), unlisted content never
deleted, post-repair verify in the report; exit 1 when not
fully repaired. Leap-17 wired it: GUI Repair button
(two-step plan -> Confirm repair, plan bound to the
selected job, healthy/unrecoverable-only snapshots store no
plan) and agent facade verbs `plan_repair` (read-only,
bounded view, stores the plan) / `execute_repair` (control +
confirmation, runs the stored plan once, bounded report);
bus registration landed in Leap-26
(`backup.plan_repair` stateful + `backup.execute_repair`
confirmation-gated, approver plan names the pending
snapshot). Leap-19: OS service plan (`src/service.rs`,
CLI `--service-plan systemd|launchd|windows
--service-exe <path> --service-jobs <path>`, agent facade
`service_plan`/`local_next_runs`): generated systemd user
unit+timer, launchd agent plist, and Windows Task
Scheduler XML with escaped paths and named install/
uninstall steps — plan only, nothing written/installed/run;
Unix SIGINT/SIGTERM graceful stop for `--daemon-loop`
(handler sets an atomic, loop checks it like the stop file,
a running backup finishes its job; non-Unix says so and
keeps the stop file); local-time schedule evaluation
(`--tz-next <schedule> --tz utc|+05:30|us:-05:00|eu:+01:00`,
fixed offset + US/EU DST rules with gap-shift/overlap
policies). Leap-18: monthly schedule (`monthly <1-31>
HH:MM`, clamped to month end, jobs file + editor + cycle
button), in-process daemon loop (`--daemon-loop` with
`--daemon-ticks` or `--daemon-stop-file`, jobs file
reloaded every tick, malformed file runs nothing that
tick, stop file honoured during sleeps), persisted
per-job failure backoff (`daemon-state.txt`, 5m doubling
to 6h + deterministic jitter, success clears, lock-held
is not a failure, malformed state fails closed, manual
runs ignore it), and agent facade `daemon_status`
(read-only, bounded; on the bus as `backup.daemon_status`
since Leap-26). Leap-19: multi-job
orchestration planner (`src/orchestration.rs`, pure):
dependency DAG waves under parallelism/CPU/IO budgets,
exclusive groups (same disk/uplink never share a wave),
priority aging for overdue jobs, byte-budget and
maintenance-window deferrals with named reasons (dependents
of deferred/disabled jobs defer transitively), oversized-job
and cycle blockers, critical path, plan fingerprint for
confirm-before-run, and failure simulation (skip-dependents
transitively with root cause, exact rerun set). Leap-22
executes the waves: per-job orchestration settings persist
in the jobs file (`priority`, `depends`, `exclusive-group`,
`cpu-units`, `io-units`, `est-bytes`, `est-secs`; unknown/
self/duplicate dependencies refuse the file, editor edits
carry the settings through), `--orchestration-plan
<jobs-file>` prints the wave plan for jobs due now and runs
nothing, and `--daemon-orchestrated` (with `--orch-parallel/
--orch-cpu/--orch-io/--orch-byte-budget/--orch-window-secs/
--orch-run-dependents`) makes daemon-once/loop ticks run
wave jobs concurrently on scoped threads, dependencies in
earlier waves, exclusive groups never sharing a wave.
Dependents of a failed/locked job defer transitively with
the root cause named (or run under `--orch-run-dependents`);
a dependency that is disabled/manual/backed-off defers its
dependents, one that is not due with a success on record
counts as satisfied, plan blockers (cycle, oversized job)
run nothing, and deferred jobs record no backoff. Agent
facade `orchestration_plan` (read-only) /
`run_orchestrated_tick` (control + confirmation); bus
registration landed in Leap-26 (plan read-only/sensitive,
tick destructive with approver plan naming the wave
fingerprint). Leap-26 also wires the GUI:
Manage dialog Orchestration tab (plan waves dry-run,
two-step confirm-run bound to the reviewed plan
fingerprint, ran/failed/deferred outcome).
Leap-30 wires the GUI further: an
Orchestration modal over all loaded jobs with wave lines,
critical path, deferred/blocker reasons, a parallel
stepper (1-8), failure-policy toggle, what-if simulation
for the selected job, and a two-step fingerprint-bound
Run tick that executes only for real jobs (demo jobs are
honestly refused); plus facade/bus
`orchestration_simulate` (sensitive read). Demo jobs carry
a labelled orchestration shape (exclusive backup-drive
group, Projects after Documents). The plain tick
still runs due jobs sequentially in jobs-file order.

Leap-31 also wires the OS service plan into the GUI and
bus: a Service plan modal (systemd/launchd/Windows kind
and tick-interval cycling, generated files and install/
uninstall steps for the current executable and jobs file,
plan only — nothing written, installed or run,
en/es/de/fr, Light/Dark/Glass) plus sensitive bus reads
`backup.service_plan` (absolute exe/jobs paths required)
and `backup.local_next_runs` (stated-zone evaluation).
Leap-32 adds local-time due assessment
(`assess_job_local`: exact mirror of the UTC due
assessment over stated-zone local occurrences, DST gap
shift included; CLI `--tz-due <jobs-file> --tz <zone>`,
agent/bus `backup.local_due` sensitive read, service
dialog zone cycling with local due lines en/es/de/fr)
and bus registration for `backup.run_orchestrated_tick`
(destructive, confirmation-gated, approver plan names
due jobs/waves/fingerprint, optional
expected_fingerprint binding refuses a changed plan) —
the last facade verb without a bus row. The daemon tick
itself still assesses on the UTC template; a stated-zone
daemon tick remains open.
Leap-33 adds a verification schedule + integrity report
history (`src/verify_schedule.rs`): per-job schedule
(daily/weekly/monthly/off/every:<days>d[:tier]
[@HH:MM+<mins>m]; manifest tier only proves the manifest
parses and is labelled as never re-hashing file bytes,
full-hash re-hashes every file) with due/overdue
assessment and append-only integrity records (strict
atomic 0600 `verify-schedule.txt` in the job directory,
symlink/corrupt/oversized refused, a full 256-record
history refuses rather than dropping evidence, no paths
or secrets stored). GUI Verify... dialog (schedule
cycling, two-step verify-latest-and-record, demo fixture
refuses and persists nothing, en/es/fr/de), CLI
`--verify-schedule/--verify-set/--verify-record/
--verify-tier/--verify-snapshot`, bus
`backup.verification_schedule` (sensitive read) +
`backup.set_verification_schedule` +
`backup.record_verification` (confirmation-gated,
approver plan names job/schedule/snapshot/tier).
Assessment only: no background daemon verifies anything
on the schedule, and the history is unsigned local
evidence, not a signed attestation.

Honest limits / not yet:

- **Local only.** No hosted/cloud backup service and no
  network destinations. Leap-29 adds chunk-store compression:
  chunk identity and manifests still name the SHA-256 and
  length of the plain bytes, while a compressible chunk of at
  least 1 KiB may be stored as a strictly smaller `CRABCK1`
  container carrying an own pure-Rust LZ77 stream. Plain,
  incompressible and sparse all-zero chunks stay plain; every
  decode is length-bounded and hash-verified, and completion
  output reports stored bytes and compression saving. Bundle
  chunk records remain plain bytes (export decodes, import
  re-compresses), so the bundle format did not change. A
  pre-Leap-29 reader is expected to fail closed on a
  compressed store chunk rather than restore wrong bytes;
  that old-reader interop is still owed proof. A snapshot
  folder alone is not self-contained: move the whole
  `<job-id>/` folder including `chunks/`, or export a
  `.crabbundle` (one snapshot, not encrypted and its chunk
  records are not compressed; signed when the snapshot carries a
  Leap-23 sidecar, Leap-24 below; parent chain link stays a
  digest reference). Leap-25 wired the bundle GUI: a
  Bundle dialog (path field, Export latest snapshot /
  Inspect / two-step Plan-import then Confirm-import,
  Light/Dark/Glass, modal semantics; the selected job's
  auto-sign key is the trusted key, anything else reports
  its honest untrusted verdict). Leap-6 wired the agent verbs (`inspect_bundle` /
  `plan_bundle_import` read-only, `export_bundle` control +
  confirmation and never overwriting, two-step
  `execute_bundle_import` that re-plans and refuses a bundle
  swapped since planning), on the bus since Leap-9/11.
- **No installed scheduler/service.** A host (shell service,
  cron, Task Scheduler) must start `--daemon-once` ticks or
  the `--daemon-loop` process. Leap-19 generates the exact
  service files/steps for review but still installs
  nothing itself; the user/host runs the steps. Unix
  signals stop the loop gracefully; Windows keeps the stop
  file. Jobs-file schedule times remain UTC; local-time
  evaluation is a stated-zone rule engine (fixed/US/EU
  DST), not a tz database and not host-zone detection, and
  due assessment in the daemon tick still runs on the
  UTC template (Leap-32 local due assessment is
  evaluation only, above).
- **Signed manifests (Leap-23; auto-sign Leap-25).** Ed25519
  `manifest.sig` sidecars (`src/signing.rs`, CLI
  `--sign-manifest <job>:<snapshot>` / `--sign-all-manifests
  <job>` with `--signing-key-file <64-hex seed>`,
  `--verify-signatures <job> [--trusted-key <hex>...]
  [--trusted-key-file ...] [--require-signed]`, agent
  read-only `verify_signatures`): signature binds job +
  snapshot + manifest SHA-256; verification distinguishes
  trusted / untrusted-key / unsigned / invalid (tampered
  manifest, spliced sidecar, forged signature) and checks
  the parent-digest chain. With no trusted key configured a
  valid signature reports untrusted, never trusted.
  Leap-25 auto-sign custody: a job with a
  `signing-key-file <path>` jobs-file line signs every new
  snapshot inside its `.partial-` folder before it lands
  (atomic; a bad/unreadable key fails the backup before
  any snapshot is created, never an unsigned landing);
  `--generate-signing-key <path>` creates a fresh seed
  (OS entropy, create-new refuse-overwrite, owner-only on
  Unix; non-Unix refuses honestly) and prints the public
  key/key id; the editor and GUI detail panel carry/show
  custody without dropping it, and completion status names
  the key id. The seed path lives in the jobs file — keep
  the seed itself owner-only and outside the destination;
  protecting it is the operator's job. Leap-26 adds
  `--signing-public-key <seed>` (derive/print public key +
  key id for an existing seed, seed never printed), so
  rotation is generate + re-sign/auto-sign with the new
  seed + trust its public key. Leap-26 adds the key
  ceremony UI: Manage dialog Keys tab (generate/rotate
  two-step confirmation naming job, snapshot count, new
  path and old-key state; create-new owner-only seed,
  re-sign all manifests, jobs file updated last, old seed
  untouched, partial failures named with exactly what
  did/did not change; seed value never shown or logged)
  plus Verify signatures against the job's own auto-sign
  key. `verify_signatures` is on the bus since Leap-26
  (caller trusted keys; none = untrusted, never trusted).
  Swoop-D key rotation: plan-first
  `plan_key_rotation`/`execute_key_rotation` (fingerprint
  over job + snapshot ids + manifest digests + current key
  ids + new public key; execute re-plans under the job lock
  and refuses a changed fingerprint; an invalid existing
  signature blocks rotation so tampering cannot be
  laundered into a trusted signature; same-key rotation is
  a refused no-op; post-rotation verification must show
  every snapshot trusted under the new key), CLI
  `--rotate-signing-key-plan <job> --signing-key-file <new>`
  / `--rotate-signing-key <job>:<fingerprint>` (execute also
  repoints the job's signing-key-file line so auto-sign
  follows), agent read-only `rotation_plan` verb (public key
  only; no execute verb — the seed never passes through the
  facade), and a GUI Rotate-key dialog (generate new seed
  outside the destination / plan / confirm, en/es/de/fr).
  Leap-24 signed bundles: export carries
  the exact `manifest.sig` bytes as an 'S' record (an invalid
  sidecar refuses export), inspect/plan/import verify it
  against the bundled manifest with trusted/untrusted/
  unsigned verdicts (`--trusted-key`/`--trusted-key-file`/
  `--require-signed`/`--require-trusted` on
  `--inspect-bundle`/`--import-bundle`, agent
  `inspect_bundle_with_trust`/`plan_bundle_import_with_trust`
  with the policy stored in the pending plan), an invalid
  signature refuses the bundle, and import lands the sidecar
  next to the exact bundled manifest bytes. Unsigned bundles
  still import as unsigned; a signed bundle read by a
  pre-Leap-24 reader fails closed on the unknown record kind.
  Bundle GUI wired in Leap-25 (above).
  Snapshot folders are plain; encryption is the `.crabenc`
  export layer only (PBKDF2-HMAC-SHA256, not memory-hard).
  v1 is password-only with no recovery key or rotation; the
  v2 envelope format (`src/envelope.rs`) adds a per-envelope
  data key, password + optional recovery-key slots, re-wrap
  password rotation, DEK reseal, and authenticated snapshot
  metadata cross-checked on bundle import. Leap-49 wires the
  whole user surface (`src/envelope_cli.rs`): CLI
  `--envelope-seal` / `--envelope-seal-snapshot` /
  `--envelope-open` (v2 by password or recovery key, v1 by
  password) / `--envelope-open-snapshot` (bundle trust flags
  honoured, metadata cross-checked before import) /
  `--envelope-inspect` (v1+v2 header only) /
  `--envelope-verify` / `--envelope-rotate-password` /
  `--envelope-recovery-add` / `--envelope-recovery-remove` /
  `--envelope-reseal` (keep or regenerate the recovery key)
  / `--envelope-migrate` (v1 to v2, in place or to a new
  file, optional new password and recovery slot; a wrong
  password leaves the v1 file untouched). Credentials come
  only from `--password-env`/`--password-file` (and
  `--new-password-*` / `--recovery-key-*`) — never argv, so
  they stay out of process lists and shell history — and are
  never printed or logged; a generated recovery key prints
  exactly once with its fingerprint. Outputs refuse to
  overwrite. The agent facade gains the credential-free
  read `envelope_inspect` (bus registration and a GUI
  envelope dialog remain owed; no credential ever passes
  through the facade). Metadata is authenticated but
  readable without a credential, and stripping the recovery
  slot is possible for anyone who can rewrite the file
  (availability damage only).
- **Cross-job shared store (Leap-20).** Dedup was per job;
  `src/shared_store.rs` now also executes the migration its
  planner describes: CLI `--shared-store-plan <dir>
  --shared-job <id>...` prints union/saving/reclaim, steps
  and a confirmation fingerprint (writes nothing);
  `--shared-store-execute <dir>:<fingerprint> [--shared-retire]`
  re-plans under every job's lock (changed inventory
  refuses), copies each union chunk from a donor whose bytes
  re-hash to the chunk name, verifies the shared store
  whole, repoints each job by an atomic `shared-store.txt`
  marker, and only with `--shared-retire` deletes per-job
  copies last, per job, after its snapshots verify healthy
  against the shared store. The marker is honoured by
  ingest (new backups dedup across jobs), verify, restore,
  bundle export and repair; a malformed marker is refused
  by migration and ignored (loudly missing) elsewhere; a
  job already pointing at a different shared store is
  refused. Agent
  facade `plan_shared_store` / `execute_shared_store`
  (control + confirmation; retire also needs the prune
  grant). Leap-21 shared-store GC
  (`plan_shared_store_gc` / `execute_shared_store_gc`, CLI
  `--shared-gc-plan` / `--shared-gc-execute <dir>:<fp>`,
  agent `plan_shared_gc` / `execute_shared_gc` with prune
  grant): collects only chunks unreferenced by the union of
  every marker-named job (omitting one refuses), locks every
  job, re-plans and refuses a changed fingerprint, reports
  missing/corrupt referenced chunks without deleting them,
  and never deletes unrecognized store entries. Per-job GC
  still refuses on a repointed job. Leap-26 wires the GUI:
  Manage dialog Shared store tab (plan migration/GC
  dry-runs with fingerprints + blockers, confirm bound to
  path/fingerprint/retire choice, retire toggle clears a
  reviewed plan). Leap-29 wires the GUI and bus further:
  a modal Shared chunk store dialog over every loaded job
  (demo mode seeds two temp jobs) with two-step Plan/Confirm
  migration, optional retire, and two-step Plan/Confirm GC;
  changing the path or retire choice voids an armed
  confirm, Enter only plans, and the dialog is opaque in
  Light/Dark/Glass with en/es/de/fr chrome. Bus registration
  landed in Leap-26 and again on the bos-next branch in
  Leap-29 (`backup.plan_shared_store` / `execute_shared_store`
  / `plan_shared_gc` / `execute_shared_gc`; plans sensitive
  and stateful, executes destructive, confirmation-gated and
  bound in approver text to jobs, store, fingerprint and
  retire choice; catalog 746 -> 750 on that branch). Legacy
  unchunked bytes stay per-snapshot and never count toward
  the saving. Chunk presence at ingest is trusted by plain
  size or by a well-formed compressed-container header;
  Verify decodes and re-hashes every chunk, which is where
  store bit-rot is caught. Per-job GC execute is CLI/GUI
  only, deliberately not an agent verb; shared GC execute
  is CLI + GUI + agent (prune grant on the agent path).
- **Metadata limits.** Ownership and xattrs are not recorded;
  directory mtimes are not applied on Windows; hard-link
  detection is Unix-only; non-UTF-8 link targets and special
  files are skipped and counted; setuid/setgid are recorded
  but never applied. Exclude patterns are one list for all of
  a job's sources and match case-sensitively everywhere.
  `ExcludeSet::explain` names the deciding pattern for one
  entry, `trace()` lists every matching pattern in order
  (ancestor-directory matches named as such, last marked
  deciding), and `diagnose()` lints the list for provably
  dead or over-broad patterns (duplicates, shadowed by a
  later identical matcher, re-includes with no prior
  exclusion, `**`/`*`/`/*` matching everything — dir-only
  forms spare top-level files and are not flagged —
  redundant `**/**`). CLI surfacing landed:
  `--exclude-check --exclude <pattern>... [--exclude-path
  <rel-path>...]` prints warnings plus a verdict and trace
  per path (trailing `/` means directory; absolute/`.`/`..`/
  backslash specs refused), exits 1 when a path is excluded
  or a warning fires, and touches no disk; surfacing in the
  GUI editor is still owed.
- **GUI limits.** No folder picker (paths typed or AT SetText);
  editor caret is end-of-field only, no selection model;
  cancellation is checked between files, so one huge file
  ingests to completion first. RTL locales are detected but
  the layout is not mirrored. Not verified with a real screen
  reader, real Windows/Mac filesystems, or high-DPI.
- **Agent limits.** Library facade + in-process bus adapter
  only, not a network endpoint; job management is deny-by-
  default on the bus until a host opts in; compare returns
  counts/summary, not full path lists. Leap-2 added the
  `health_all` facade verb, Leap-5 five timeline verbs and
  Leap-6 the remaining four timeline verbs plus four bundle
  verbs (bounded lists/audit); bus wiring for all of them
  landed across Leap-7..26 — as of Leap-26 every facade
  catalog verb plus `list_snapshots`/`history`/
  `service_plan`/`local_next_runs`/`verify_signatures`
  extras is registered in crabby-agent with real dispatch
  (catalog pin test counts them); the bos-next branch
  registers the four shared-store verbs above in Leap-29.
  Live-host grant/confirmation proof for them is still owed.
- **Case collisions (Leap-2).** Paths differing only by case,
  Windows reserved device names, and trailing-dot/space
  components are refused at scan and manifest parse, so a
  snapshot restores identically on case-insensitive
  filesystems. Folding is Unicode lowercase, not a full
  NTFS/APFS case table; a pre-Leap-2 snapshot holding such
  paths now fails to parse instead of restoring merged.
- **Not released standalone.** Manifest/listing are generated
  (`apps/backup/`), accent and `.crabenc` association are
  proposals pending owner confirmation, signing/store steps
  need Roshan's approval. No outreach/distribution.

- Leap-34 recovery kit is a plan/printable summary only:
  it identifies a backup by key fingerprint and records
  an escrow choice, but no escrow service is contacted
  and the GUI cannot do first recording (fingerprint
  entry is CLI/agent so secret-shaped input stays out of
  the window). Split-share generation is implemented
  (2026-12-22, `src/shamir.rs`): own pure-Rust Shamir
  sharing over GF(256), printable `CRABSHARE1-<t>of<n>-`
  shares bound by a random split id + checksum, CLI
  `--recovery-shares-split/combine` + `--recovery-share-
  inspect`, key only from env/file, shares/recovered key
  print exactly once and are never stored. Honest limits:
  no GUI split/combine ceremony, no agent-facade share
  verb (by design), shares are bearer secrets (any t
  holders reconstruct; lost/extra shares cannot be
  revoked without re-splitting a rotated key), and no
  real-holder/printing proof yet.

- Leap-35 transfer windows record and assess a per-job
  bandwidth/schedule policy (throttle, allowed hours,
  metered/battery), but the daemon does not yet enforce
  throttling or windows during a run, and metered/battery
  state is caller-supplied, not detected from the OS.

- Leap-36 stated-zone tick executes due jobs on local
  wall-clock schedules (fixed/US/EU DST), but it is still
  invoked by a host (CLI/GUI/agent), not an installed OS
  service, and the zone must be stated by the caller —
  the host zone is never guessed. Transfer-window
  throttling is still not enforced during a run.
- Leap-36 target health records and warns (stale,
  capacity, reachability), but only local/removable
  paths can be probed (metadata only); network targets
  refuse checks because no probe backend exists, and
  capacity/used figures are recorded values, not live
  filesystem measurements.
- Leap-37 job cloning/templates record reusable job
  shapes (sources, destination, schedule, retention,
  exclusion count, 0600) with clone/instantiate plans.
  Materialization landed (chief lane 4, 2026-12-22):
  `--template-instantiate-apply <template>=<job> --jobs
  <path>` creates the real job in the jobs file, disabled,
  with strict schedule/retention/path label parsing
  (free-form retention text such as GFS shorthand and
  relative/`~user` paths refuse by name; `~/...` expands
  against `$HOME`), duplicate name/id refusal, and the
  recorded exclusion count reported as not carried
  (count only, no patterns). No backup runs; enabling is
  a separate editor step. Templates are recorded beside
  one job, not shared across machines; GUI instantiate
  and agent-bus verbs remain open.
- Leap-38 backup set export/import records portable JSON
  job definitions (0600 book) with strict validation and
  a refuse/skip/rename conflict plan; importing records
  the set only. Materialization landed (chief lane 4,
  2026-12-22): `--set-apply <name> --jobs <path>` creates
  every job of a recorded set in the jobs file, disabled,
  all-or-nothing under the conflict strategy (refuse /
  skip / deterministic rename), with the same strict
  label parsing as template instantiate and a malformed
  existing jobs file never overwritten. No backup runs.
  Sets are recorded beside one job; cross-machine
  transfer is the exported JSON text itself (secrets
  excluded, secret fields refuse); GUI apply and
  agent-bus verbs remain open.

- Leap-39 alternate-location restore remap and job
  dependency/order graph are recorded plans (0600 books
  beside one job): a remap plan restores, copies and
  overwrites nothing and never probes the alternate
  location, and the dependency graph is not enforced by
  the daemon/service yet (order/critical-path are plans
  over recorded estimates). Real restore execution and
  scheduler enforcement remain owed.

- Leap-40 job hooks record pre/post/on-failure program
  labels with env names only (0600 book beside one job;
  shell metacharacters and secret-shaped material
  refuse). Hook execution landed (chief lane 4,
  2026-12-23): `--job-hooks <dir> --hook-run <phase>` and
  agent `job_hooks_run` (control + confirmation) execute
  that phase's enabled hooks in recorded order — no
  shell (whitespace argv, quoted/backslash arguments
  refuse), absolute program path required (no PATH
  search), environment cleared except the recorded
  env-name allowlist filled from the caller environment
  (a missing named var refuses before spawn; values are
  never stored) plus hook id/phase context, per-hook
  timeout with kill, bounded sanitized stdout/stderr in
  the report, abort stops the phase naming not-run hooks
  and continue proceeds; CLI exits nonzero on any
  failed/timed-out/refused hook. Honest limits: the
  daemon/service does not yet run hooks automatically
  around a backup, no GUI run surface, and real
  Windows/macOS execution proof is owed. Media rotation
  remains a recorded plan: pool facts
  (capacity/state/last-used) and a next-media plan, but
  it probes no drive and mounts/writes/ejects nothing;
  media handling remains owed.

- Leap-41 encryption audit is a recorded posture book
  (0600 beside one job): algorithm/key-age/coverage/
  verification facts with findings, score and a
  remediation plan. No key material is accepted or
  stored, no target is probed and nothing is
  re-encrypted or rotated by the audit itself; envelope
  re-wrap rotation/reseal now exist as library calls
  (`src/envelope.rs`), but audit-driven enforcement and
  daemon/service rotation remain owed.

- Leap-42 restore-point tagging/pinning and job
  priority/queue are recorded books (0600 beside one
  job): tags/pins with a retention plan and priorities/
  weights/queue states with a run-order plan.
  Backend pinning landed (chief lane 4 NEXT-2,
  2026-12-22): a pinned point naming a real snapshot id
  is never pruned by `apply_retention` (pin wins over
  keep-last/keep-days candidates, kept candidates named
  in history), an unreadable/malformed/symlinked
  restore-tags book refuses retention fail-closed, and
  `--restore-tags <job-dir> --tags-pin <snapshot-id>` /
  `--tags-unpin <snapshot-id>` (plus agent
  `restore_tags_record` `pin:`/`unpin:`) pin/unpin a
  real catalog snapshot with day/size derived from its
  manifest (typo/non-snapshot ids refuse). Expiry of
  unpinned points stays with the retention policy (no
  new deletion path); recorded points naming no real
  snapshot pin nothing. Queue execution and a GUI
  pin/unpin surface remain owed.

Leap-44 closed: job health scoring from recorded
facts (success/failure days, 30-day outcomes,
verify/drill age, target free space) with band,
findings and worst-first attention plan in the health
dialog, `--job-health` CLI and
`backup.job_health_plan` + `backup.job_health_record`.
Real outcome/verify/drill data sources remain owed;
no job is run, verified or repaired by scoring.

Leap-45 closed: restore-point comparison depth as a
recorded comparison model over the existing snapshot
diff and restore tags/pins (health-dialog section,
CLI, agent verbs, 0600 sidecar). Counts are recorded
facts; no snapshot is read, restored or deleted, and
deriving the counts automatically from real manifests
in the GUI remains open.

Leap-46 closed: notification rules as a recorded
per-job rule model (health-dialog section, CLI,
agent verbs, 0600 sidecar). Channels are labels
only; daemon dispatch/enforcement and real
desktop/email/webhook delivery remain open and
nothing is sent.

Leap-47 closed: catalog search as a recorded per-job query model (health-dialog section, CLI, agent verbs, 0600 sidecar). Refresh now derives match counts from real manifests (chief/1541-lane4): `--catalog-search <job-dir> --catalog-refresh` and agent `catalog_search_record` with spec `refresh` recompute every query against the job's snapshot manifests (files = matching file/symlink/empty-dir entries in the latest snapshot; snapshots = snapshots holding a match; jobs = this job's id/name; substring patterns, anchored glob when `*`/`?` present; snapshot/state updated, stale cleared, atomic, malformed manifest refuses). Manifests only: no file bytes are read and nothing is restored. GUI refresh button remains open. Cross-job catalog search
landed (chief lane 4, 2026-12-22): `search_across_jobs`
searches one pattern over every job's snapshot manifests
(distinct job/path/kind matches, newest snapshot holding
each, deleted-since marking for matches surviving only in
older snapshots, exact totals with bounded hits, jobs with
no snapshots named; duplicate job ids, spliced or malformed
manifests refuse the whole search), wired as CLI
`--catalog-search-all <pattern> [--jobs <path>]
[--catalog-limit <n>]` and agent facade `catalog_search_all`
(read-only, audited). Bus registration and a GUI cross-job
search surface remain open; manifests only, no file bytes
read, nothing restored.

Leap-48 retention/restore-point integrity (chief lane 4,
2026-12-21): GFS/simple retention future-snapshot and
duplicate/empty-id keep-wins fixes with seeded naive-model
tests, schedule next_after fail-closed on invalid values,
partial-snapshot list/discard (lock-held, explicit only --
no daemon auto-discard, mtime age gate is forgeable) and
catalog-consistency reporting, prune executor duplicate-id/
mismatch refusal, restore non-empty-target conflict naming,
KeepBoth reserved-destination renames, and chunk/legacy
hash-verified restore preflight (corrupt/missing refuses
before any write). CLI/agent surfaces landed (chief lane 4,
2026-12-22): `--partials <job-dir>` / `--catalog-check
<job-dir>` / `--discard-partials <job-dir> [--min-age-secs
<n>]` plus agent facade `partial_snapshots` /
`catalog_check` (read) and `discard_partials` (control +
confirmation + `can_prune`), over a validated job-directory
shell (symlinked job/snapshots dirs and malformed ids
refuse; bounded sanitized report rows with exact totals;
nonzero exit when partials present, catalog unsound, or a
discard is refused). GUI dialog and bus registration remain
owed; real Windows/macOS proof remains owed.

Interrupted-backup resume (chief lane 4, 2026-12-22):
checkpoint journal (`checkpoint.txt`, 0600, batched fsync) in
the `.partial-` directory records every fully-ingested file;
the next run of the same job shape adopts the newest matching
partial and completes it under the interrupted snapshot id,
reusing checkpointed files only when the fresh scan SHA-256
matches and all recorded chunks are present. Torn-tail
tolerant, strict otherwise (canonical numbers, lowercase
hashes, chunk lengths sum to size, duplicates refuse);
foreign/corrupt/symlinked checkpoints are left untouched for
list/discard. RunReport/CLI/history/partial-listing surfaces
name the resume. Honest limits: cancel/ordinary errors still
remove the partial (resume is for hard interruption); the scan
still hashes every source, so resume saves the ingest re-read,
not the scan; chunk presence is checked, chunk bytes are not
re-hashed on reuse (verify hash-checks); GUI resume status and
agent-bus resume fields are not wired yet; real
Windows/macOS/power-loss proof owed.
