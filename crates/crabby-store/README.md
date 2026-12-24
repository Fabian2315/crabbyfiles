# Crabby Store / Updater

Catalog + install/update state machine + Ed25519-signed update
manifest for the Crabby suite, on the Crabby UI engine. The
local catalog lists all 19 core suite apps plus Shell and
Widgets (scrollable Home grid, category filter, multi-token
search). No remote store service, no purchases, no telemetry,
and no production signing key is pinned yet (see `src/lib.rs`
header for the honest scope).

## GUI wiring and persisted state

- Real installs persist in `<store-home>/store-state.txt`
  (`src/state.rs`, strict parse, atomic save): installed
  versions, per-app version history with known-good marking
  (rollback targets), update channel, and the anti-rollback
  clock (newest accepted manifest epoch). A malformed state
  file is surfaced and never silently reset or overwritten.
- The preview seed shown on first run is labeled simulated and
  is **never** persisted: simulated downloads, channel switches
  in preview, and preview uninstalls write nothing.
- "Check for updates" (GUI and `--check-updates` share
  `remote::check_remote_updates_gated`) fetches the manifest,
  verifies its Ed25519 signature against the pinned/configured
  key, then gates on channel acceptance, freshness and
  anti-rollback against both the on-disk cache and the
  persisted clock before any offer is shown; the exact signed
  bytes are cached for offline use. A replayed older manifest
  is refused even after the cache is deleted.
- Verified downloads stage + install real artifacts under the
  store home and record the install; uninstall removes exactly
  that version's artifact directory and persisted record.
  Nothing executes an installer.
- Rollback is offered in the channel dialog only from real
  known-good history and only when the planner
  (`channels::plan_rollback`) says it is eligible modulo the
  two acknowledgements: a signature-verified manifest (channel,
  freshness and anti-rollback gates already passed) listing
  that exact older version on an accepted channel. Every other
  outcome shows the planner's honest refusal and no rollback
  controls. When offered, the dialog collects an explicit
  confirmation checkbox and a separate data-risk
  acknowledgement (older build may not read newer data; back
  up first) — both are required, consent is bound to the exact
  app/from/to candidate, and Close/Esc/outside-click/channel
  switch discard it without changing anything. Executing
  re-plans with the collected consent and installs the exact
  signed-manifest artifact through the same verified download
  path as installs/updates (full artifact, size + SHA-256
  checked, staged, never executed; the state machine's
  `RequestRollback` is the only downgrade transition). Success
  records the rollback in version history (target known-good,
  version left behind not) and persists it; failure leaves the
  current version installed with history unchanged and says so.
  Preview/demo mode (`--view rollback`, a labeled test-signed
  in-memory fixture for screenshot QA) shows the flow but
  execution there is refused and persists nothing.

- Library integrity audit + safe reclaim (`src/library.rs`, GUI
  Library "Verify library" / two-step "Reclaim", CLI
  `--audit-library [--home <dir>] [--reclaim]
  [--manifest-file <signed> --pubkey <hex>]`): every
  installed/staged artifact directory is re-hashed (streaming)
  and classified against the persisted state — current,
  superseded, orphan, staged pending/redundant/unusable, or
  state-claimed-but-missing. With a signature-verified manifest,
  bytes/marker disagreeing with the signed entry are a manifest
  mismatch; without one the verdict is explicitly marker
  self-consistency only (the marker is unsigned). Reclaim
  re-audits from disk and removes only `artifact.bin` + marker of
  superseded/orphan/redundant/unusable findings; the current
  install (even corrupt), usable pending stages, unknown files,
  and symlinks are never deleted or followed. CLI exits nonzero
  when a current install needs attention.

## Update scheduling (Leap-4)

`src/schedule.rs` decides *when* an already-accepted update
runs on this device (the channel layer decides whether it may
be taken): manual/notify/download-only/auto-install modes,
weekly maintenance windows in local wall-clock time (including
windows wrapping past midnight, with next-opening lookup),
metered-connection and low-battery deferral, download-only
while the user is active, snooze, a per-session download byte
cap that never starves the first security update, a security
defer deadline after which window/metered/battery/snooze stops
applying (disk space still gates), exponential retry backoff
with stable per-app jitter, and a deterministic queue plan
(security first, then oldest release) with byte/throughput
estimates. The policy round-trips through a strict bounded
text format for host persistence. It is a pure planner over
caller-supplied clock/offset/conditions: it downloads and
installs nothing and probes no OS state. Leap-5 wired it
into the CLI (`--plan-updates [--policy-file <f>] --pending
<app:from:to:bytes:security:released[:attempts[:last]]> ...
[--now] [--utc-offset-minutes] [--metered] [--on-battery]
[--battery-pct] [--charging] [--user-active]
[--free-disk-bytes] [--throughput-bps]`, plan only) and the
agent facade (`schedule_plan`, read-only, audited, oversized
inputs refused). Leap-7 added the real host-conditions probe
(`probe_host_conditions` over Linux sysfs
`class/power_supply` + `class/net`, bounded/read-only;
`--host-conditions` CLI, `--plan-updates --probe-host` seeds
conditions with explicit flags overriding, agent
`host_conditions` verb): battery/AC/link facts are observed,
metered/user-active/free-disk have no sysfs source and are
reported unknown, never guessed. Leap-27 (chief/bos-next12)
wires the GUI: Updates > Host conditions opens a modal
dialog with the probe's observed/unknown lines, pending
count and the Notify-policy consequence, Probe again
re-reads sysfs, en/es/fr/de chrome, Light/Dark/Glass
(`--view host` renders it); `store.host_conditions` is on
the bus (read-only, audited). Leap-28 (chief/bos-next13)
adds honest Windows/macOS legs: Windows
GetSystemPowerStatus (AC/battery/charging) +
GetDiskFreeSpaceExW free disk, macOS allowlisted
`/usr/bin/pmset -g batt` + statvfs free disk (also closing
the macOS preflight free-space unknown), Linux sysfs +
statvfs free disk. Leap-29 adds honest metered/user-active
legs where an allowlisted unprivileged source exists, with
a 300-second user-active idle threshold: Linux metered via
`/usr/bin/nmcli -g connection.metered connection show
--active` (NetworkManager guesses are named as guesses) and
user-active via `/usr/bin/loginctl` session IdleHint/
IdleSinceHint; Windows user-active via GetLastInputInfo/
GetTickCount; macOS user-active via `/usr/sbin/ioreg -c
IOHIDSystem -d 1` HIDIdleTime. Commands use absolute paths
and fixed argv, no shell, bounded output; absence, failure
or unparseable output leaves the field named unknown.
Windows/macOS metered remains unknown (WinRT network cost
and NWPathMonitor expensive-path are not wired). Pure
parsers are unit-tested; real NetworkManager/logind,
Windows and macOS hardware proof is still owed. Leap-28 also
wires bus reads `store.remote_status` (no fetch),
`store.import_preview` (applies nothing) and
`store.uninstall_plan` (removes nothing); batch execution
verbs remain unwired here. Nothing executes a plan
automatically.

## Agent API

`src/agent.rs` is a semantic agent facade (suite pattern):
default read-only catalog/installed/update-offers. Install,
update, uninstall, and manifest loading are control actions
requiring confirmation and are audited. There is no way to
inject bare state-machine events (`VerificationPassed`,
`set_installed`, ...): an install must present artifact bytes
that verify (size + SHA-256) against an entry in a manifest
whose signature verified against the host-pinned key, on the
expected channel, no older than the last accepted manifest
(anti-rollback). Downgrades/reinstalls are refused; with no
pinned key, installs are refused outright. Library facade
only, not a network endpoint/MCP server, until a suite agent
bus with caller authentication exists.

The bus also exposes `store.revoked_installed` (installed
builds the verified manifest yanks, with replacement when one
exists). Manifest loading merges the remote catalog, channel
acceptance matches the GUI (beta accepts stable), and installs
re-check publisher expiry.

Update channels and policy (`src/channels.rs`): stable/beta/
nightly/custom channel acceptance (less-stable devices also accept
more-stable manifests, never the reverse), channel-switch
assessment that never downgrades (wait-for-catch-up), per-app
pin/skip, update holds, deterministic staged-rollout buckets, and
rollback planning that requires a signature-verified manifest
listing the exact target version plus explicit confirmation and
data-risk acknowledgement — no freshness/anti-rollback exception
is granted. Installed-version history with known-good marking
(`VersionHistory`, strict text round-trip) supplies rollback
targets.

Dependency/conflict resolution planning (`src/deps.rs`,
Leap-2; signed manifest lines Leap-8): deterministic
dependencies-first order, minimum versions, cycle/conflict/
missing/revoked blockers, satisfied dependencies not
force-updated, batch download/peak totals with disk preflight
(`preflight::assess_batch`). It installs and removes nothing; a
conflict with an installed app blocks instead of proposing an
uninstall. The signed manifest now carries the relations
itself: `depends: <app>|<dependency>|<min-version-or-empty>`
and `conflicts: <app>|<other>` lines inside the signed
canonical bytes (emitted only when set, so manifests signed
before Leap-8 keep byte-identical bytes and still verify;
stripping or weakening a line after signing breaks the
signature). Validation refuses self-relations, duplicates, a
target that is both dependency and conflict, malformed or
reserved ids, and more than 64 of either per app; dependency
targets need not be offered by the same manifest, since an
installed build can satisfy them. Leap-6 wired the planner
into the CLI (`--resolve-install --request <app>... [--depends
<app>:<dep>[@<min>] ...] [--conflicts <app>:<other> ...]
[--manifest-file <signed> --pubkey <hex>] [--installed ...]
[--free-disk-bytes <n>]`, plan only, exits nonzero when
blocked or short on disk) and the agent facade
(`resolve_plan`, read-only, audited, oversized inputs
refused). Signed relations always apply in both; caller
`--depends`/`--conflicts` (or facade relations) may add or
tighten but never drop or weaken what the publisher signed
(`deps::merge_relations`, stricter minimum wins). Offered
versions/sizes/revocation come solely from the
signature-verified manifest — with none loaded that is an
explicit blocker and only already-satisfied installed apps
resolve. Single-app agent installs enforce the same signed
lines directly (`deps::signed_install_blockers` in
`install_plan` and `install`): dependencies must already be
installed at their minimum and conflicts absent, otherwise
the install refuses and names what to install/uninstall
first. GUI wiring (detail-page relation display, GUI install
gate) is still owed; bus registration landed in Leap-26
(batch/remote/recovery verbs in crabby-agent); optional/recommended and ranged relations are Leap-19/20
(below). Agent `health` verb reports catalog/install counts,
update/revocation state and honest blockers (no pinned key / no
verified manifest / expired manifest). Manifest validation caps
aggregate artifact bytes (32 GiB), artifact URL length, and
Windows reserved app ids. Chrome i18n is 95 keys en/es/fr/de.

Remote catalog merge, manifest freshness/anti-rollback with an
offline cache, and signed delta updates (`CRABDLT1` binary
patches verified end-to-end against the signed manifest, full
download as fallback) live in `src/lib.rs`, `src/remote.rs`,
and `src/delta.rs`. Signing procedure: `docs/SIGNING_CEREMONY.md`;
formats: `docs/UPDATES.md`.

## Offline bundle CLI (Leap-15)

`--offline-bundle` wires the Leap-14 offline bundle planner
(`src/offline_bundle.rs`) into the CLI: signed manifest
required (`--manifest-file` + `--pubkey`, expiry/channel
gates applied), `--request` apps with signed + caller
relations, `--purpose fresh|update`, `--volume-bytes`
sequential packing, `--max-manifest-age-days` freshness
budget, `--target-free-bytes`; plan only, nonzero exit when
blocked. `--present app:version:bytes:sha256hex` rows switch
to receiving-side exact-match contents verification
(missing/extra/mismatched/duplicate named). The app detail
facts panel shows the same plan state (verified-manifest
pinned or honestly blocked); the planner verb is on the
bus (Leap-14/26). Nothing is downloaded, copied or installed.

## Install transaction journal + recovery (Leap-16, GUI Leap-17)

`src/txn.rs`: `begin_install` durably journals a pending
install (`install-txn.txt`: app, from/to versions, pinned
SHA-256/size from the signature-verified entry) before any
artifact moves; `commit_install` clears it after state is
recorded+saved. A journal surviving to next launch means an
interrupted install: `recover_installs` (CLI
`--recover-installs [--home <dir>]`) rolls forward when the
installed artifact verifies against the pinned hash (records
state), rolls back only the partial to-version when it is
missing/corrupt, clears an already-recorded journal, and
refuses (journal kept) on a malformed journal or a third
recorded version. One transaction at a time. Leap-17 wired
the GUI: verified installs/updates/rollbacks begin the
journal before the worker starts (a pending journal refuses
a new install), commit only after the recorded state saves
(a failed save keeps the journal for roll-forward), abort on
failure/cancel when nothing recoverable landed
(`abort_install` refuses when verified bytes did land, and
the GUI then recovers instead), and GUI load runs recovery
before reading state, surfacing the outcome in the status
line. The CLI `--download --install-dir` path installs into
an arbitrary root without recording store state, so it does
not journal. Nothing executes an installer.

## Version ranges and optional dependencies (BOS refill)

`src/version_range.rs` adds the layer the signed relations
stopped short of: npm-style version ranges (comparators,
partial/wildcard, caret/tilde with the 0.x rules, hyphen
ranges, `||` unions, the prerelease gate) and a pure
optional/recommended dependency planner over verified offers
(required blocks, recommended skips with a named reason,
optional only on opt-in, conflicts/cycles handled, download
budget drops optional then recommended and never required).
Signed ranged lines and GUI wiring landed in Leap-19
(below); unified batch resolution landed in Leap-20
(below); bus wiring is still owed. Nothing here downloads
or installs.

## Conditional fetch, mirrors, retryable errors (Leap-18)

The gated update check (`check_remote_updates_gated_report`,
CLI `--check-updates` prints the source label) now sends
ETag/Last-Modified validators persisted in
`manifest-validators.txt` next to the cache, bound to the
exact URL (validators are dropped when a redirect changes
host). A 304 reuses the cache only after its signature
re-verifies and the channel/freshness/anti-rollback gates
pass; a missing/corrupt cache after a 304 triggers one
unconditional refetch. Mirror manifest URLs
(`CRABBY_STORE_MANIFEST_MIRRORS`, comma-separated, debug
fixture only like the primary env pair; at most 4, each
secure-URL validated, never the primary itself) are tried
in order only on network or retryable (429/503/5xx)
failures — a signature failure, malformed manifest, or
gate refusal is a hard stop and never shops mirrors for a
manifest that passes. Transient HTTP statuses surface as
typed `RemoteError::Retryable` with the server's
`Retry-After` delta-seconds when parseable; there is no
hidden retry loop, the update scheduler decides. Agent
facade `remote_status` reports the host-supplied config
(primary, mirrors, source label, blockers) read-only with
no network; on the bus as `store.remote_status` since
Leap-26. Still no
production server or pinned key: mirrors/validators only
matter once a host configures a real manifest URL.

## Signed ranged relations + GUI wiring (Leap-19)

The signed manifest now carries ranged relations:
`range-depends: <app>|<dependency>|<required|recommended|optional>|<range>`
inside the signed canonical bytes, range in canonical
signed encoding (comparators joined by `,`, alternatives
by `;`, e.g. `>=1.2.3,<2.0.0`; non-canonical spellings
refused at parse). Emitted only when set, so pre-Leap-19
manifests keep byte-identical bytes; stripping, weakening
the kind, or widening the range breaks the signature. One
relation per target (a plain `depends:` or `conflicts:` on
the same app is refused as ambiguous), at most 64 per app.
Required ranged relations gate single-app installs
(`signed_install_blockers`, so GUI/agent install plans
refuse with the range named); recommended/optional never
block a single install and feed `plan_optional` via
`ranged_relations_from_manifest`. The detail facts panel
shows a Signed relations row (verified-manifest pinned or
honestly unavailable, install-gate state included, also in
the semantic label). Bus registration is still owed;
nothing here downloads or installs.

## Unified batch resolution (Leap-20)

`deps::resolve_install_full` closes the gap Leap-19 left:
the batch resolver now honours signed ranged relations, not
just the single-app install gate. Required ranges pull their
target into the ordered plan and block when the version that
would be present (installed-satisfied or offered) falls
outside the range, including forcing an update when the
installed build is outside and the offer is inside (a
would-be downgrade still blocks). Recommended relations are
included when they and their own plain/ranged requirements
resolve cleanly, and skipped with a named reason otherwise —
a broken recommendation never blocks the app that
recommended it. Optional relations need caller opt-in; a
download budget drops optional then recommended inclusions
and blocks when required downloads alone exceed it. Caller
ranged relations merge with signed ones union-style
(`merge_ranged_relations`): add/tighten, never drop/weaken.
Wired into `--resolve-install` (`--range-depends
app:dep:kind:range`, `--opt-in`, `--no-recommended`,
`--budget-bytes`, skipped lines printed), `--offline-bundle`
(same flags; skipped recommendations are bundle warnings),
the agent facade (`resolve_plan` now applies signed ranged
relations; `resolve_plan_full` takes caller relations +
policy and returns skipped reasons), and the unified update
plan (required ranges gate/pull; recommended/optional are
not pulled into an update). Bus registration is still owed;
the resolver itself downloads/installs nothing.

## Batch install execution (Leap-21)

Agent facade `install_batch` executes the unified plan:
control + confirmation, resolution must proceed, then the
whole batch is preflighted before any state change —
exactly one artifact per non-satisfied app (missing,
duplicate and extra artifacts refuse), each size+SHA-256
verified against the signed manifest, revoked/expired/
downgrade/rollout-deferred entries refuse — so a bad
artifact late in the order cannot strand earlier installs.
Execution installs dependencies first through the single-app
`install` path (signed relations re-checked against the
now-installed set); already-satisfied apps need no artifact;
skipped recommendations/optionals ride in the report. A
mid-batch state-machine refusal names what already
installed. This drives the verified state machine like
single installs; on-disk staging stays with the GUI/CLI
verified-download path; bus registration landed in
Leap-26 (`store.install_batch` + on-disk variant).

## Dependency-aware uninstall (Leap-22)

`deps::plan_uninstall` is the mirror of resolution:
removing an app that installed dependents require (plain
signed/caller `depends:` or ranged `required`) blocks with
each dependent named, unless the caller opts into cascade,
which pulls dependents in transitively. Removal order is
dependents first (alphabetical tie-break); a dependency
cycle inside the removal set, a duplicate request, and a
not-installed request block. Orphaned dependencies (nothing
remaining requires them) are named in `kept_orphans` and
only removed with explicit opt-in, iterated so removing an
orphan can orphan its own requirements; recommended/
optional relations a remaining app holds on a removed app
warn instead of blocking. Agent facade `uninstall_plan`
(read-only) and `uninstall_batch` (control + confirmation,
whole batch preflighted against catalog + installed
versions before anything is removed, dependents-first
execution); single `uninstall` now refuses while installed
dependents require the app when a verified manifest is
loaded, and the GUI detail uninstall refuses the same way
with the dependents named. CLI `--uninstall-plan --request
<app-id>... [--cascade-dependents] [--remove-orphans]`
reuses the `--depends`/`--range-depends`/`--manifest-file`/
`--installed` inputs and is plan-only. Bus registration is
still owed; on-disk artifact removal stays with the GUI
verified path, the agent drives the state machine.

## On-disk batch uninstall execution (Leap-23)

`src/uninstall_exec.rs` executes the Leap-22 plan against a
real store home (CLI `--uninstall-execute --request <app>...
[--cascade-dependents] [--remove-orphans] [--depends ...]
[--range-depends ...] [--manifest-file ... --pubkey ...]
[--home <dir>]`): the plan is computed from persisted state
(caller `--installed` overrides are refused), blockers touch
nothing, preflight refuses the whole batch on a symlinked
target directory, unknown files in a target directory, a
pending install transaction, or a pending uninstall journal.
A journal (`uninstall-txn.txt`, fingerprint-checked, atomic +
fsynced) records the ordered removal set before the first
deletion; artifacts are removed dependents-first (artifact +
marker only), records dropped, state saved once, journal
cleared last. `--recover-uninstalls` rolls a pending journal
forward, or refuses with the journal kept when the installed
version drifted from the journal (reinstalled meanwhile).
Superseded versions and staged copies of removed apps are
kept and counted for the library reclaim decision. (Leap-25
gave the agent facade a store home, below.) GUI batch
uninstall landed in Leap-26 (below), bus registration
with it (`store.uninstall_batch` + on-disk variant).
Nothing
executes an uninstaller binary.

## On-disk batch install execution (Leap-24)

`src/install_exec.rs` executes the Leap-20 unified plan
against a real store home from local artifact files (CLI
`--install-batch-execute --request <app>...
--manifest-file <signed manifest> --pubkey <64 hex>
--artifact <app>=<local-file>... [--depends ...]
[--range-depends ...] [--opt-in ...] [--no-recommended]
[--budget-bytes <n>] [--home <dir>]`): the plan is computed
from persisted state (caller `--installed` overrides are
refused), and the whole batch is preflighted before anything
moves — exactly one artifact per app to install, each
size+SHA-256 verified against the signed entry, no symlinked
or unknown-file target directories, no mismatched bytes
already at a target, known disk-space shortfall refuses, and
any pending install/uninstall journal refuses. A journal
(`install-batch-txn.txt`, fingerprint-checked, atomic +
fsynced) records the ordered install set with pinned hashes
before the first artifact moves; execution stages + installs
dependencies first through the verified paths, records each
install, saves state once, clears the journal last.
Already-satisfied apps need no artifact; skipped
recommendations/optionals ride in the report.
`--recover-install-batch` rolls a pending journal forward
when every item is recorded or its artifact verifies against
the journal pin, otherwise rolls the unrecorded items back
(the batch lands whole or not at all), and refuses with the
journal kept on version drift, a recorded item whose
artifact no longer verifies, or unknown files in a rollback
target. GUI batch install landed in Leap-26 (below; the
bos-next branch closes the same gap in Leap-32), bus
registration with it. Leap-29 adds the single-app GUI
artifact picker below; nothing downloads or executes an
installer.

## Agent on-disk batch verbs + GUI batch recovery (Leap-25)

`AgentApi::with_store_home` binds the facade to a real store
home. Four control verbs then run the journaled executors
under the usual gate/confirmation/audit:
`install_batch_on_disk` (host-supplied artifact *files*,
re-hashed against the verified manifest; refuses without a
home, a verified manifest, or on an expired manifest;
Leap-26 also refuses a partial staged-rollout wave (wave
bucketing stays with the host GUI path);
signed relations always apply, caller relations may only
add/tighten), `uninstall_batch_on_disk` (no signing key
needed — it removes, never trusts new bytes), and
`recover_install_batch_on_disk` / `recover_uninstalls_on_disk`
(no journal is a clean no-op; drift refuses with the journal
kept). After each, the in-memory state machine re-syncs from
persisted state (disk is the truth; transient states do not
survive). `actions()` reports the missing piece (home /
manifest / key / confirmation) per verb. Without a home the
verbs refuse and the in-memory verbs are unaffected.

The GUI now recovers all three journals at startup (single
install, install batch, uninstall batch) before reading
state, naming the recovery in the status line. More than
one pending journal recovers none and keeps all for a human
decision (executors refuse while another journal is pending,
so multiples were not written by them).

## GUI batch dialog (Leap-26)

Updates/Library gain a Batch button opening a modal
install/uninstall dialog (Light/Dark/Glass, opaque modal,
full semantic registry, EN/ES/FR/DE chrome; engine
diagnostics stay English). Fields: comma-separated app
IDs, signed manifest file, public key, and (install only)
`app=path; app=path` artifacts. Plan is a dry run writing
nothing; Execute first press re-plans and arms a
confirmation bound to the exact mode + field contents
(any edit/mode switch/close cancels), second press
re-validates and runs the synchronous journaled executor,
then shows honest per-item outcomes. No live progress is
invented. Install requires manifest+key (signature,
freshness, channel and pinned-key gates; signed relations
always apply, recommended included); uninstall is exact
requested apps only (installed dependents block, orphans
kept and named) with an optional manifest+key pair for
signed relations. Installed state is read from disk only
— the preview seed is never counted; uninstall with no
persisted state refuses, malformed state refuses, demo
fixtures (`--view batch`) refuse execution/recovery and
persist nothing. Pending journals are named in the
dialog, plan/execute refuse while any is pending, and
Recover journals runs recovery only when exactly one is
pending (multiple recover none, kept for a human).
After execute/recover the GUI re-syncs from disk. Still
owed: artifact file picker (paths are
typed/AT SetText), real screen reader / Windows / Mac /
high-DPI proof.

Version ranges also intersect: `VersionRange::intersect`
cross-products the alternatives and intersects the
prerelease gates explicitly (merging `>=1.0.0` with
`>=2.0.0-beta <2.0.0` does not start admitting
`2.0.0-beta.1`), refuses cross products past the documented
caps, and reports `is_signable()` when the gate restriction
would be lost in signed text. `max_satisfying` /
`min_satisfying` pick from a candidate catalog and
`explain_mismatch` names the failing comparators (or the
prerelease gate) of the closest alternative. Ranges also
decide emptiness exactly (`is_empty`, by candidate
construction per alternative — bounds, `=` pins, `!=`
exclusions and the prerelease gate all accounted for, so
`>=1.0.0 <1.0.1 !=1.0.0` is empty because the filling
prereleases are gate-excluded), simplify without changing
meaning (`simplify`: empty alternatives dropped, strongest
bounds and in-interval exclusions kept, gate triples kept
via a carrier comparator so parsed ranges stay signable,
an empty range becoming explicit `>=0.0.0 <0.0.0`), and
union (`union`, capped alternatives, refused rather than
truncated). Empty required ranges are named as admitting
no version at all in the optional planner, the signed
single-install gate, and batch resolution blockers, instead
of blaming the offered/installed build.

Leap-29 adds a single-app **Install from file...** dialog on
the detail page: bounded newest-first picker over regular
non-symlink files in `~/Downloads` (typed filter, click or
Up/Down to pick, typed paths elsewhere allowed, AT SetText),
then Verify before Confirm can arm. Verification requires a
signature-verified manifest entry for the selected app, no
revocation, a strictly newer version (no downgrade or
same-version reinstall), update policy and signed
dependency/conflict gates, and an existing regular
non-symlink file whose exact size and SHA-256 match the
signed entry. Confirm re-checks app/path, then installs
through the existing journaled staging path, which
re-verifies before landing; the artifact is never executed.
Demo/plan/rollback demo modes refuse execution and persist
nothing. With no production server/key configured, the
shipped GUI will often honestly refuse until a verified
manifest is loaded. Still owed: GUI batch install/uninstall
dialogs and batch bus registration (deliberately untouched
in Leap-29), plus real signed-manifest/Downloads and
Windows/macOS proof for the picker.

Leap-30 adds updates depth: an aggregated updates report
(`update_plan::build_updates_report`) over evaluated offers
— security/revoked first, ordinary offers, held offers
named with their policy reason, download totals over
installable rows only with delta savings — surfaced in a
GUI **Update plan** modal on the Updates view (honest
no-verified-manifest state), CLI `--updates-report
--manifest-file <signed> --pubkey <hex> [--installed ...]`,
and the sensitive read bus verb `store.updates_report`.
Plan only everywhere: nothing downloads or installs, and
batch surfaces were deliberately untouched.

Leap-31 adds library integrity depth: a Library **Audit
detail...** modal (full bounded findings, manifest-checked
vs self-consistent honesty, two-step reclaim inside the
modal; demo fixture reclaim refuses and deletes nothing)
and agent/bus verbs `store.library_audit` (sensitive read,
exact totals, bounded finding labels, paths withheld) and
`store.reclaim_library` (destructive, confirmation-gated,
approver plan names reclaimable count/bytes, optional
expected-bytes binding refuses a changed reclaim set;
re-audits from disk, current install/unknown files/
symlinks never removed, malformed state refuses). Batch
surfaces were deliberately untouched then; Leap-32
(below) wires them.

Leap-32 closes the batch GUI/bus gap: a Batch dialog on
the Updates and Library views (mode toggle install/
uninstall, pick list, whole-batch plan lines, two-step
Plan -> Confirm bound to mode + picks + plan summary;
changing picks or mode voids the plan) executes the
journaled on-disk executors — install from Downloads
artifacts verified size/SHA-256 against the signed entry
for every needed app, uninstall dependents-first under
the plan — with demo/preview/malformed-state refusals and
nothing executed from artifacts. The six facade batch
verbs are registered on the bus (`store.install_batch`,
`store.uninstall_batch`, `store.install_batch_on_disk`,
`store.uninstall_batch_on_disk`,
`store.recover_install_batch_on_disk`,
`store.recover_uninstalls_on_disk`; destructive,
confirmation-gated, approver plan names apps and
artifact files; artifacts are `app_id=/absolute/path`
references re-verified against the signed manifest;
on-disk verbs refuse until a host configures a store
home via `StoreApp::with_store_home`). Still owed:
production signed manifest/server and real
Downloads/Windows/macOS proof for the dialog.

Leap-32 also adds wishlist / collections: a local-only
list of wished catalog apps grouped by named collection
(`src/wishlist.rs`; strict atomic 0600 `wishlist.txt` in
the store home, symlink/corrupt/oversized refused, 256
entry bound refuses rather than clamps). Detail >
Wishlist... opens a modal dialog (collection cycling
Later/Work/Personal, toggle rows, en/es/fr/de,
Light/Dark/Glass, demo fixture refuses toggles and
persists nothing); CLI `--wishlist [--home <dir>]` and
`--wishlist-toggle <app-id> [--collection <name>]`; bus
`store.wishlist_list` (sensitive read) and
`store.wishlist_toggle` (confirmation-gated, approver
plan names app + collection; both refuse without a host
store home). Wishing downloads, installs and transmits
nothing; there is no account, sharing or sync backend.

Leap-33 adds ratings/reviews + moderation and a download
queue, both local-only. Reviews (`src/reviews.rs`):
pending/approved/flagged/rejected states with legal
transitions only, one active review per author per app,
approved-only star aggregates, strict atomic 0600
`reviews.txt` in the store home (symlink/corrupt/
oversized refused); Detail > Reviews dialog (submit a
local 5-star review landing pending, approve first
pending; demo fixture refuses and persists nothing;
en/es/fr/de), CLI `--reviews [--app-id <id>]`,
`--review-submit <app-id> --author/--stars/--title/
--body`, `--review-moderate <review-id> --state <state>`;
bus `store.reviews_list` (sensitive read, user-written
text) + `store.review_submit` + `store.review_moderate`
(confirmation-gated). Nothing is published, transmitted
or synced; there is no account or moderation backend.
Download queue (`src/download_queue.rs`): persisted
queue state (queued/active/paused/verifying/ready/
failed/cancelled, size/hash integrity states,
pause/resume/retry, priority + concurrency bounds, ETA;
strict atomic 0600 `download-queue.txt`, a forged Ready
without hash-ok refuses on load); Detail > Download
queue dialog (enqueue selected app, pause/resume;
demo fixture refuses and persists nothing; en/es/fr/de),
CLI `--download-queue` and
`--download-queue-apply <action>` (shared action
spelling), bus `store.download_queue_list` (sensitive
read) + `store.download_queue_apply`
(confirmation-gated). State only: the queue downloads,
installs and executes nothing; bytes still move through
the verified-manifest download path and install stays a
separate step. Still owed: production server/signing,
review publication backend, queue fetcher wiring and
real Windows/macOS proof.

Leap-34 adds per-app storage usage + clear-cache plan and
gift/redeem code plans, both local-only. Storage
(`src/storage_usage.rs`): recorded sizes by category
(app/cache/logs/data/documents/downloads) with safe
(cache/logs) vs unsafe clear classification, two-step
clear plan naming exact targets/bytes, strict atomic
0600 `storage-usage.txt`; Detail > Storage dialog
(en/es/fr/de), CLI `--storage`, `--storage-record
<app-id> --sizes app=N,cache=N,...`,
`--storage-clear-plan [--confirm]`; bus
`store.storage_usage_list` (sensitive read) +
`store.storage_clear_cache_plan` (confirmation-gated).
Live measurement + safe executor (2026-12-22, chief
lane 4): canonical roots under the store home
(`install/<app-id>` for the app category,
`app-storage/<app-id>/<category>` for the rest) are
walked with entry/depth bounds, symlinks never
followed; CLI `--storage-measure <app-id>` records
present categories, `--storage-clear [--app-id <id>]`
is a live dry-run without `--confirm` and with it
clears cache/logs contents only (preflighted; symlinked
or escaping roots, symlinks/special files inside, and
out-of-bounds trees refuse with nothing deleted; app
data, documents, downloads and binaries are never
touched, roots are kept empty); bus
`store.storage_measure` + `store.storage_clear_cache`
(both confirmation-gated). Planning still deletes
nothing. Gift codes
(`src/gift_redeem.rs`): `CRAB-XXXX-XXXX-XXXX` format +
checksum validation and redeem plans
(planned/cancelled/redeemed-elsewhere) in strict atomic
0600 `gift-redeem-plans.txt`, masked code only — codes
are never stored or logged; Detail > Gift code dialog,
CLI `--gift-validate/--gift-plan/--gift-plans`, bus
`store.gift_code_validate` (sensitive read) +
`store.gift_redeem_plan` (confirmation-gated). No
account/balance backend exists; nothing is redeemed or
credited. Still owed: live size measurement + clear
executor, gift backend, production server/signing, real
Windows/macOS proof.

## Tests

```sh
cargo test --manifest-path crates/crabby-store/Cargo.toml
```

## Leap-35 sharing + bundles

Library/family sharing records (owned/shared-out/
shared-in/borrowed/revoked, member cap 6, share plans)
and app bundles with complete-my-bundle quotes/plans
live in `sharing.txt` / `bundles.txt` (strict atomic
0600) behind Detail > Sharing / Bundles dialogs, CLI
`--sharing*` / `--bundle*`, and bus `store.sharing_list`
+ `store.sharing_plan` / `store.bundle_quote` +
`store.bundle_plan`. Local records and quotes only: no
family backend, checkout or payment exists, so nobody is
granted access and plans buy nothing.

## Leap-36 price history + sale alerts

Recorded price observations (current/lowest/highest per
app) and sale-alert rules (armed/triggered/paused/
expired) live in `price-history.txt` (strict atomic
0600) behind Detail > Price history, CLI
`--price-history` / `--price-record` / `--price-alert`,
and bus `store.price_history_list` +
`store.price_alert_plan`. Local records only: no price
feed, account or notification backend exists, so nobody
is notified and nothing is bought.

## Leap-37 app detail media + declarations

Recorded media gallery items (kind, local label, alt
text, dimensions), permission declarations and privacy
declarations live in `app-detail.txt` (strict atomic
0600) behind Detail > Media + privacy, CLI
`--app-detail` / `--detail-media` /
`--detail-permission` / `--detail-privacy` /
`--detail-plan`, and bus `store.app_detail_list` +
`store.app_detail_declare`. Declarations only: no store
server, review process or runtime permission backend
exists, so nothing is verified against an app binary,
published or granted, and remote media is refused
(nothing is fetched).

## Leap-38 install size + device compatibility

Recorded per-app requirements (download/install/peak
bytes, OS + minimum version, architectures, memory,
display, touch) and a recorded device profile live in
`compat.txt` (strict atomic 0600) behind Detail > Size +
compatibility, CLI `--compat` / `--compat-device` /
`--compat-require` / `--compat-check`, and bus
`store.app_compat_check` + `store.app_compat_record`.
Recorded facts only: no device is probed, no store server
backs the requirements, and checking downloads and
installs nothing (the verified-install disk preflight
still runs before any download).

Editorial collections (draft/published/archived lifecycle,
publish readiness) live in `editorial.txt` and parental
controls / age ratings (family profiles, per-app ratings,
approval decisions, named blockers) in `parental.txt`
(both strict atomic 0600) behind the detail-view dialogs,
CLI `--editorial*` / `--parental*`, and bus
`store.editorial_list` + `store.editorial_record` +
`store.parental_check` + `store.parental_approve`.
Recorded facts only: no store server publishes or
features collections, no age or identity is verified, no
PIN exists in the model, and checking installs and buys
nothing.

Pre-orders (offer lifecycle, local reservations, release
readiness/amount-due plan) live in `preorder.txt` and
add-ons/DLC (catalog, ownership transitions, collection
quote, base-version install plan) in `addons.txt` (both
strict atomic 0600) behind the detail-view dialogs, CLI
`--preorder*` / `--addons` + `--addon-*`, and bus
`store.preorder_list` + `store.preorder_record` +
`store.addons_list` + `store.addons_record`. Local
records only: no store server, checkout or entitlement
backend backs them, and nothing is charged, reserved
with a publisher, granted, downloaded or installed.

Update-notes diff (added/removed/unchanged release
notes between two versions, security highlighting)
lives in `update-notes-diff.txt` and sandbox grants
(per-app permission scope/state/expiry with legal
transitions and sensitive findings) in
`sandbox-grants.txt` (both strict atomic 0600) behind
the detail-view dialogs, CLI `--update-notes-diff` /
`--sandbox-grants`, and bus
`store.update_notes_diff_list` +
`store.update_notes_diff_record` +
`store.sandbox_grants_list` +
`store.sandbox_grants_record`. Local records/decisions
only: no store server backs the notes, no update is
downloaded or installed, and no live host grant is
issued, revoked or enforced.

Developer responses (response lifecycle with templates
and unanswered-low-rating audit) live in
`dev-responses.txt` and search filters/facets (strict
filter model with facet counts over recorded entries)
in `search-facets.txt` (both strict atomic 0600) behind
the detail-view dialogs, CLI `--dev-responses` /
`--search-facets`, and bus `store.dev_responses_list` +
`store.dev_responses_record` + `store.search_facets_list`
+ `store.search_facets_record`. Local records/models
only: nothing is published, no reviewer is contacted,
and no server is searched.

Bundle depth (bundle updates, pro-rata-capped
partial-refund plans and gifting plans over the Leap-35
complete-my-bundle quote) lives in `bundle-depth.txt`
and currency/region pricing (per-region price records,
conversion estimates labelled with rate source/date,
availability and tax-inclusive flags, price audit) in
`region-pricing.txt` (both strict atomic 0600) behind
the detail-view dialogs, CLI `--bundle-depth` /
`--region-pricing`, and bus `store.bundle_depth_list` +
`store.bundle_depth_record` + `store.region_pricing_list`
+ `store.region_pricing_record`. Local models only: no
checkout, refund or gift is executed, no live rate is
fetched and nothing is charged.

Leap-44: subscriptions recorded model (plan, period,
price, state, renewal day, auto-renew, seats) behind
the detail Subscriptions dialog, `--subscriptions`
CLI and `store.subscriptions_list` +
`store.subscriptions_record`. Local model only: no
server is contacted and nothing is charged, renewed
or cancelled.

Leap-45: update scheduling and family purchase
approvals recorded models (per-app windows with
metered/battery rules; approval lifecycle with
approver roles and expiry), detail dialogs, CLI and
agent verbs, 0600 sidecars. Local models only:
nothing is downloaded, installed or charged, and no
PIN or payment is taken.

Leap-46: download history and developer
verification plan recorded models (finished
downloads with totals/prune plan; verification
checklist with legal transitions and submit plan),
detail dialogs, CLI and agent verbs, 0600
sidecars. Local models only: nothing is
downloaded, deleted or submitted, and no store
server verifies anyone.

Leap-47: ratings histogram recorded model (one-to-five star buckets, average, low-sample/skew audit, display plan), detail dialog, CLI and agent verbs, 0600 sidecar. Local model only: no rating is fetched.
