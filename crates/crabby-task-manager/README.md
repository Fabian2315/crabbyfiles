# Crabby Task Manager

Standalone CPU, memory and process manager for the Crabby suite
(Phase 2), built on the same own UI engine as CrabbyFiles — own
platform/render/text/theme crates, pure Rust, no frameworks and no new
dependencies. It does not depend on the file-explorer app crate.

Crabby Tasks shows live CPU, memory, swap, network and disk
activity with per-process search, sorting, tree view, details
and CSV/JSON export. End, force-kill, suspend/resume and
priority changes are confirmation-gated and refuse PID 1,
itself and its ancestors. The Startup tab lists login
autostart apps per platform and toggles only the user's own
entries. Pure Rust on the Crabby UI engine, no frameworks.

![Glass theme](../../docs/screenshot-task-manager-glass.png)

| Light | Dark |
|---|---|
| ![Light](../../docs/screenshot-task-manager-light.png) | ![Dark](../../docs/screenshot-task-manager-dark.png) |

## What it shows

- **CPU** — total busy % with a 60-sample history graph, per-core bars,
  load average.
- **Memory / swap** — used vs total (MemAvailable-based), history
  graph, cache size.
- **System** — load (1/5/15), uptime, process and thread counts.
- **Processes** — name + command line (credential-shaped
  argv values like `--token=…` are masked `•••` before
  display, search, export or agent reads; a secret passed
  positionally with no recognisable key name still shows —
  masking is a heuristic, not a proof), PID, user, state, CPU %
  (per-core: 100% is one fully busy core), RSS memory, thread count
  and total CPU time. CPU/memory cells get a heat tint. Updates every
  second; sorting is stable so rows don't jitter.
- **Startup** — login autostart apps with enabled/disabled state,
  source and command. No startup-impact figure: boot impact is
  not measured, and an invented Low/Medium/High would be a guess.
  Scans are bounded (1024 entries/folder, bounded entry-file
  reads, truncation reported); enable/disable writes are atomic
  (unique temp, fsync, rename, preserved-or-owner-only
  permissions) and entries outside the expected startup
  folders are refused. Commands are parsed for display only
  (XDG `Exec=` quoting/field codes, Windows Run-style quoting
  with unquoted-path ambiguity flagged) and never executed or
  environment-expanded; malformed entries stay listed with the
  problem named, `TryExec` existence is not checked, and
  dedupe/shadowing is deterministic regardless of listing
  order. The Run-record parser is a pure model — the registry
  itself is still not read. Binary LaunchAgent plists
  (`bplist00`) parse and toggle in binary form, and `.lnk`
  targets resolve for display (LinkInfo local/network,
  environment-block verbatim, relative path) into the
  command field; an unreadable shortcut stays listed and
  labelled, never with a guessed target.
- **Insights** — threshold health findings over the live
  snapshot (total CPU/memory/swap/load-per-core, pressure
  stall where PSI exists, single-process CPU/RSS hot spots,
  zombies named with the parent that has not reaped them,
  disk-sleep pile-ups), a process-state census, and per-user
  / per-name rollups. Thresholds step stricter/looser in the
  tab and persist; findings are capped per kind with the
  overflow counted, clicking a finding jumps to its process
  row, and nothing is ever ended automatically. When the
  sampler is unavailable the tab says health cannot be
  assessed instead of reporting a clean bill. Pause and the
  1s/2s/5s auto-refresh interval are on every tab and persist
  too (manual F5 still samples once while paused).
- **History** — recorded app usage over time (the App
  history surface): per-name credited CPU seconds and share,
  peak CPU/RSS, peak instance count, storage I/O totals from
  per-pid counter deltas (marked partial when counters were
  unreadable), plus a system CPU/memory series. Recording
  runs only while the app is open (toggle persists; clear is
  two-step), stores process names only — never command lines
  — in `task-history.conf` beside the prefs file
  (`CRABBY_TM_HISTORY` overrides, empty disables), bounded to
  512 apps / 3600 points with smallest consumers pruned and
  counted. Long pauses/sleep count as recording gaps and
  credit at most 60s per sample; gaps are never interpolated.
  A corrupt/foreign history file is refused and never
  overwritten (recording continues in memory only). Search,
  Up/Down selection, and activating a recorded app again
  jumps to its live process rows.
- **Resource Monitor** — network down/up and disk read/write rates
  with 60-sample history graphs, per-interface and per-disk rows
  (rate, busy %, cumulative kernel totals, error/drop counts).
  Totals exclude loopback and partitions/virtual layers. A rate
  that has not been measured yet (first sample, a device that just
  appeared, a counter reset) shows as `—`/“sampling…”, never as a
  fake `0 B/s`; a genuinely idle device does show `0 B/s`.

## What it does

- Type anywhere to search by name, command line, user or PID.
- Click a column header to sort (Name, PID, CPU %, Memory, Threads,
  CPU time); click again to reverse.
- Up/Down/PageUp/PageDown/Home/End to select, mouse wheel to scroll.
- **End task** sends SIGTERM, **Force kill** sends SIGKILL;
  **End/Force tree** end a process and its descendants
  children-first; **Suspend/Resume** and **Priority +/-** are
  confirmation-gated too. All refuse PID 0/1, the task manager
  itself and its ancestors, and report permission failures and
  partial tree failures honestly. (Delete = End task,
  Shift+Delete = End tree, F5 / Ctrl+R = refresh, Esc clears.)
- **Tree view** groups processes by parent with collapse/expand;
  tree mode, collapsed subtrees (stale names pruned after 30
  absent launches), sort key/direction and the active tab
  persist in `~/.config/crabby/task-manager.conf`
  (`CRABBY_TM_PREFS` overrides; an explicit `--tab` wins).
  Saves are atomic; an oversized/corrupt prefs file loads as
  defaults but is never overwritten by them.
- **Details** panel for the selected process (ppid, user, state,
  threads, CPU/memory/time, per-process I/O when the sampler
  reports it — unavailable is shown as unavailable, never 0).
- **Export** writes CSV + JSON process snapshots, never
  overwriting an earlier snapshot (`-2`, `-3`, … siblings);
  `--export-csv <path>` / `--export-json <path>` do the same
  headlessly and refuse an existing path. Export files are
  owner-only (`0600`) on Unix and carry the same redacted
  command lines as the display.
- **i18n**: tabs, actions, confirmations, column headers,
  search prompts, startup enable/disable and short status
  labels in English, French, German and Spanish from the
  POSIX locale (`LC_ALL`/`LANGUAGE`/`LC_MESSAGES`/`LANG`;
  `CRABBY_TM_LOCALE` overrides). Longer status sentences and
  OS error text remain English — a documented limit, not
  faked.

## Leap-4 hardening (shared/security vertical)

- **Bounded, race-safe reads everywhere.** `/proc` system and
  per-process files, `/etc/passwd`, prefs, history and startup
  entries are read through one capped funnel (`src/bounded.rs`):
  `O_NONBLOCK` open + `fstat` on the opened handle, so a FIFO
  or device swapped in at a checked path cannot hang the
  sampler or a state load, and growth past the cap is refused,
  never truncated-and-parsed. Symlinks are followed for the
  user's own config/startup files (dotfiles are legitimate);
  atomic writers replace a destination symlink itself.
- **Enumeration and aggregate caps.** One `/proc` scan keeps at
  most 16,384 processes / 65,536 directory items and reads at
  most 64 MiB in aggregate (past that, rows list from `stat`
  alone); fd counts saturate at 65,536; names/users/cmdlines
  truncate with a visible `…`. Parsers cap lines/rows/fields
  and saturate hostile counters instead of overflow-panicking
  (deterministic mutation sweep in the tests).
- **PID-reuse identity.** Linux rows carry the process start
  time (`/proc/<pid>/stat` field 22). CPU deltas key on
  (pid, start), GUI confirmations capture the identity when
  armed, and kill/suspend/priority/end-tree re-verify
  pid+name+start immediately before signalling — a reused pid
  is refused, never signalled. The check-then-signal window is
  narrowed, not eliminated (no pidfd). Windows/macOS samplers
  do not map start time yet (`0` = unknown), so only the
  pid+name check applies there.
- **Agent bounds.** Audit is a 512-entry ring with a dropped
  count; agent query/`expected_name` inputs cap at 256 chars;
  cmdline/Exec values are redacted at the agent boundary and
  cmdline search matches only the redacted form, so the grant
  is not a credential oracle.
- **State files.** Prefs/history loads use the same race-safe
  capped read; corrupt/oversized/foreign files are still
  refused and never overwritten, saves stay atomic `0600`.

## Leap-5 release readiness

- **Corrupt state never loads as empty/partial.** History
  parsing is strict: a malformed known record (unparseable,
  non-finite or out-of-range numbers, duplicates, over-cap
  counts, missing meta, blank records) is refused and the
  file is left byte-for-byte untouched; unknown
  newer-version records are preserved verbatim across a
  save. A save whose in-memory form would not round-trip
  (or exceeds the byte cap) is refused before writing.
  Prefs lines this build cannot honour — invalid known
  values (`tree_mode=banana`), comments, malformed lines —
  are preserved verbatim instead of silently resetting.
  Toggling a system startup app refuses to overwrite an
  existing user override the scan could not parse.
- **Redaction follow-through.** Beyond `--token=`/Bearer/
  `x-api-key`/URL userinfo+query: semicolon connection
  strings (`Server=x;Password=y`), `MYSQL_PWD`/`--passphrase`,
  curl `--user`/`-u user:pass`, whole Cookie headers,
  JSON-ish `{"password":"…"}`, quoted Bearer, Digest
  `response=`, and OAuth fragment parameters
  (`#access_token=…`) are masked; redaction output itself
  is bounded. LaunchAgent `ProgramArguments` and the macOS
  executable path now get the same redaction/bounds the
  desktop `Exec=` path already had. Still a heuristic: a
  positional secret, an ambiguous glued short flag
  (`-phunter2`), or a percent-encoded key name can still
  show — the agent grant/audit gating remains primary.
- **Hostile arithmetic saturates.** Subtree/rollup/group
  totals, thread counts, ring-buffer means and history
  credit clamp/saturate instead of overflow-panicking or
  wrapping; non-finite CPU/load/pressure values never
  poison thresholds, labels or exports (history CSV also
  gained the spreadsheet formula guard). Injected
  snapshots/history/startup/resource state is capped at
  the agent boundary like sampler state, and every agent
  cmdline read is audited (`process_detail` withholds
  cmdline; `read_cmdline` is the audited path).
- **Honest failure surfaces.** Export writes are fsynced,
  a failed export removes its partial file, and a
  multi-file export reports partial success with the files
  already written; clearing history over an unwritable
  stored file says so instead of claiming success;
  duplicate CLI options and two outputs to one path are
  refused up front. The plist `Disabled` rewrite is
  structural (comments/CDATA/attributes cannot fake the
  root dict) and verifies its own result before reporting
  a toggle.

Known limits unchanged: no pidfd (check-then-signal window
narrowed, not eliminated), Windows/macOS start-time not
mapped, Login Items not read (LaunchDaemons are listed
read-only; Windows registry Run/RunOnce + `StartupApproved`
are read, legacy `RunServices` keys are not). A state file swapped between the no-clobber check
and the atomic rename can still be replaced (rename is
atomic; there is no compare-and-swap for files).

## Run

```sh
cargo run -p crabby-task-manager                  # window (Glass)
cargo run -p crabby-task-manager -- --theme dark  # light | dark | glass
cargo run -p crabby-task-manager -- --once        # text table, then exit
cargo run -p crabby-task-manager -- --health      # findings; exit 0/1/2 = ok/findings/cannot-assess
cargo run -p crabby-task-manager -- --export-insights findings.csv  # never overwrites
cargo run -p crabby-task-manager -- --history     # recorded app usage, top 25
cargo run -p crabby-task-manager -- --export-history history.csv  # never overwrites
cargo run -p crabby-task-manager -- --render out.png  # headless screenshot
```

`CRABBY_TM_THEME` / `CRABBY_TM_RENDER` env equivalents work too.
Headless renders sample the live system for ~1s first, so CPU % and
the graphs are real. The PNG writer (row filters + fixed-Huffman
DEFLATE) is in the crate — no image dependencies.

## Platform status

- **Linux**: Startup reads the XDG autostart directories
  (`~/.config/autostart` shadowing `/etc/xdg/autostart`);
  Enable/Disable writes the user override (`Hidden=true/false`),
  never edits a system file. Full sampler reading `/proc` directly (stat, status,
  cmdline, meminfo, loadavg, uptime; usernames from `/etc/passwd`;
  network from `/proc/net/dev`, disk from `/proc/diskstats`, stall
  pressure from `/proc/pressure/*` when present). Each counter
  source is tracked separately: if one file is unreadable, only
  that half of the Resource Monitor reports unavailable.
- **Windows**: Startup reads the user and common Startup
  folders plus the registry Run/RunOnce keys (HKCU, HKLM and
  the 32-bit HKLM WOW6432Node view), with the
  `StartupApproved` state Task Manager writes (`Run`/`Run32`/
  `StartupFolder`) applied to both — an app Windows
  suppressed shows Disabled with the disable date when the
  value carries one, and an unrecognised approval marker is
  labelled unknown, never upgraded. Only the user's own
  folder entries toggle, by moving the file into/out of a
  `Disabled` subfolder (this tab's convention, never
  overwriting; re-enabling a Windows-suppressed file also
  rewrites its `StartupApproved` value), common entries are
  read-only. Of the registry entries only HKCU Run toggles,
  by writing `StartupApproved\Run` exactly as Task Manager
  does (the Run value itself is never touched); HKLM and
  RunOnce entries are read-only with the reason on the row.
  Non-string registry values are counted and skipped, never
  guessed; a missing key reads as empty and read errors ride
  in the scan note. Legacy `RunServices` keys are not shown.
  `.lnk` targets are resolved for display by the
  MS-SHLLINK parser (`src/startup_binary.rs`): LinkInfo
  local-base or network (UNC + mapped device) target plus
  common suffix, environment-block target verbatim when
  preferred/present, else the relative path; arguments are
  redacted like any command line, and a malformed shortcut
  stays listed as unreadable.
  Process/system sampler via
  `NtQuerySystemInformation`; network counters via IP Helper
  `GetIfTable2` (64-bit per-interface octets, loopback listed but
  excluded from totals, disconnected interfaces omitted) and disk
  counters via `IOCTL_DISK_PERFORMANCE` per `PhysicalDriveN`
  (exact byte totals, queue depth, busy % from read+write service
  time). Each source fails independently with its reason shown
  (e.g. a drive whose counters cannot be read fails the disk
  half rather than understating the total). Kill goes through
  `taskkill` (`/F` for force). Implemented and compile-checked
  for `x86_64-pc-windows-gnu` with synthetic-buffer parser tests;
  not yet verified on real Windows hardware.
- **macOS**: Startup reads LaunchAgents
  (`~/Library/LaunchAgents`, `/Library/LaunchAgents`,
  `/System/Library/LaunchAgents`) with pure XML- and
  binary-plist (`bplist00`) parsers;
  trigger keys (`RunAtLoad`, `KeepAlive`, intervals, calendar,
  watch paths) are reported as written and an agent with no
  trigger is labelled on-demand. Only the user's own agents
  toggle (the `Disabled` key rewritten in place, atomically,
  in the file's own format — a binary plist stays binary
  with every modelled value preserved); system agents are
  read-only here, duplicate labels are both listed, and
  malformed plists are counted as skipped. LaunchDaemons
  (`/Library/LaunchDaemons`, `/System/Library/LaunchDaemons`)
  are listed in the same tab with their kind labelled —
  boot-time trigger wording, run-as identity (`UserName`, or
  root when absent), duplicate agent/daemon labels both
  listed — and are always read-only: changing one needs
  administrator rights and a launchd reload. Login Items
  are not shown. Process sampler
  via libproc (`proc_listpids` +
  `proc_pidinfo` `PROC_PIDTASKALLINFO`, executable path from
  `proc_pidpath`, usernames from `getpwuid_r`; CPU times are Mach
  ticks converted with `mach_timebase_info`, so Apple Silicon is
  not understated ~42x), per-core CPU from
  `host_processor_info`, memory from `host_statistics64` +
  `hw.memsize`/`vm.swapusage` (available is the free + inactive +
  speculative approximation), load/uptime from
  `getloadavg`/`kern.boottime`; network counters via
  `NET_RT_IFLIST2` and disk counters via IOKit
  `IOBlockStorageDriver` statistics. Per-process disk I/O is not
  reported by libproc task info and shows as unavailable, and
  the command line is the executable path (libproc does not
  report argv). Implemented and compile-checked for
  `aarch64-apple-darwin`/`x86_64-apple-darwin` with
  synthetic-buffer parser tests; not yet verified on a real Mac.
  An x86_64 build under Rosetta still understates CPU time (its
  timebase reads 1/1 while the counters are host ticks).

## Layout

- `src/lib.rs` — pure-std core: `/proc` parsers, CPU% delta tracker
  with history, sort/filter, guarded kill, formatting, CLI parsing,
  PNG encoder. Unit-tested, including a real SIGTERM of a child
  process and PNG round-trips through the engine's own decoder.
- `src/startup.rs` — Startup tab backend: XDG `.desktop`
  parsing/shadowing/override writes, macOS LaunchAgent XML-plist
  parsing (depth/element-capped, entities/CDATA) and `Disabled`
  rewriting, Windows Startup folders + registry Run/RunOnce
  (pure bounded `REG_SZ`/`REG_EXPAND_SZ` and `StartupApproved`
  decoders over raw values from the capped `advapi32` FFI
  reader/writer), honest unsupported/skipped reporting.
- `src/startup_binary.rs` — binary startup formats: `bplist00`
  reader/writer (budgeted, duplicate-key refusing, round-trip
  verified) for binary LaunchAgents, and the MS-SHLLINK
  `.lnk` parser (IDList, LinkInfo local/network, StringData,
  extra-data environment/icon blocks) for Startup-folder
  shortcut targets.
- `src/resource.rs` — Resource Monitor model: strict
  `/proc/net/dev` + `/proc/diskstats` parsers (malformed rows drop
  whole), the Windows counter mapping, per-source availability
  with reasons, `Option` rates (unmeasured is `None`, not zero),
  history ring buffers. The Windows FFI + pure parsers live in
  the platform crate (`platform::system_io`).
- `src/history.rs` — usage-history recording: per-name
  CPU/RSS/I/O aggregation with gap accounting, bounded
  persistence (atomic, foreign-file refusal), CSV export.
- `src/insights.rs` — health findings, state census,
  per-name/per-user rollups, cycle-safe subtree rollup and
  ancestor chain, findings CSV. Pure snapshot analysis.
- `src/main.rs` — the window: Light/Dark/Glass themes from the `ui`
  crate, KPI cards, process table, input.
- `src/bounded.rs` — Leap-4 bounded-input funnel: race-safe
  capped reads, truncation, cmdline credential redaction.

## Agent API

`src/agent.rs` is a semantic agent facade (suite pattern:
explicit permissions, confirmation, audit; library only, no
MCP/network transport). Default grant is read-only system/
process metadata; command lines need the separate
`can_read_cmdline` grant (audited, never in audit details,
and search cannot probe argv without it). Killing needs the
separate `can_kill` grant plus explicit confirmation on
every call and an exact pid+name match against the latest
snapshot (re-sampled first on a live facade); PID 0/1,
kernel threads and the task manager itself are refused.
Audit is a bounded ring (512, drops counted) and agent
string inputs are capped. `health` (threshold findings), `process_tree` (subtree
rollup + ancestors), `resource_summary` (network/disk
rates, unmeasured = null), `usage_history` (recorded
per-app usage, names only) and `history_series` (recorded
system series, gaps counted) are read-only bus verbs, as is
`list_startup_apps` (Exec lines still need the cmdline
grant; each row carries its mechanism `kind`, e.g.
LaunchAgent vs LaunchDaemon vs Windows registry Run). There is no agent verb to clear history or toggle
recording — that stays a human action in the History tab. Suspend/resume and priority set/step are separate
default-off grants (`can_suspend`/`can_priority`; `can_kill`
implies both, never the converse), each confirmation-gated
with exact pid+name and ancestor refusal. No
kill-by-name/kill-all/start verbs — see `actions()`.
