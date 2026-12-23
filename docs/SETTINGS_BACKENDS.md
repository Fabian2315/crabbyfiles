# Settings backends (Linux + Windows/macOS apply layer)

Current counts (2026-12-19, regenerated from code): 36 registry
extension modules render under 16 core categories; 17 host-executor
modules apply confirmed writes to the host (input, accessibility,
time_language, multitasking, privacy_security, search, storage,
apps, accounts, devices, display, gaming, notifications,
personalization, power, sound, system_update); 16 Control Panel
applet modules have guarded file backends
(advanced, scheduler, optimize, troubleshooting, storage_spaces,
policy, config_editor, color, fonts, charmap, remote, power_plans,
phone_modem, family, explorer_options, speech) and graphics_diag
is report-only ("not probed" rows, never zero counts). The 59 core
pages classify as 1 Live / 49 Mixed / 3 Stored / 5 Sibling /
1 Locked; `audit_catalog()` fails any Stored page whose module has
a host or applet backend. `crabby-shell settings applet-plan
<module>` reports read-only plan/status from backend state with
absent inventory as explicit "not probed" and spawns nothing.
Sections below are dated where they describe a slice landing;
undated slice tables describe the state as of 2026-12-18 or
earlier and are historical where this header disagrees.

Code: `crates/crabby-shell/src/settings_backends.rs` (Linux) and
`settings_backends_platform.rs` (Windows/macOS + unified `*_for`
entry points), wired from `settings.rs` (rows, `apply`,
`confirmation_for`, `AgentApi`, `snapshot()` live readouts) and
the shell GUI effect handlers in `main.rs`, which share the same
plan/execute/suffix helpers as the agent API. Pure Rust, argv-only
platform tools, no telemetry, no network access. The Windows
volume/brightness/locale paths use fixed PowerShell templates;
the only substituted values are clamped integers, bool literals,
and strictly validated locale tags, so no user text reaches a
script.

## Contract

- **Plan/apply separated.** `plan_*` functions build a
  `BackendPlan` (ordered backend alternatives, each a sequence of
  argv steps) and execute nothing. `execute_plan` runs it.
- **Confirmation gate.** Radio toggles, display mode set, default
  app set, and time-zone set are `confirmation_required`; the
  executor refuses unconfirmed plans (`NeedsConfirmation`) and the
  UI/agent gates (`settings::confirmation_for`,
  `id_requires_confirmation`) ask first.
- **Honest outcomes.** `Applied { via }` only when every argv step
  of an alternative exited successfully. Absent tool, spawn
  failure, nonzero exit, or unwritable sysfs yields
  `StoredOnly { reason }`; status suffixes say which happened.
- **No shell strings.** Values entering argv (desktop ids, output
  names, modes, rates, time zones, MIME types) are validated /
  allowlisted at plan time.
- **Timeouts.** `SystemRunner` kills a hung tool (1.5 s default,
  700 ms for snapshot readouts) and caps captured output.

## Slices

| Area | Read | Write | Fallback / absent behavior |
|---|---|---|---|
| Volume/mute | `wpctl get-volume`, `pactl get-sink-volume/mute`, `amixer sget Master` parsers; live label in Sound row | `plan_volume`: wpctl -> pactl -> amixer (only tools present in `Capabilities`) | Empty plan -> stored-only |
| Brightness | `/sys/class/backlight` (fixture root in tests) | sysfs write + read-back verify; 0% maps to dimmest nonzero raw step, never a black panel | No device / not writable -> stored-only with reason |
| Wi-Fi / airplane / Bluetooth | `nmcli radio`, `rfkill list`, `ip -brief addr` parsers; live radio label in Network row | `plan_wifi` / `plan_airplane` / `plan_bluetooth`: nmcli -> rfkill, confirmation-gated | Stored-only naming last backend |
| Battery | power_supply sysfs detail (health %, cycle count, AC) + `upower -i` text parser; detail label in Power row | none (read-only) | Row keeps basic sysfs readout |
| Display modes | `xrandr --query` / `wlr-randr` parsers (mode + refresh); live label in Display row, gated on `DISPLAY`/`WAYLAND_DISPLAY` | `plan_display_mode` (xrandr), confirmation-gated, mode must be advertised when known | No session/tool -> DRM sysfs readout |
| Default apps | `xdg-mime query default` | `plan_default_app` via `xdg-mime default`, MIME allowlist, confirmation-gated | Existing mimeapps.list write path unchanged |
| Time zone / locale | `timedatectl show`, `localectl status` parsers; live label in Time row | `plan_set_timezone` via timedatectl (polkit-mediated), confirmation-gated, IANA-shape validation | Choice stays stored; admin applies |

## What changed for users

- Settings > Network **Wi-Fi** and **Airplane mode** toggles were
  stored-only; they now return `Effect::Wifi` / `Effect::Airplane`
  (the same backend path as Quick Settings tiles), ask for
  confirmation first, and report applied vs stored honestly.
  Turning Wi-Fi on clears airplane mode; airplane on clears
  Wi-Fi + Bluetooth preferences.
- Sound, Display, Network, Power, and Time rows show live backend
  readouts when the platform tool answers.
- Agent API: confirmed Wi-Fi/airplane sets and volume/brightness
  steppers execute the backend plan (when `apply_system_writes`)
  and append the honest outcome suffix.

## Windows / macOS slices (stock tools only)

| Area | Windows | macOS | Stored-only (with reason) |
|---|---|---|---|
| Volume/mute | CoreAudio `IAudioEndpointVolume` via fixed PowerShell template (read+write) | `osascript` volume settings (read+write) | — |
| Brightness | WMI `WmiMonitorBrightness(Methods)` via PowerShell (read+write, never 0) | — | macOS: no stock exact-brightness CLI |
| Wi-Fi | `netsh wlan show interfaces` read; `netsh interface set interface name=<adapter>` write | `networksetup -listallhardwareports`/`-getairportpower`/`-setairportpower` | — |
| Airplane | — | — | both: no stock documented CLI |
| Bluetooth | — | `blueutil --power` when installed | Windows always; macOS without blueutil |
| Battery | `Win32_Battery` CIM read | `pmset -g batt` read | — |
| Display | `Win32_VideoController` CIM read | `system_profiler SPDisplaysDataType` read | mode set: no stock exact CLI on either |
| Time zone | `tzutil /g` read, `tzutil /s` write via IANA->Windows map (unmapped zones refused) | `systemsetup -gettimezone`/`-settimezone` | — |
| Locale | `Get-Culture` / `Set-Culture` | `defaults read/write NSGlobalDomain AppleLocale/AppleLanguages` | — |
| Sleep timeout | `powercfg /change standby-timeout-ac/dc` | `pmset -a sleep` | — |
| Default apps | opens `ms-settings:defaultapps` (UserChoice hash blocks direct writes) | `duti -s <bundle> http/https` when installed | direct set otherwise |
| Default printer | — | `lpoptions -d` (CUPS) | Windows: no stock CLI |

None of the Windows/macOS paths has run on a real Windows or Mac
yet: parsers follow the tools' documented output shapes and plans
are exact argv, unit-tested with fixtures/`MockRunner`, but
first-run verification on those OSes is still owed.

## System-plan rows (bound 2026-12-16)

Nineteen formerly stored-only rows now execute a confirmation-gated
backend plan (`Effect::SystemPlan` -> `settings::system_plan_suffix`,
shared by the GUI dialog path and the agent API; agents also need
`apply_system_writes`, otherwise the status says stored). Every row
asks first (`confirmation_for` + `id_requires_confirmation`), and
the status suffix is the executor's honest `Applied`/`StoredOnly`
outcome, never a bare "(stored)" claim in the base status:

| Row | Linux | Windows | macOS |
|---|---|---|---|
| Sleep after | `gsettings` GNOME power plugin (type+timeout, AC+battery) | `powercfg standby-timeout-ac/dc` | `pmset -a sleep` |
| Turn screen off | `gsettings idle-delay`, fallback `xset dpms` | `powercfg monitor-timeout-ac/dc` | `pmset -a displaysleep` |
| Language | `localectl set-locale LANG=<tag>.UTF-8` (bare tags normalized, e.g. `hi` -> `hi-IN`) | `Set-Culture` | `defaults AppleLocale/AppleLanguages` |
| Keyboard layout | `localectl set-x11-keymap` (`uk` -> `gb`) | stored (no stock exact CLI) | stored |
| Night light | `gsettings` GNOME color plugin | stored | stored |
| System sounds | `gsettings` GNOME sound schema | stored | stored |
| Metered connection | `nmcli connection modify <active> connection.metered` (active connection discovered + validated) | stored | stored |
| Battery saver | `powerprofilesctl set power-saver/balanced` | stored | `pmset -a lowpowermode` |
| Bluetooth discoverable | `bluetoothctl discoverable` | stored | `blueutil --discoverable` when installed |
| Two-sided / Color | `lpoptions -o sides=...` / `print-color-mode=...` (allowlisted) | stored | `lpoptions` (CUPS) |
| Lid close action | `gsettings` GNOME power plugin (AC+battery; sleep/lock/hibernate/nothing) | `powercfg` LIDACTION AC+DC + SETACTIVE (lock has no powercfg value: stored) | stored |
| Lock screen after | `gsettings` GNOME screensaver `lock-enabled`+`lock-delay` | stored | `defaults` askForPassword(+Delay) |
| Require password on wake | `gsettings` GNOME screensaver `lock-enabled` | stored | `defaults` askForPassword |
| Location access | `gsettings` `org.gnome.system.location enabled` | stored | stored |
| Reduce motion | `gsettings` `enable-animations` (inverse) | stored | `defaults` universalaccess reduceMotion |
| Large cursor | `gsettings` `cursor-size` 48/24 | stored | stored |
| Sticky keys | `gsettings` a11y keyboard `stickykeys-enable` | stored | stored |
| Screen reader | `gsettings` a11y applications `screen-reader-enabled` | stored | stored |

The Bluetooth radio toggle (`bluetooth.enabled`) also now carries
`Effect::Bluetooth` in the GUI generic-toggle path (it previously
returned `Effect::None` there; only the agent path applied it).

## Known gaps / next integration step

- Display resolution/orientation apply via the direct xrandr path
  (`apply_display_mode`/`dynamic_backend_status`), now gated by
  `display_mode_advertised`: when the monitor advertises a mode
  list, an unadvertised stored resolution stays stored and never
  reaches xrandr (honest in-row suffix); an empty mode list means
  the probe learned nothing and the validated resolution is still
  attempted. Routing the apply through `plan_display_mode`'s
  runner/read-back chain remains future work. Default apps
  write `mimeapps.list` directly (real, per-user); `xdg-mime
  default` is not additionally invoked.
- No UPower D-Bus, BlueZ, or NetworkManager D-Bus client yet;
  reads use sysfs + tool text only.
- Still stored-only (labelled as such in-row): display scale
  (stepper UX + no exact fractional CLI), auto-login, privacy
  microphone/camera/activity toggles, gaming toggles, update
  channel/auto, storage sense/cleanup schedule, Bluetooth
  auto-connect. High contrast/text scale apply inside Crabby.

## Tests

`settings_backends` unit tests use `MockRunner` (exact argv ->
canned output, call recording) and fixture sysfs trees:
parsers for every tool above, fallback order, confirmation
refusal executing nothing, brightness round-trip + floor,
validation refusals (injection-shaped names, unadvertised modes,
non-allowlisted MIME, bad zones), PATH tool detection.
`settings_backends_platform` tests cover the Win/mac parsers
(osascript, networksetup, netsh, pmset, system_profiler, WMI/CIM
shapes), plan argv, the fixed-template guarantee (clamped ints
only), IANA<->Windows zone mapping refusals, and the stored-only
reasons.

## Core pages + ext dispatch (LEAP 3, 2026-12-17)

`settings_core.rs` catalogs the 59 core pages in eleven bundles
(System, Devices, Network, Personalization, Apps, Accounts,
Time & Language, Gaming, Accessibility, Privacy, Update), each
with an honest backend status: Live, Mixed, Stored, Sibling
(devmgr/services/security/firewall/recovery programs), or Locked
(diagnostics/telemetry) — as of 2026-12-19: 1 Live, 44 Mixed,
8 Stored, 5 Sibling, 1 Locked, with an audit invariant that a
Stored page whose module has a host/applet backend fails the
audit. `crabby-shell settings pages` lists them and self-audits
coverage; Settings search surfaces page hits above row hits, and
clicking a sibling page asks for confirmation, then launches the
sibling program.

Extension rows that duplicate a core setting
(`settings_registry::core_dispatch_target`: exact native-id match
against the writable core set, plus spelling aliases) share the
core value and backend: reads overlay the live core value,
confirmed writes apply through the core `apply` + effect suffix
path, and confirmation copy names the shared setting. The 16
Control Panel applet modules with a text form (all except the
report-only Graphics Diagnostic) have file backends
(`settings_applet_backends`): confirmed writes merge into a
guarded per-module state file (`<settings dir>/applets/<module>.txt`,
atomic 0600, symlinked parent/target refused), validated through
the module's own parser, and rows overlay backend state under
overrides. Where a real consumer exists the state also syncs
out: env user scope to `environment.d/50-crabby.conf` (next
login), hidden fonts to a fontconfig reject conf, scheduler
tasks to systemd user timer/service units (written, never
enabled or run from Settings; the enable argv is reported).
Color assignments persist in backend state only — colord is not
driven. Round 2 (`settings_applet_consumers`) wires consumers
for the remaining modules where one can honestly exist offline:
config-editor materializes the non-protected tree to
`crabby/config-tree.txt` with a `load_config_value` reader
(protected subtrees never materialized or served); power-plans
syncs active-plan timeouts to `crabby/power-plan.txt` for an
idle watcher (`effective_timeouts_now`; round 3 adds the
`idle_watcher` model — activity/AC-DC/tick deadlines emitting
DisplayOff/Lock/Sleep/Hibernate requests once per idle period;
round 5 adds `idle_actuators` — per-session argv plans
(xset DPMS on X11, loginctl lock, systemctl suspend/hibernate;
Wayland display-off honestly refused, compositor protocol owed),
batch coalescing with lock-before-suspend fail-closed rules, and
a timeout-bounded command executor seam; round 6 adds
`session_services`, the orchestrator tying idle watcher +
actuators, the family session watcher, and policy-audit
recording of block/lock/sleep/hibernate decisions into one
injected-input tick with next-wake computation; round 7 adds
`session_services_loop` — sysfs power-supply AC probe
(bounded, fail-safe AC), activity seam-file mtime probe,
civil date/hour from epoch + fixed tz offset, wake-capped
runner, and the `crabby-shell session-services` CLI
(--once/--max-ticks/--dry-run, strict args; without
--dry-run idle deadlines run real systemctl/loginctl/xset).
The family date/hour offset can instead come from a TZif
timezone database: `--tz-file PATH` (conflicts with
`--tz-offset-secs`) loads the file once at startup — an
unreadable or invalid file is a usage error, exit 2, never
a silent fixed-offset fallback — and each tick resolves
the offset at its own epoch, so DST transitions in the
loaded data are followed. The database is never re-read
and no system zone is discovered, so a tzdata update or
zone change needs a restart.
Round 8 packages it: `packaging/linux/systemd/
crabby-session-services.service` is a systemd user unit that
defaults to `--dry-run` (plans and audits only) because the
Balanced idle defaults are nonzero and nothing may execute
until a drop-in explicitly removes `--dry-run`; the activity
seam is `%t/crabby-session/activity.seam`, produced by
`crabby-shell session-services --touch-activity
--activity-file <seam>` (guarded touch: symlink/non-regular
refusal, 0600 create). Family child and timezone (fixed
`--tz-offset-secs` or `--tz-file` TZif database) are
drop-in choices. Input-device activity is opt-in via
`--activity-input-dir PATH` (e.g. `/dev/input`): a bounded
scan of `event<digits>` entries' mtime metadata counts as
user activity alongside or instead of the seam file —
input devices are never opened and no input events are
read, and a missing/unreadable directory counts as no
activity; the packaged unit default stays seam-only
`--dry-run`. Family-block enforcement and live proof
(including real `/dev/input` mtimes advancing on actual
keyboard/mouse use, and DST behavior against real system
tzdata) owed),
with lid/button/
processor settings reported not-applied (privileged helper);
explorer-options is read through `explorer_view_defaults`
(toggles + per-folder memory); charmap's copy buffer goes to a
0600 clipboard seam file (system clipboard not driven); policy
is read through `policy_gate`/`agent_access_allowed` (computer
scope wins; round 5 adds `policy_audit`, a guarded bounded
0600 audit log of gate decisions with rotation and corrupt-log
refusal; agent-facade wiring owed); family through
`family_decision` (bedtime/screen-time/category for login/lock;
round 3 adds `family_usage` guarded daily accounting feeding
`family_decision_now`, fail-closed on corrupt state; round 5
adds the `family_session` watcher model — tick accrual at
whole-minute write cadence, warn/block transition events,
corrupt-state accrual retained; round 9 adds the family-gate
seam: `crabby-shell family-gate --child NAME [--publish]`
publishes the `family_decision_now` verdict to a guarded
strict-format `applets/family-gate.txt` (atomic 0600, symlink
refusal), crabby-auth carries the shared bounded parser +
fail-closed stale evaluation, and crabby-login/crabby-lock
consult it via `CRABBY_FAMILY_GATE_FILE`, refusing the model
auth attempt with the family reason before lockout/authenticator
(both remain previews — no secure-lock claim; a real greeter/
session-lock consumer and live-session observation stay owed).
Publishing is no longer manual-only: `session-services
--family-child NAME` auto-publishes the seam whenever the
verdict changes (even under `--dry-run`, which only stops the
idle actuators; `--no-family-gate-publish` opts out), while
`family-gate --publish` remains the one-shot manual path.
The seam is now v2-stamped (`writer-pid` + `updated-epoch-secs`;
v1 still parses as legacy): the loop refreshes an unchanged
verdict at least every 120s, and login/lock judge freshness at
consult time — a clock-skewed (>120s future) or >600s
unrefreshed stamp fails closed even for an `allowed` verdict,
while a young writer-gone snapshot (one-shot publish) stays
usable until it ages out. Pid reuse can mask a dead writer;
the age bound is the backstop.
Round 11 adds a counts-only session-services status seam:
`session-services --status-file PATH` publishes the loop's
state (`starting`/`running`/`finished`), tick, executed,
refusal, failure, family-block, family-gate publish/error,
audit-error, and status-error counts, next-wake delay,
dry-run and family-child-configured flags, and start/update
epoch stamps — no child names, paths, categories, or command
text — on start, after each tick, and on finish, so other
components can tell a live loop from a dead or finished one
without scraping its stdout. Publishing errors are counted
(`status_errors`, also appended to the loop's done line) and
are never fatal to the loop. The reader mode,
`session-services --status --status-file PATH`, loads the
seam and prints one summary line; it conflicts with every
loop flag except `--status-file` and the reader-only
judgements below (strict rc2 args, as does
`--status-file` with `--touch-activity`), and a load/parse
failure exits 1. Seam v2 also stamps the writer pid at
every publish (v1 still parses, unstamped), and the reader
prints `writer-pid`, a `freshness` verdict, and `age-secs`
on its one line: `legacy` (v1, no writer pid, freshness
unknown), `live` (a process with the writer pid exists
under `/proc`), `writer-gone` (starting/running but no
such process — a crashed or killed loop; exits 1),
`finished` (terminal; pid and age are not judged), and
`clock-skew` (the update stamp lies ahead of the reader's
clock beyond a small tolerance, so no age computed from
it means anything; exits 1). The printed age is advisory
unless the reader judges it: `--max-age-secs N`
(reader-only, canonical decimal, `N >= 0`) makes a
starting/running stamped seam older than `N` seconds
`stale-age` and exits 1 (an age exactly `N` is still
live), while without it a merely old seam is judged by
writer liveness alone; finished and legacy seams are
never age- or skew-judged. `--require-stamp`
(reader-only) is the v1 sunset switch: a legacy
unstamped seam exits 1 instead of 0, so callers that must
not accept freshness-unknown seams can close the
migration window, while stamped seams are judged as
usual. Both flags without `--status`, repeated, or with
an invalid `--max-age-secs` value are strict rc2 usage
errors, like the rest of the CLI. Honest limits: `live`
only proves a process with that pid exists — a recycled
pid reads live after the real writer died, and `/proc`
does not cross pid namespaces — and the age/skew
verdicts are only as good as the writer's stamp and the
reader's wall clock (an NTP step or hand-set clock can
manufacture or mask skew). The packaged unit publishes to
`%t/crabby-session/status.txt` under its existing
`RuntimeDirectory=crabby-session`, still defaulting to
`--dry-run`. A live UI consumer of the seam and live-session
proof (a real systemd user session publishing and being
read back) stay owed; troubleshooting runs observe-only host
probes and writes a probe report. Remote, speech, phone/modem,
storage spaces, and optimize stay state-only and say so in the
apply status; round 4 adds guarded planning/probe models for
them (`settings_applet_plans`: storage-pool plan with
resiliency capacity math and system/boot/erasure refusals,
optimize trim/defrag eligibility by media+filesystem, color
ICC assignment plan with colord-style device ids, colord not
driven; `settings_applet_probes`: remote host plan + strict
peer-IP session decision, bounded modem inventory parser +
dial plan, bounded voice inventory parser + calibration
plan). Planning/parsing only — nothing is executed, enabled,
dialed, or spoken; live-session proof stays owed. Overrides the model parser rejects stay stored-only and
the apply status counts them. All other extension rows remain
stored preferences and say so. The agent
facade reaches ext rows through the existing
`settings.get/plan_set/set/reset` verbs (no new verbs): every ext
write needs host confirmation, sensitive ext ids are classified
by id shape, and dispatched writes refuse when system writes are
disabled for the agent.

## Network next-depth (`settings_network_backend.rs`)

On top of the in-model Network executor
(`apply_agent_action_with`), a plan-based layer covers what it
deliberately refuses: transient-passphrase Wi-Fi connect and
secured hotspot (password exists only in one argv, redacted in
plan summary/Debug, never stored/audited), single-family IP mode
and metered marking on a named connection profile with read-back
(whole-profile plans would reset the other family), read-only
firewall status probe (ufw/firewalld; enforcement still refuses
at the privilege boundary), and connection-profile/property plus
resolvectl/gsettings readout parsers. Registry: Wi-Fi scan and
VPN-check are backend buttons; IP-mode/metered/hotspot writes
apply through this layer after storing. `scan_wifi_networks()`
now runs the real scan (explicit error, never a fake empty list,
when no tool answers) and nmcli SIGNAL percent is carried
natively on `WifiNetwork`. Fixture/MockRunner evidence only;
live NetworkManager proof stays owed (no nmcli/iw on this VM).

## Host-executor GUI wiring (shell-next9, 2026-12-18)

The shell-next8 executors are wired into the Settings GUI
through `settings_registry::host_apply_outcome`, the single
entry point shared by three callers so they cannot drift:

- **Extension writes**: every confirmed write on the Input,
  Accessibility, Time & Language, Multitasking, Privacy,
  Search, Storage, and Apps pages stores its override, then
  reconstructs the surface model from all persisted overrides
  (text-form modules by config-key overlay; native-row modules
  by replaying toggles/choices/steppers through the module's
  own `apply`; accessibility/apps by field mapping) with core
  Settings values overlaid where the core page owns the same
  preference, and runs the executor. The status line carries
  the executor's Applied/Partial/Refused/Unavailable message
  with per-leg reasons.
- **Apply buttons**: each host page prepends a localized
  (en/es/fr/de/pt) "Apply to host now" button so surfaces with
  read-only rows are still operable. Storage adds a
  danger-gated "Clean up now" (measured trash/thumbnail
  counts). Apps adds apply-defaults / apply-startup buttons
  and a Flatpak uninstall picker (filesystem discovery, no
  spawn while rendering; danger confirmation; system apps
  protected; data kept). Apps picker/agent writes alone do
  not touch the host.
- **Core rows**: Privacy microphone/camera/activity, Storage
  sense/cleanup schedule, Accessibility high contrast, and
  Time format/date/first-day return `Effect::HostSurface`;
  GUI and AgentApi append `core_host_suffix`. All are
  confirmation-gated. Text scale stays Crabby-live per step;
  host text scale applies via the Accessibility apply button.
- **Batch apply**: profile/bundle config changes gain one
  confirmation-gated step per changed host surface
  (`host.<module>`), with a new `StepOutcome::Partial` so a
  half-applied surface is never upgraded to applied.
- **Agent gate**: with system writes disabled, agent writes
  to host-surface extension rows refuse before storing.

Also fixed: override collection walked `Config::keys()`
(top-level only) and silently found nothing for nested
`ext.*` overrides; `flatten_config_strings` walks the table
tree (applet backend sync had the same bug).

Evidence is MockRunner/fixture only. Real GNOME read-back,
Windows HKCU/ConsentStore, macOS defaults, flatpak uninstall,
and winget proof on real hosts stay owed.
## Host executors round 2 (remaining Settings surfaces)

Round 1 gave input/accessibility/time/multitasking/privacy/search/
storage/apps a shared `HostApply` executor. Round 2 does the same
for the remaining surfaces, each as `apply_*_host_with` in its own
module, insertions only, no double-applying legs that already had
executors (theme/wallpaper, volume/enhancements, display mode/
scale/brightness/night-light, game-mode profile/FPS/capture,
per-device effects, sign-in probe/profile picture, update check/
restore point): Notifications (GNOME banners/lock/sound + relocatable
per-app schema, Windows PushNotifications/per-app values, macOS
refused - binary prefs plist), Power (GNOME power/session/screensaver,
Windows `powercfg /change`, macOS screensaver defaults; charge limit/
wake timers/app policy refused), Personalization extras (effects/
Start/taskbar/lock/color-filter), Sound remainder (system sounds/
visual bell/mic consent), Display extras (xrandr orientation/
arrangement, mutter fractional scaling, sleep/lock; HDR/VRR/ICC
refused), Devices (bluetoothctl/rfkill, GNOME media-handling, CUPS
default printer), Gaming remainder (Windows Game Mode/DVR registry),
Accounts (wake sign-in only; auto-login/sync/PIN refused), System &
Update (GNOME Software, Windows clipboard history; channel/restart/
remote refused), Explorer Options (Explorer Advanced / Nautilus+GTK /
Finder defaults), Environment (user scope only: systemctl --user
set-environment / HKCU Environment / launchctl setenv; system scope
refused), Speech (GNOME screen reader / macOS VoiceOver; dictation/
profiles refused). The `HostApply` allowlist gained powercfg, wpctl,
pactl, powerprofilesctl, bluetoothctl, rfkill, xrandr, lpoptions and
launchctl, each runtime-restricted to its unprivileged settings verbs
before spawn. GNOME legs read back and verify; Windows/macOS legs
trust tool exit code per precedent; legs with no honest stock command
are refused by name in a Partial/Refused outcome. MockRunner/fixture
evidence only; no real Windows/Mac/GNOME run yet.

## Round-2 registry wiring (all twenty host surfaces)

All twenty host surfaces apply on confirmed write. Seventeen
go through the single `settings_registry::host_apply_outcome`
entry point: the original eight plus the nine round-2
non-applet pages (notifications, power, devices, gaming,
accounts, personalization, sound, display, system & update),
whose reconstruction from persisted overrides (with core
Settings overlays where the core page owns the preference:
power plan/timeouts, bluetooth/default printer, game
mode/capture, auto-login/wake sign-in, taskbar clock,
volume/mute/system sounds, update channel) lives in
`settings_applet_backends::non_applet_host_outcome` and is
fail-closed — a corrupt override refuses by name and no host
command runs. Explorer options, speech and
advanced/environment are applet-backend pages: the write
syncs backend state first, then
`settings_applet_backends::applet_host_outcome` runs the
executor against that state (the environment variable set
lives there; the Advanced page rows carry only editor
toggles), and the status line reports both outcomes. The
status line carries the Applied/Partial/Refused/Unavailable
outcome with per-leg reasons. Registry host pages carry the
localized "Apply to host now" button. Rows that already had
a backend leg (game mode, sound mono/spatial/EQ/mic
enhancements, power profile, bluetooth discoverable) keep
that leg; batch profile/bundle apply gains one
confirmation-gated `host.<module>` step per changed host
surface (extension keys and the mapped core keys), and a key
with a precise core plan does not also trigger the
whole-page executor. Journal undo/redo restores the stored
override, resyncs applet backend state where one exists,
and re-runs the page executor. MockRunner/fixture evidence
only; real-host proof stays owed.

## Shell-next10 addendum (2026-12-18)

- **Winget uninstall discovery**: the Apps picker discovery is
  now one shared entry point
  (`settings_apps::discover_uninstallable_apps`) used by both
  the row and the confirmed executor: Flatpak roots on Linux,
  `%LOCALAPPDATA%\Microsoft\WinGet\Packages\<Id>_Microsoft.Winget.Source_<hash>`
  directory names on Windows (filesystem only, no spawn while
  rendering; only dotted allowlisted ids parse), honestly
  empty on macOS. Protected Windows packages (Microsoft.Windows*,
  VCLibs, UI.Xaml, .NET, Edge, Store, WinGet/AppInstaller,
  PowerShell, Terminal, WebView2) list as system and refuse in
  the executor even if crafted as non-system. Uninstall argv is
  unchanged: `winget uninstall --id <id> --exact
  --accept-source-agreements`, danger-confirmation gated, data
  kept, never elevated.
- **Stepper specs**: registry stepper writes, stored-override
  overlay, and host-apply replay share one spec table
  (`settings_registry::stepper_spec`, sourced from the native
  multitasking/time-language `apply` functions). Non-percent
  steppers (ms/px/min/days//s) write and replay in native
  units; percent ranges outside 0..=100 clamp natively.
