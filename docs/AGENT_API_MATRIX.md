# Crabby Agent API Coverage Matrix

Snapshot: branch `feat/agent-types` on main `15dc75b` (supersedes the
2026-12-15 `49ff30b` snapshot: 34 crates, 12 facades, no bus/MCP),
integrated on `integrate/agent-all` with audit persistence,
host confirmation tokens, and the TTEV/P1/shell facade wiring:
**291 registry actions** (see final update below). Per-crate
rows/test counts are the agent-types snapshot unless noted.
Method: crate inventory + per-crate grep for agent facades,
permissions, audit, undo, MCP, shared-types use, and `#[test]` counts
(1,709 by grep across the tree; CI is the authority).

Legend: ● agent-exposed · ◐ partial · — none · n/a engine crate.
"Shared" = uses `crabby-agent-types` (see
`docs/AGENT_SECURITY_MODEL.md`).

## Summary counts

| Measure | Count |
| --- | --- |
| Crate directories | 45 (44 workspace + 1 excluded `tls-rustls` prototype) |
| Crates with a semantic agent facade | **34** (27 with `src/agent.rs` incl. `core` + 7 lib-embedded: devmgr, diskmgr, eventviewer, firewall, recovery, security, services) |
| …with explicit permissions + audit | 34 / 34 (deny-by-default or read-only default; audit incl. refusals) |
| …on shared `crabby-agent-types` | **4** (`core`, calculator, notes, devmgr) — rest still local redefinitions, migration recipe in the security model |
| Agent bus | ● `crabby-agent`: registry (339 actions; see overnight2-6 update below), deny-by-default grants, host-owned sessions + single-use confirmation tokens, plans, persistent hash-chained audit, undo ids |
| MCP | ● stdio JSON-RPC (`crabby-agent-mcp`) + authenticated local IPC; no network listener |
| Apps registered on the bus | **33 adapters** (files/core, calculator, clock, clipboard, paint, terminal, task-manager, text-editor, image-viewer, browser, mail, calendar, notes, media, pdf, archive, backup, store, shell, settings, devmgr, diskmgr, eventviewer, services, firewall, security, recovery, notifications, search, quicksettings, launcher, widgets, wm) — lock/login deliberately NOT registered (no unlock/login verb) |
| Real agent undo verb | `core` undo+redo, devmgr `undo_last`, bus `bus.undo` for registered mutations |
| Undo as `undo_note` text only | most app facades (archive, backup, browser, calculator, calendar, clipboard, clock, image-viewer, launcher, mail, media, notes, notifications, paint, pdf, services, shell, store, task-manager, terminal, widgets, wm, …) |
| No undo story | diskmgr, eventviewer, firewall, lock, login, recovery, security (several by design: destructive/plan-only) |
| Session quota/expiry | `core` only (100k requests / 10k mutations default, optional expiry) |

## Matrix

| Crate | Facade | Shared | Undo | Tests |
| --- | --- | --- | --- | --- |
| `app` (CrabbyFiles GUI) | ◐ via `core`; GUI has no agent host wiring | — | ◐ GUI ops | 86 |
| `core` (file engine) | ● typed `AgentRequest` ×11 + `plan()`; roots incl. `Deny` carve-outs, sensitive-name denial, Windows-unsafe name rejection, quota/expiry | ● | ● undo+redo | 244 |
| `crabby-agent` (bus) | ● registry + MCP stdio + IPC, 339 actions, host-token gate on both transports | — | ● undo ids | bus/host/ttev/p1/shell suites |
| `crabby-agent-types` | n/a shared vocabulary crate (zero deps) | ● | n/a | 5 |
| `crabby-archive` | ● `src/agent.rs` | — | ◐ note | 15 |
| `crabby-backup` | ● `src/agent.rs` (17 bus verbs incl. health/compare/gc_plan/retention_plan) | — | ◐ note | 15 |
| `crabby-browser` | ● `src/agent.rs` | — | ◐ note | 52 |
| `crabby-calculator` | ● evaluate/convert/clear_history/set_memory | ● | ◐ note | 19 |
| `crabby-calendar` | ● `src/agent.rs` | — | ◐ note | 28 |
| `crabby-clipboard` | ● incl. separate sensitive-read grant | — | ◐ note | 8 |
| `crabby-clock` | ● alarms/timers | — | ◐ note | 10 |
| `crabby-devmgr` | ● Enable/Disable/Uninstall/UpdateDriver/Rescan, Operator/Admin | ● `Permission` alias + audit projection | ● `undo_last` | 17 |
| `crabby-diskmgr` | ● plan/execute, destructive gated/disabled | — | — by design | 14 |
| `crabby-eventviewer` | ● list/load/query/export/clear | — | — | 18 |
| `crabby-firewall` | ● plan-only session | — | — | 17 |
| `crabby-image-viewer` | ● `src/agent.rs` | — | ◐ note | 20 |
| `crabby-launcher` | ● `src/agent.rs` | — | ◐ note | 16 |
| `crabby-lock` | ● `src/agent.rs` | — | — | 13 |
| `crabby-login` | ● `src/agent.rs` | — | — | 14 |
| `crabby-mail` | ● `src/agent.rs` | — | ◐ note | 36 |
| `crabby-media` | ● `src/agent.rs` | — | ◐ note | 39 |
| `crabby-notes` | ● bodies behind `can_read_sensitive`, audited | ● | ◐ note | 29 |
| `crabby-notifications` | ● `src/agent.rs` | — | ◐ note | 33 |
| `crabby-paint` | ● info/pick/export/clear/filter | — | ◐ note (canvas history real, no agent verb) | 7 |
| `crabby-pdf` | ● `src/agent.rs` | — | ◐ note | 30 |
| `crabby-quicksettings` | ● `src/agent.rs` | — | ◐ | 20 |
| `crabby-recovery` | ● string dispatch, destructive denied | — | — | 16 |
| `crabby-search` | ● `src/agent.rs` | — | ◐ | 14 |
| `crabby-security` | ◐ scope catalog + policy evaluate + hash-chained audit; still no dispatch/execute | — | — | 23 |
| `crabby-services` | ● list/get/actions/request + confirmation gate | — | ◐ note | 16 |
| `crabby-shell` | ● `src/agent.rs` (+ settings-internal permission models) | — | ◐ | 349 |
| `crabby-store` | ● `src/agent.rs` | — | ◐ note | 23 |
| `crabby-suite-ui` | n/a shared UI | — | n/a | 8 |
| `crabby-task-manager` | ● `src/agent.rs` | — | ◐ note | 14 |
| `crabby-terminal` | ● `src/agent.rs` | — | ◐ note | 15 |
| `crabby-text-editor` | ● `src/agent.rs` | — | ◐ editor history, no agent verb | 21 |
| `crabby-widgets` | ● `src/agent.rs` | — | ◐ note | 24 |
| `crabby-wm` | ● `src/agent.rs` | — | ◐ note | 19 |
| `foundation` / `platform` / `render` / `text` / `ui` | n/a engine (ui hosts the WASM plugin capability system) | — | n/a | 85/88/73/32/77 |
| `shell-dll` | n/a Explorer thumbnail COM | — | n/a | 4 |
| `tls-rustls` (excluded) | n/a rustls prototype | — | n/a | 1 |

## Shape status

The five historical shapes (typed core; `AgentApi`+permissions+
`actions()`; manager `Permission`+plan/execute; session/dispatch
variants; catalog-only security) still exist, but the vocabulary is
now defined once in `crabby-agent-types` and 4 representative
facades (core files, devmgr system tool, notes, calculator) are
migrated. Registration is done (291 actions, lock/login
excluded by design); the remaining gap is migrating the
remaining local type redefinitions (recipe in
`docs/AGENT_SECURITY_MODEL.md`) and hosting the bus inside the
running suite apps with live state instead of demo/empty state.

## Recommended order

1. Host the bus in the running suite apps (live state, GUI
   approver for confirmation tokens); never expose
   caller-asserted `confirmed` on a transport.
2. Migrate remaining facades to `crabby-agent-types` in batches
   (clipboard/clock/paint first — bus-registered, same shape as
   calculator).
3. Give security a dispatch function; add session quota/expiry to
   non-file facades; bind plugin grants to code hash + re-prompt.
4. Real undo verbs where an inverse exists (services start↔stop,
   clock add↔delete, clipboard delete→restore, paint/text-editor).

## Update: high-risk facades wired into the unified registry

Terminal, Task Manager, Text Editor, and Image Viewer facades
(now in main) are registered in `crabby-agent`
(`src/ttev.rs`), bringing the unified registry/MCP tool list
from 35 to **95 actions** (terminal 12 + task_manager 12 +
text_editor 19 + image_viewer 17, unavailable verbs included
and listed `available: false`, never grantable). Sensitive
reads are excluded from `readonly` and need separate host
capability flags (all default off); destructive verbs are
host-confirmation-only (host-approved single-use tokens;
client `_confirmed` never approves them); audit detail for those actions carries outcome codes
only. See `docs/AGENT_BUS.md`.

## Update: full integration (`integrate/agent-all`)

All six agent branches merged in order (agent-types,
audit-persistence, mcp-host-tokens, mcp-facades-ttev,
mcp-facades-p1, mcp-facades-shell): **291 actions** = base 32
+ terminal/task-manager/editor/viewer 60 + P1 apps 98 (incl. 3 notifications focus-schedule) +
shell/settings/system-tools/shell-adjacent 99 + bus meta 3.
`register_suite` takes one `SuiteHostOptions` struct.
Unavailable verbs are listed `available: false` and never
grantable in every family; sensitive reads are excluded from
`readonly` and audit-redacted; both transports (MCP stdio,
IPC) go through the host gate (host-owned sessions,
single-use plan-bound confirmation tokens, agent authority
fields stripped); audit is persistent/hash-chained by default
on the MCP host and fails closed. No `lock.*`/`login.*`
action exists and the agent crate does not depend on the
lock/login crates.

## Update: GUI approval window, live hosting, undo tokens

`crabby-agent-host` (new crate) is the GUI approval window:
one shared host, MCP stdio on a side thread, confirmation
requests deferred to a native Light/Dark/Glass window with
exact plan/arguments (sanitized, truncation labelled) and
deliberate Approve/Deny. `--live` / `--live-dir` host the
real suite stores (clock, clipboard, browser profile, mail,
calendar, notes, settings merge-save) with persistence after
every mutation and undo; corrupt stores refuse startup;
session-only apps are labelled at startup. `bus.undo` tokens
now cover the suite facades wherever an exact inverse or
bounded snapshot exists (see AGENT_BUS.md for the list and
the honest exclusions); tokens capture previous values and
refuse when state has moved on. Remaining: hosting inside
the running suite apps' in-memory state, shared-types
migration batches, security dispatch.

## Update: overnight2-6 staging (2026-12-16)

Auth/login/lock status facades joined the registry
(`crates/crabby-agent/src/auth_status.rs`): **311 actions**
(269 available, 42 unavailable) per `crabby-agent facade-audit`
— auth 5, login 6, lock 7, plus `bus.session` session
capability introspection, on top of the 291 above. Status reads
are honestly `not_available` without a wired provider;
credential/unlock/sign-in verbs are listed unavailable, never
grantable (not even by `*`), host-confirmation-only in audit
classification, and deny-by-default is unchanged. The
agent-policy audit (`src/policy.rs`, `src/audit_export.rs`)
adds policy evaluation and redacted audit export over the same
registry. Historical 291 figures above describe the earlier
snapshot.

## Update: morning5 live facades (2026-12-16)

Seven formerly unavailable verbs are wired to real facade
state: **311 actions (276 available, 35 unavailable)** per
`crabby-agent facade-audit`. `terminal.read_scrollback`
(bounded paging, sensitive, output capability),
`task_manager.suspend_process` (SIGSTOP, exact pid+name,
kill capability, host-confirmation-only, undo = SIGCONT),
`text_editor.format_document` (conservative whitespace
formatter, one undoable edit), `text_editor.rename_file` and
`image_viewer.rename_image` (basename-only within the file's
directory, write-root confined, never overwrites,
host-confirmation-only, undo renames back),
`calendar.import_ics` (additive bounded in-band import,
duplicates skipped, undo deletes imported events), and
`notes.export_notes` (bounded in-band sensitive export,
notes-body opt-in, no files written). Remaining unavailable
verbs are deliberate boundaries (credential/unlock/sign-in,
permanent delete, shell strings/keystroke injection,
kill-by-name/all, settings/privacy changes, downloads/sync/
send with no transport, pixels/memory reads) or lack
machinery (priority, wallpaper, clipboard copy, image edit).

## Update: morning6 live facades round 2 (2026-12-16)

Four more formerly unavailable verbs are wired to real facade
state: **311 actions (280 available, 31 unavailable)** per
`crabby-agent facade-audit`. `task_manager.set_priority`
(nice value via `renice`, exact pid+name, kill capability,
host-confirmation-only, undo restores the previous nice where
readable), `image_viewer.edit_image` (non-destructive
`.crabbyedit` sidecar patch, original never modified,
write-root confined, host-confirmation-only, undo restores
the previous sidecar and refuses if it changed since),
`image_viewer.copy_to_clipboard` (image path text into the
clipboard history shared with the clipboard adapter,
host-confirmation-only, undo deletes the entry; listed
unavailable when the host wires no shared clipboard), and
`calendar.send_invitation` (prepares the iTIP
`METHOD:REQUEST` invitation ICS in-band with `sent: false` —
no transport or organizer identity, details opt-in, always
confirms, sensitive). Remaining unavailable verbs are
deliberate boundaries (credential/unlock/sign-in, permanent
delete, shell strings/keystroke injection, kill-by-name/all,
start-process in task manager, settings/privacy changes,
downloads/sync/send with no transport, pixels/memory reads)
or lack machinery (wallpaper presets only, terminal/editor
settings not held by their facades).

## Update: round 10 notes revision verbs (2026-12-17)

Seven notes revision-history verbs joined the bus
(`list_revisions`, `read_revision`, `diff_revision`,
`snapshot_revision`, `restore_revision`,
`restore_revision_as_new_note`, `set_revision_pinned`):
**339 actions**. Body-bearing reads are sensitive-
classified and facade-gated/audited; pin and
restore-as-new carry bus undo tokens.

## Update: calendar JSCalendar verbs (2026-12-18)

`calendar.import_jscalendar` (additive bounded RFC 8984
import, duplicates skipped, conversion losses returned as
warnings, undo deletes imported events, always confirms)
and `calendar.export_jscalendar` (per-calendar JSCalendar
Group export, details grant, audited) joined the bus
(Mail/Calendar Leap-22).

## Update: mail PGP + quota verbs (2026-12-18)

The four remaining Mail facade verbs joined the bus
(Mail/Calendar Leap-23): `mail.pgp_key_summaries` (read;
key metadata only, sensitive because summaries name user
ids), `mail.pgp_assess_message` (body grant + audited;
recovered text only under the grant, no passphrase
accepted), `mail.pgp_import_key` (control, always
confirms, sensitive so key material never reaches the
audit detail; undo removes exactly the newly added keys,
merged updates are named un-undoable), and
`mail.mailbox_quota` (read, audited; empty means unknown,
never assumed ok). P1 registry catalog pin 290 -> 294.
Mail and Calendar facades are now registered exactly
once in full; the registry set-equality test still names
the backup (9) and store (8) facade verbs owned by other
lanes.

## Update: mail JMAP vacation + pending edits (2026-12-18)

Three Mail facade verbs joined the bus (Mail/Calendar
Leap-24): `mail.vacation_response` (read, audited,
sensitive because the reply subject/body are personal
content; unknown is reported as unknown, never as
disabled), `mail.queue_vacation_response` (control,
always confirms, sensitive so the queued body never
reaches the audit detail; queues only and never claims
the server applied it; undo restores the previous queued
update or cancels the queue), and
`mail.pending_jmap_edits` (read, audited, sensitive;
queued flag/move/destroy edits with attempts and last
error). `mail.mailbox_quota` now also reflects JMAP
RFC 9425 quotas fetched by sync. P1 registry catalog pin
294 -> 297 (measured: +3 Mail verbs). Mail and Calendar
facades remain registered exactly once in full; the
registry set-equality test still names only the backup
(9) and store (8) facade verbs owned by other lanes.

## Update: mail autodiscovery + calendar sharing/free-busy (2026-12-19)

Six facade verbs joined the bus (Mail/Calendar Leap-25):
`mail.autodiscovery_plan` (read, audited, sensitive;
stateless HTTPS/domain-pinned candidate plan, SRV names
listed; live SRV lookup is GUI-only), `mail.parse_discovery_document`
(read, audited, sensitive; supplied autoconfig/Autodiscover
document parsed with bounded entity-safe XML, redirects
named not followed), `calendar.list_shares` (details
grant, audited, sensitive), `calendar.grant_share` and
`calendar.revoke_share` (control, always confirm, sensitive, Owner
refused locally, undo restores the previous/revoked local
grant; no server ACL claimed), and
`calendar.export_freebusy` (read, audited, sensitive;
VFREEBUSY busy spans only). P1 registry catalog pin
297 -> 303 (measured: +2 Mail, +4 Calendar). Mail and
Calendar facades remain registered exactly once in full;
the registry set-equality test still names only other
lanes' unwired verbs.

## Update: mail contacts/delivery + calendar tasks/journal/presence (2026-12-19)

Nineteen facade verbs joined the bus (Mail/Calendar
Leap-26): `mail.search_contacts`, `mail.add_contact`,
`mail.update_contact`, `mail.delete_contact` (control,
delete always confirms, sensitive, vCard-snapshot undo),
`mail.delivery_reports` and `mail.arc_assessment` (read,
audited, sensitive; nothing resent, ARC structural only),
`mail.carddav_status` (read, audited, sensitive; status
only, no password/transport), `calendar.list_tasks`
(read, audited, sensitive; descriptions details-gated),
`calendar.add_task`, `calendar.complete_task`,
`calendar.delete_task`, `calendar.add_journal_entry`,
`calendar.publish_journal_entry`,
`calendar.delete_journal_entry` (control, deletes always
confirm, sensitive, ICS-snapshot undo), and
`calendar.presence_set_location`,
`calendar.presence_add_ooo`, `calendar.presence_remove_ooo`,
`calendar.presence_add_focus`,
`calendar.presence_remove_focus` (control, removes always
confirm, sensitive; OOO is planning only). P1 registry
catalog pin 303 -> 322 (measured: +7 Mail, +12 Calendar).

## Update: ARC verify + presence publishing (2026-12-19)

Three facade verbs joined the bus (Mail/Calendar
Leap-27): `mail.arc_verify` (read, audited, sensitive;
cryptographic ARC over caller-supplied raw bytes, TXT
records caller-supplied or DNS only on explicit
`fetch_dns`, audit carries verdict/counts only),
`calendar.presence_publish_preview` (read, audited,
sensitive; redacted preview/refusals for a named
audience) and `calendar.presence_publish_export`
(control, always confirms, sensitive; returns the gated
ICS payload, nothing sent). P1 registry catalog pin
322 -> 325 (measured: +1 Mail, +2 Calendar).

## Update: TNEF/DKIM/S-MIME + CalDAV scheduling/WebCal (2026-12-19)

Nine facade verbs joined the bus (Mail/Calendar
Leap-28): `mail.dkim_verify`, `mail.tnef_inspect`,
`mail.smime_assess` (reads, audited, sensitive; caller-
supplied bytes, DNS only on explicit `fetch_dns`, audit
carries verdict/counts only, pass is not trust, S/MIME
chain not validated and encrypted data never decrypted),
`calendar.schedule_discovery_parse`,
`calendar.schedule_response_parse`,
`calendar.freebusy_query_plan`,
`calendar.webcal_subscriptions` (reads, audited,
sensitive; nothing contacted or sent), and
`calendar.add_webcal_subscription`,
`calendar.remove_webcal_subscription` (control, always
confirm, sensitive; feed fetching stays in the GUI).
P1 registry catalog pin 325 -> 334 (measured: +3 Mail,
+6 Calendar).

## Update: ManageSieve/threading/duplicates + VTIMEZONE/conflicts/import (2026-12-19)

Eight facade verbs joined the bus (Mail/Calendar
Leap-29): `mail.managesieve_plan`, `mail.managesieve_parse`
(reads, audited, sensitive; capability text in, auth plan /
parsed inventory out, credentials never accepted, stored
or logged, nothing contacted), `mail.thread_grouping`,
`mail.duplicate_assess` (reads, audited, sensitive;
counts/rollups only, duplicate assessment never deletes),
`calendar.timezone_convert`, `calendar.vtimezone_generate`
(readonly; no personal data), and
`calendar.conflict_assess`, `calendar.import_classify`
(reads, audited, sensitive; assess/plan only, applying a
suggestion or an import choice stays in the GUI).
P1 registry catalog pin 334 -> 342 (measured: +4 Mail,
+4 Calendar). Set equality still fails only on other
lanes' unwired backup/store verbs; mail and calendar
catalogs are fully registered.

## Update: list/Autocrypt/compose-crypto + polls/templates/scope (2026-12-19)

Nine facade verbs joined the bus (Mail/Calendar
Leap-30): `mail.mailing_list_assess`,
`mail.autocrypt_assess`, `mail.compose_crypto_plan`
(reads, audited, sensitive; assess/plan only, nothing
fetched, followed, posted, signed, encrypted, or sent;
S/MIME compose plan-only), `calendar.poll_list`,
`calendar.poll_assess`, `calendar.template_list`,
`calendar.template_apply_plan`,
`calendar.occurrence_scope_plan` (reads, audited,
sensitive; assess/plan only, scope apply not exposed),
and `calendar.poll_finalize` (control, sensitive,
always confirm via the destructive bus class; creates
the event, sends no invitation).
P1 registry catalog pin 342 -> 351 (measured from the
actual registry set in the `p1_registry` set-equality
failure output: actual 351, expected 368; +3 Mail,
+6 Calendar; the 17 missing are other lanes' unwired
backup x9 / store x8 verbs, no mail/calendar verbs
missing and no extras; the pin assert sits after set
equality and is not reached until those lanes wire
their verbs).

## Update: S/MIME certs/templates/reminders + categories/work-hours/agenda (2026-12-19)

Sixteen facade verbs joined the bus (Mail/Calendar
Leap-31): `mail.smime_cert_list`, `mail.smime_cert_assess`,
`mail.template_list`, `mail.template_render_plan`,
`mail.reminder_assess`, `mail.snooze_plan` (reads, audited,
sensitive; assess/plan only, certificate output never
includes DER or key material, private keys are refused at
import and never stored), `mail.smime_cert_import`,
`mail.smime_cert_remove`, `mail.snooze_apply` (control,
sensitive, always confirm via the destructive bus class),
and `calendar.category_list`,
`calendar.working_hours_assess`, `calendar.ooo_plan`,
`calendar.travel_assess`, `calendar.agenda_assess`,
`calendar.agenda_export_plan`, `calendar.birthday_plan`
(reads, audited, sensitive; assess/plan only, birthday
plan runs on a cloned store and creates nothing, OOO
declines/auto-replies are never sent by Calendar).
P1 registry catalog pin 351 -> 367 (measured from the
actual registry set in the `p1_registry` set-equality
failure output: actual 367, expected 384; +9 Mail,
+7 Calendar; the 17 missing are other lanes' unwired
backup x9 / store x8 verbs, no mail/calendar verbs
missing and no extras; the pin assert sits after set
equality and is not reached until those lanes wire
their verbs).

## Update: contacts/import/smart/diagnostics + resources/sharing/year (2026-12-19)

Seventeen facade verbs joined the bus (Mail/Calendar
Leap-32): `mail.contact_group_list`,
`mail.contact_merge_plan`, `mail.mailbox_import_plan`,
`mail.mailbox_export_plan`, `mail.smart_folder_list`,
`mail.smart_folder_assess`, `mail.account_diagnostics`
(reads, audited, sensitive; assess/plan only, diagnostics
redacted, export is a manifest and no agent verb writes
files), `mail.contact_merge_apply`,
`mail.mailbox_import_apply` (control, sensitive, always
confirm via the destructive bus class; merge never
auto-merges, import dedupes by Message-ID), and
`calendar.resource_list`, `calendar.resource_assess`,
`calendar.resource_book_plan`, `calendar.sharing_assess`,
`calendar.sharing_plan`, `calendar.year_heatmap_assess`
(reads, audited, sensitive; assess/plan only, booking
requests and sharing invites are local plans/records,
nothing sent, no server ACL), `calendar.resource_book_apply`,
`calendar.sharing_apply` (control, sensitive, always
confirm via the destructive bus class).
P1 registry catalog pin 367 -> 384 (measured from the
actual registry set in the `p1_registry` set-equality
failure output: actual 384, expected 401; +9 Mail,
+8 Calendar; the 17 missing are other lanes' unwired
backup x9 / store x8 verbs, no mail/calendar verbs
missing and no extras; the pin assert sits after set
equality and is not reached until those lanes wire
their verbs).

## Update: query/retention/source/identities + picker/attachments/planner/travel/escalation (2026-12-19)

Eighteen facade verbs joined the bus (Mail/Calendar
Leap-33): `mail.smart_query_validate`,
`mail.retention_policy_list`, `mail.retention_dry_run`,
`mail.message_source_inspect`, `mail.print_preview_plan`,
`mail.identity_list` (reads, audited, sensitive;
assess/plan only, source output is the redacted copy,
print is a plan and no agent verb writes files),
`mail.retention_apply`, `mail.identity_upsert` (control,
sensitive, always confirm via the destructive bus class;
retention moves to Archive/Trash only with legal hold
exempt, identities store no private keys), and
`calendar.booking_picker_plan`,
`calendar.event_attachment_list`,
`calendar.event_search_filter`, `calendar.planner_move_plan`,
`calendar.travel_dual_zone`,
`calendar.reminder_escalation_list` (reads, audited,
sensitive; assess/plan only, attachment scan state honest
unknown), `calendar.invitee_create` (Owner refused, local
record only), `calendar.event_attachment_add` (reference
only, no file read/write), `calendar.planner_move_apply`
(conflicts refuse unless forced),
`calendar.reminder_escalation_apply` (control, sensitive,
always confirm via the destructive bus class).
P1 registry catalog pin 384 -> 402 (measured from the
actual registry set in the `p1_registry` set-equality
failure output: actual 402, expected 419; +8 Mail,
+10 Calendar; the 17 missing are other lanes' unwired
backup x9 / store x8 verbs, no mail/calendar verbs
missing and no extras; the pin assert sits after set
equality and is not reached until those lanes wire
their verbs).


## Update: focus/waiting/attachment/forecast + load/focus/RSVP/series + notes health (2026-12-19)

Sixteen facade verbs joined the bus (Mail/Calendar/Notes
Leap-34): `mail.focus_queue`, `mail.waiting_on_list`,
`mail.attachment_audit`, `mail.folder_forecast`,
`calendar.meeting_load`, `calendar.focus_blocks`,
`calendar.rsvp_tracker`, `calendar.conflict_alternatives`,
`calendar.series_health`, `notes.note_health`,
`notes.tag_taxonomy`, `notes.hub_notes`,
`notes.checklist_rollup` (reads, audited, sensitive;
assess/plan only, nudge/alternatives are text/suggestions,
attachment files never opened), `mail.focus_batch_apply`
(archive/flag/snooze/mark-read, never delete),
`calendar.focus_block_apply` (slot re-checked free),
`notes.tag_merge_apply` (live notes only) (control,
sensitive, always confirm via the destructive bus class).
P1 registry catalog pin 402 -> 418 (+5 Mail, +6 Calendar,
+5 Notes; the 17 missing backup/store verbs from other
lanes are unchanged, pin assert sits after set equality).
