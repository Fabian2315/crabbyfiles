# Crabby Mail

Local-first mail client for the Crabby suite, built on the Crabby UI
engine (own platform/render/text/theme crates, pure Rust, no
frameworks, no webview, no new dependencies). Windows-familiar
three-pane layout with the Crabby navy / crab-orange / paper
identity, Light / Dark / Glass themes (glass on chrome only;
reading pane and compose dialog stay opaque), drawn vector icons
(no emojis).

## Run

```sh
cargo run --manifest-path crates/crabby-mail/Cargo.toml
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --theme glass
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --view compose
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --view account
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --view accounts
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --view invite
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --view attachment
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --render out.png
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --locale fr --theme dark
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --once
cargo run --manifest-path crates/crabby-mail/Cargo.toml -- --version
cargo test --manifest-path crates/crabby-mail/Cargo.toml
```


## What works

- Account / folder model: Inbox, Outbox, Sent, Drafts, Archive,
  Spam, Trash, plus custom folders (with duplicate-name checks).
- Message model with flags (read/unread, flagged, answered, draft,
  deleted), labels, attachment metadata, snippets.
- MIME basics: header unfolding, RFC 2047 encoded-words (B/Q),
  address-list parsing, RFC 2822 dates, `multipart/*` walking with
  `text/plain` extraction, attachment metadata, base64 and
  quoted-printable bodies. Leap-2 hardening: hostile-input bounds
  everywhere (headers/parts/attachments/body/search/rules/queue),
  line-anchored boundary splitting, RFC 2231 filename parameters
  and continuations, nested `message/rfc822` walking,
  traversal/reserved-name/bidi-safe attachment filenames,
  strict base64 shape, and oversized attachments kept as honest
  metadata (sized without decoding) for section re-fetch.
- Thread grouping via References / In-Reply-To, with a
  normalized-subject fallback for reply chains.
- Search / filter: free-text tokens plus folder, unread, flagged,
  attachment, sender and date-range filters. In the UI: search box
  plus All / Unread / Flagged chips.
- Compose drafts with autosave state (dirty flag, revision counter,
  idle-based autosave, "Autosaved locally" label), validation, and
  queue-to-Outbox. Reply / Forward prefill with quoted original.
- Rules / filters: conditions (from/to/subject/body contains,
  from-domain, label, attachment name, has attachment, is
  unread/flagged, date before/after; all/any) to actions (move
  to folder/trash/archive, mark read/unread, flag/unflag, add
  label), with stop-processing and structural validation.
  Empty needles never match.
- Local JSON store (`mailbox.json`) under the app data dir
  (`CRABBY_MAIL_DATA_DIR` override; `%APPDATA%\CrabbyMail` on
  Windows, `~/Library/Application Support/CrabbyMail` on macOS,
  `$XDG_DATA_HOME/crabby-mail` or `~/.local/share/crabby-mail` on
  Linux), saved atomically via unique temp-file rename
  (0600 on Unix, fsynced). Passwords are never stored in it.
  A corrupt/unreadable mailbox is preserved byte-identical as
  `mailbox.json.corrupt` before any fresh seed is saved; if
  the backup fails the original is left untouched and demo
  data runs in memory only, with the reason in the status
  line.
- Three-pane GUI: folder pane with unread pills and honest
  connection state, message list with avatars / unread dots / flag
  and attachment markers / thread badges, reading pane with
  actions, thread strip and attachment cards, compose dialog,
  account-setup dialog, Sync now button, keyboard navigation
  (Up/Down, Delete, Tab in dialogs, Ctrl+N, Ctrl+S, Ctrl+R sync).
- HTML-only mail renders as safe extracted text (script/style
  dropped, tags stripped, links keep visible text only, images
  and remote content never loaded), labelled in the reading pane.
- Productivity panel (sidebar button or Ctrl+K), fully wired:
  smart folders open as saved searches across all folders,
  snooze hides the selected message locally until its deadline
  (persisted, wakes automatically, Wake-all in the panel),
  reply templates open a prefilled reply, rules toggle in the
  sidebar, run on the Inbox on demand, and apply automatically
  to newly imported IMAP mail. Queueing holds the message for
  a 10-second undo-send window (Undo / Send now banner; the
  draft is saved locally first, so closing the app inside the
  window leaves a draft, never a half-sent message), and new
  mail/replies carry a `-- ` signature from the account.
- Attachments carry their bytes (up to 10 MiB stored locally;
  larger parts stay metadata-only locally and are labelled
  "click to fetch from server"): clicking such a card fetches
  that single MIME part on demand over IMAP
  (`UID FETCH ... BODY.PEEK[<section>]` in 1 MiB partial
  chunks, read-only EXAMINE, UIDVALIDITY checked against the
  sync label so a stale UID is never fetched) on a background
  thread and saves it to `~/Downloads`
  (`CRABBY_MAIL_DOWNLOAD_DIR` overrides) with a sanitized,
  de-duplicated filename. The MIME section and transfer
  encoding are recorded at import; mail imported before that
  is discovered with one full-message fetch, then backfilled.
  Fetched bodies over 10 MiB are saved transiently and stay
  metadata-only in the local store; smaller ones are kept.
  Declared and decoded sizes are capped at 64 MiB (refused
  before fetching, never truncated), a fetched size that does
  not match the stored metadata is refused, and offline /
  auth / server failures surface in the status line with the
  attachment still metadata-only and retryable by clicking
  again. Local/demo attachments with no server copy say so.
  Compose has To/Cc/Bcc,
  an attach-by-path field with removable chips, and sends
  real `multipart/mixed`; metadata-only attachments are
  refused at queue time rather than silently dropped.
- Reading-pane actions include Mark read/unread (Ctrl+U),
  Edit draft in Drafts, Archive/To Inbox, and permanent
  Delete in Trash behind a two-click confirmation.
- Charset decoding covers UTF-8, the full ISO-8859 family
  (-1..-11, -13..-16), Windows-874/-1250..-1258, KOI8-R/-U,
  IBM866, MacRoman, TIS-620, UTF-16 and UTF-32 in
  bodies, encoded-words, and RFC 2231 parameters (Leap-5),
  plus the multi-byte encodings in `src/charset_mb.rs`:
  Shift_JIS/Windows-31J, EUC-JP, ISO-2022-JP, GBK/GB2312,
  GB18030 (incl. four-byte plane), Big5-HKSCS,
  EUC-KR/Windows-949, and ISO-2022-KR.

## Network: IMAP / SMTP

Implemented in `src/protocol.rs` over the foundation TLS 1.3
client (implicit TLS and STARTTLS; no downgrade path):

- IMAP: greeting/capability, `LOGIN`, `LIST` folders (special-use
  mapping), `SELECT`/`EXAMINE`, `UID SEARCH`, header fetch and
  full-message fetch (`BODY.PEEK`, so fetching never marks mail
  read), single-part attachment re-fetch
  (`BODY.PEEK[<section>]` partial chunks), `UID STORE` flags,
  `NOOP`/`LOGOUT`. Sync mirrors the
  folder list and imports the newest Inbox messages, de-duplicated
  by UIDVALIDITY+UID and Message-ID, refreshing flags on re-sync.
- SMTP submission: `EHLO`, `STARTTLS`, `AUTH PLAIN` (LOGIN
  fallback), `MAIL FROM`, per-recipient `RCPT TO` (partial
  rejection reported), `DATA` with dot-stuffing; Bcc is
  envelope-only.
- Offline outbox queue persisted in the local store (envelope +
  raw message, never credentials), exponential backoff, crash
  recovery (`Sending` reloads as `Queued`), sent mail moves
  Outbox -> Sent. Connection states (connecting / TLS / signing
  in / connected / selected / offline / failed) drive the UI dot
  and footer; green only when actually connected.
- Secrets: passwords live only in a redacted, zero-on-drop
  `Secret`, are refused on plaintext transports (`LOGINDISABLED`
  honoured), are scrubbed out of server error text, and are never
  logged or persisted. All command/header interpolation is
  injection-checked; response sizes are capped.

## IMAP search extensions: ESEARCH/ESORT/SEARCHRES/SORT/THREAD/PARTIAL/FUZZY (2026-12-22)

`src/imap_esearch.rs` + `ImapClient` methods in
`src/protocol.rs`: ESEARCH `RETURN (MIN MAX ALL COUNT)`
(RFC 4731 — aggregates without transferring the full UID
list; ALL kept in wire order as ranges, expansion capped
and refused rather than truncated, COUNT/MIN/MAX
disagreements reported as warnings), ESORT (RFC 5267) and
SORT (RFC 5256; ARRIVAL/CC/DATE/FROM/SIZE/SUBJECT/TO plus
DISPLAYFROM/DISPLAYTO from RFC 5957, REVERSE per key),
THREAD REFERENCES/ORDEREDSUBJECT (RFC 5256; bounded
nested-tree parsing, dummy roots for missing parents),
and SEARCHRES (RFC 5182) `SAVE` with `UID FETCH/STORE/
COPY/MOVE $` on the saved result. PARTIAL (RFC 9394)
pages SEARCH/ESORT results (`RETURN (PARTIAL 1:500)` /
`PARTIAL -1:-100` for the newest page, NIL for a range
past the end, ALL+PARTIAL refused locally, page
next/prev arithmetic) and UID FETCH
(`fetch_headers_partial`, optional CHANGEDSINCE in the
same modifier list); the RFC 5267 `CONTEXT=SEARCH` /
`CONTEXT=SORT` spellings also satisfy the PARTIAL gate.
FUZZY (RFC 6203) wraps criteria in one `FUZZY (...)`
search key (`ImapSearch.fuzzy`) with RELEVANCY return
scores (1..=100, paired with ALL or the PARTIAL page)
and the RELEVANCY sort key; RELEVANCY without FUZZY is
refused locally, and matching itself stays
server-defined — never approximated locally. Every
command is capability-gated by name — an unadvertised
extension is refused locally, nothing sent. Honest
limits: protocol layer only, sync/GUI still use plain
`UID SEARCH` and local sort/thread (no paged/fuzzy GUI
surface yet); no real-server proof yet.

## Gmail X-GM-EXT-1 / WITHIN / IMAP ID (2026-12-23)

`src/imap_gmail.rs` + `ImapClient` methods in
`src/protocol.rs`: Gmail labels/IDs/search
(`fetch_gmail_meta` for `X-GM-MSGID`/`X-GM-THRID`/
`X-GM-LABELS`, `store_gmail_labels` add/remove/replace
with optional `.SILENT`, and `ImapSearch` keys
`gmail_raw`/`gmail_msgid`/`gmail_thrid`/`gmail_label`),
RFC 5032 WITHIN age keys (`older_secs`/`younger_secs`),
and RFC 2971 `identify` (product name/version/vendor
only, never account or host data). Labels ride modified
UTF-7 (RFC 3501 section 5.1.3) with a strict codec both
ways; system labels (`\Inbox`, `\Sent`, ...) stay atoms.
Every command is capability-gated by name (`X-GM-EXT-1`,
`WITHIN`, `ID`) — an unadvertised extension is refused
locally, nothing sent; `X-GM-RAW` is passed through as
the server's own syntax, never interpreted locally.
Honest limits: protocol layer only, sync/GUI still treat
Gmail labels as folders and thread locally (no label
surface yet); no real-Gmail proof yet.

## IMAP4rev2 / REPLACE / message limits (2026-12-23)

`src/imap_rev2.rs` + `ImapClient` methods: RFC 9051 folded-in
extensions (ENABLE, NAMESPACE, UNSELECT, UIDPLUS, ESEARCH,
SEARCHRES, IDLE, SASL-IR, LIST-EXTENDED, LIST-STATUS, MOVE,
BINARY, SPECIAL-USE, STATUS=SIZE, LITERAL-) count as offered
when `IMAP4rev2` is advertised; `ENABLE IMAP4rev2` is
attempted best-effort after sign-in (refusal keeps the rev1
session and the session profile says so); rev2 sessions ask
STATUS `DELETED` instead of removed `RECENT` and treat UTF-8
mailbox names as session-legal. RFC 8508 `REPLACE`/`UID
REPLACE` is capability-gated and used by draft upload for
atomic draft replacement (APPEND fallback). RFC 9738
`MESSAGELIMIT`/`SAVELIMIT` are parsed, pre-flighted
(MULTIAPPEND) and batch-planned; `UIDAFTER`/`UIDBEFORE`
criteria builders included. Session profile shows in the
cycle summary and diagnostics dialog; agent verb
`mail.plan_imap_session` interprets supplied capability text
statelessly. Honest limits: mock-server tests only, no
real-server proof yet.

## Live wiring (account setup -> sync -> outbox)

`src/wiring.rs` connects the pieces into one GUI state machine:

- **Account dialog** (header Account button or account card):
  display name, email, IMAP/SMTP host, port, STARTTLS/implicit-TLS
  selector (plaintext is never offered), usernames, and a masked
  password field. Validation errors show in the dialog; saving a
  demo mailbox creates a fresh account instead of mixing demo
  mail into a real one, and saving never claims Connected.
- **Credentials**: the password is held in memory for the
  session, read once from `CRABBY_MAIL_PASSWORD` at startup, or
  stored in the OS keychain only when the user opts in with
  "Remember in OS keychain" (`src/keychain.rs`: Secret Service /
  Windows Credential Manager / macOS Keychain, no file
  fallback). Opting out, changing the account email, or
  switching auth method deletes previously stored entries, so a
  stale credential is never silently loaded next launch. It is
  never written to `mailbox.json` or logged, and the dialog
  labels the source. OAuth refresh tokens follow the same
  opt-in; access tokens stay in memory, refreshed before each
  cycle.
- **Sync now / Ctrl+R / queueing a message** runs one cycle on a
  background thread: multi-folder IMAP sync, then SMTP drain of
  due Outbox entries (manual sync also requeues failed entries).
  Phase (ready/connecting/connected/offline/failed), queue status
  (queued/due/next retry/failed), the cycle summary, and scrubbed
  server errors surface in the sidebar card and footer. While a
  cycle runs, mutating input is paused so the store swap on
  completion cannot discard edits. Sync is incremental:
  QRESYNC/CONDSTORE flag refresh (ENABLE CONDSTORE with
  SELECT (CONDSTORE) fallback; batched header FETCH on
  [NOMODSEQ] or without CONDSTORE),
  expunge reconciliation, and UIDVALIDITY relabeling (including
  copies filed elsewhere as pending offline moves, re-matched
  by Message-ID under the new validity), with per-folder state
  persisted between cycles. Flag records are modseq-ordered so
  stale or duplicated deliveries cannot roll flags back,
  duplicate local copies of one UID reconcile together, IDLE
  events only act on labels naming that folder/validity, and a
  mailbox missing from LIST is reported with local mail kept. After a successful
  cycle a persistent IDLE watcher (one login, DONE + re-IDLE
  rounds, exponential-backoff reconnect) triggers resync on new
  mail; a server without IDLE falls back to labeled 5-minute
  polling. Sent mail is APPENDed to the server Sent folder via
  a persisted pending-append queue (backoff retries, Message-ID
  dedupe, TRYCREATE recovery), and changed drafts upload to
  server Drafts replacing the previous copy.

Tests are mock-server only (loopback sockets scripted in-process,
fake passwords, simulated STARTTLS upgrade): no real account is
contacted. The real STARTTLS upgrade runs the foundation TLS
handshake and still needs a TLS-server fixture / real-server
interop test.

## Honest limits

- Until an account is configured in the Account dialog the
  window opens on the labeled demo mailbox. The dialog offers
  password/app-password auth and OAuth provider sign-in; the
  OAuth flow (PKCE, loopback redirect, HTTPS token exchange,
  XOAUTH2 IMAP/SMTP, keychain refresh-token storage) is
  implemented and mock-tested, but completes only with a
  configured client id (`CRABBY_MAIL_OAUTH_CLIENT_ID_<PROVIDER>`)
  until Crabby registers its own (see
  `docs/CRABBY_MAIL_OAUTH.md`). Keychain backends still need
  real-desktop verification. Multiple accounts are supported
  with a switcher panel and a persisted active account.
- TLS is the foundation TLS 1.3-only client; servers requiring
  TLS 1.2 will fail the handshake. No revocation checking (see
  `foundation::tls_client`).
- HTML bodies are not rendered as HTML; HTML-only mail shows
  safe extracted text (no remote content, links not actionable).
- Charsets beyond the sets above fall back to lossy UTF-8;
  no registered single-byte MIME charset is in that set any
  more (2026-12-22). Decoding is read-only (compose stays UTF-8);
  invalid/truncated sequences decode as U+FFFD with
  one-byte resync, never a dropped body.
- Attachment bodies over 10 MiB are metadata-only locally
  and re-fetched on demand per click (see above); parts over
  the 64 MiB re-fetch cap stay metadata-only, a fetched
  oversized body is not kept locally (forwarding it still
  refuses until it is saved and re-attached), and there is
  no file-picker dialog (attach is by typed path). Legacy
  imports whose full message exceeds the 32 MiB literal cap
  cannot have their section discovered and stay
  metadata-only until re-imported.
- Date labels in the core are UTC; local-timezone rendering is a
  platform-layer follow-up.

## Agent API

`src/agent.rs` is a semantic facade for agents/automation,
following the suite pattern: explicit permissions, confirmation
for control actions, and an audit entry for every control attempt
and sensitive read. Message bodies need their own `can_read_body`
grant (default off; snippets withheld and bodies unsearched
without it, reads always audited). Queueing a draft needs the
separate `can_send` grant and always explicit confirmation, and
still only queues to the Outbox labelled not-sent (the GUI sync
cycle is what sends it); `send_message` always refuses in this
facade, which holds no credentials by design. There is no permanent-delete
verb (trash only), no move into Sent/Outbox (that would fake a
sent state), and no rules/sync verbs. Account listing/switching,
.eml/mbox export (body grant, audited) and import,
List-Unsubscribe lookup, calendar-invite parsing and RSVP
draft creation are available behind the same permission
model. The facade is registered on the suite agent bus as
21 `mail.*` verbs (`crates/crabby-agent`, pinned by
`tests/mail_registry.rs`): metadata/body reads are
sensitive-classified and excluded from `readonly`, every
mutation is confirmation-gated, queueing needs its own host
opt-in, and `send_message` / `delete_permanently` /
`sync_account` are unavailable catalog entries, never
grantable. Chrome follows `--locale` (strict en|es|fr|de),
then `CRABBY_LOCALE`/`LC_ALL`/`LANG`; sync status detail
stays English.

## Leap-2 (2026-12-17)

Depth/hardening bundle, direct-to-main: MIME bounds and RFC 2231,
IMAP/SMTP wire bounds (response literal/untagged caps, capability
sanitization, strict UID sets, token-exact flags, SMTP multiline
code consistency, recipient/raw caps), outgoing header folding
with <=75-char encoded-words and RFC 2231 filename parameters,
search pagination (limit/offset) with Unicode folding, draft
size/recipient/attachment validation, corrupt outbox entries
parked as Failed instead of sent, JSON nesting cap, unique
atomic-save temp files with directory fsync, agent `health`
counts-only verb with a bounded audit ring and export caps, and
a 105-key en/es/fr/de chrome catalog. Local gate: crabby-mail
199 lib + 5 bin tests. Real-server interop, screenshots, and
native-speaker review remain owed (see GAPS.md).

## Leap-4 continued: Sieve (2026-12-18)

`src/sieve.rs`: RFC 5228 parser/validator/local evaluator
(core + fileinto/reject/imap4flags/copy/vacation/body;
`:contains`/`:is`/`:matches`, allof/anyof/not, implicit-keep
semantics), generation from local rules with an explicit
unmappable list (unread/flagged/label/date/attachment-presence
have no generated server equivalent), and RFC 5804 ManageSieve
framing (capabilities, PUTSCRIPT/CHECKSCRIPT literals, SASL
PLAIN, LISTSCRIPTS/response parsing). Honest limits: no
ManageSieve transport is wired and nothing has run against a
real server (port 4190, STARTTLS, server execution owed);
`:regex` was reported unsupported then; vacation was
modelled/reported only, this client sends no replies.

## Leap-5: Sieve :regex, vacation planning, charsets (2026-12-18)

`src/regex.rs`: bounded POSIX-ERE-style engine for Sieve
`:regex` — unanchored search, anchors, bracket expressions
with POSIX classes, alternation, groups, `* + ? {n,m}`,
ASCII-casemap folding under the default comparator (exact
under `i;octet`), compile-checked at validation time
(`require "regex"` enforced), step-budgeted so pathological
patterns report instead of hanging. No backreferences or
collating symbols (compile errors, never approximated);
`\d \w \s` shorthands are a documented extension a strict
server may refuse at upload. Vacation replies are still not
sent by this client, but `plan_vacation_reply` now produces
the exact draft (Re: subject, In-Reply-To/References,
`Auto-Submitted: auto-replied`) with RFC 5230 suppression
(list mail, automated senders, own address, `:days` window)
applied and testable offline; incoming `Auto-Submitted`
loop detection is not possible yet (the header is not in
the message model). Charset decoding gained ISO-8859-2/-5/
-7/-9, Windows-1250/-1251, and KOI8-R/-U (see above).
ManageSieve transport and real-server proof remain owed.

## Leap-6: ManageSieve session, Auto-Submitted, vacation queue (2026-12-18)

`ManageSieveSession` (`src/sieve.rs`): RFC 5804 transport
session over any `Read + Write` stream — greeting/capability,
STARTTLS negotiation with hand-off to a TLS-wrapped stream
(`into_inner` + `resume_after_tls`), SASL PLAIN refused on a
plaintext channel, script list/get/put/check/set-active/
rename/delete/logout with bounded line/literal reading
(hostile-server caps). Incoming RFC 3834 `Auto-Submitted` is
modelled on `Message` (parse, MIME, store persistence) and
suppresses vacation replies before any other check; planned
vacation replies materialize as real Outbox drafts
(`vacation_reply_draft`, `Auto-Submitted: auto-replied` plus
threading headers emitted by `OutgoingMessage::build_raw`
under a reserved-header denylist) with a persistent
per-sender suppression ledger in the store. Agent verbs
`vacation_plan` / `queue_vacation_reply` added in-crate
(bus catalog wiring owed outside this crate). Honest
limits: no real ManageSieve server proof (4190/TLS socket,
server-side execution), no automatic vacation trigger, and
Shift_JIS/GB18030/EUC charset tables remained owed then (landed 2026-12-22, see Multi-byte charsets below).

## Leap-7: automatic vacation trigger (2026-12-18)

Stored `VacationConfig` in the mail store (disabled by
default, active window, `:days`, `:addresses` filter,
hostile-input-safe persistence) plus `run_vacation_trigger`:
bounded (100/pass), idempotent passes over newly arrived
Inbox mail that queue Outbox drafts and record the
suppression ledger immediately, skipping backlog dated
before the window and future-dated mail, with a report
naming every queued/suppressed/skipped decision. Agent verb
`run_vacation_trigger` added in-crate (can_send + always
confirmation; bus catalog wiring owed outside this crate).
Honest limits then: the host had to call the trigger on
arrival and the GUI surface was owed (both landed
2026-12-22, see below); replies still send via the normal
Outbox/SMTP path, no real ManageSieve server proof,
Shift_JIS/GB18030/EUC charset tables remained owed then (landed 2026-12-22, see Multi-byte charsets below).

## Local vacation GUI + host trigger (2026-12-22)

`VacationForm` (`src/sieve.rs`): strict config <-> form
conversion for the vacation dialog on non-JMAP accounts
(subject/message, whole-UTC-day from/until, repeat window
1..=365 days, `:addresses` deduped/capped; impossible dates
and unusable addresses refused by name; disabled drafts may
save empty, enabled replies must validate). The dialog
(en/es/fr/de) saves to the stored local config; JMAP
accounts keep the server VacationResponse flow.
`MailStore::run_local_vacation_trigger` is the host half:
after a sync cycle the GUI runs it for that account, replies
materialize as persistent Outbox queue entries + Outbox
messages, the ledger makes re-runs/restarts idempotent, and
queue failures are named with the draft kept. Honest limits:
no background daemon (trigger runs on sync while the app is
open), dialog Light/Dark/Glass screenshots and real-server
vacation proof owed.

## Leap-8: sender authentication trust surface (2026-12-18)

`src/authentication.rs`: SPF/DKIM/DMARC verdicts as the
receiving server recorded them, evaluated at MIME import and
persisted on the message. Only the topmost
`Authentication-Results` header (RFC 8601) is trusted, with
its authserv-id preserved; `Received-SPF` (RFC 7208) fills in
only when no `spf=` result exists; `DKIM-Signature` domains
are recorded as presence only (Crabby Mail does not verify
signatures itself and never claims a pass from one). DMARC
relaxed alignment against the `From:` domain uses an
organizational-domain approximation (last two labels, three
for a small built-in two-level-suffix list; no full
public-suffix list bundled). One verdict per message:
verified / caution / failed / unknown, with stable reason
codes, a display-name spoof check (name embedding a different
address/domain), and an informational Reply-To difference.
The reading pane banners failed/caution mail with localized
text (en/es/fr/de) plus the recorded SPF/DKIM/DMARC detail
line; verified/unknown mail stays quiet. Agent verb
`sender_authentication` added in-crate (can_read metadata;
bus catalog wiring owed outside this crate). Honest limits:
no DNS lookups, no DKIM crypto verification, no ARC chain
validation (recorded as an other-method only), PGP still
absent, Light/Dark/Glass banner screenshots owed.

## Leap-9: address book (2026-12-18)

`src/contacts.rs`: the local address book Crabby Mail did not
have — contacts with multiple e-mails/phones, groups with
recipient expansion (members without e-mail are named, never
silently dropped), duplicate detection and explicit merge,
ranked compose autocomplete (name/e-mail/group prefix,
favorites and local-history frequency), history-derived
contact suggestions from local mail only, and bounded vCard
3.0/4.0 + CSV import/export (unmodelled vCard lines preserved
verbatim; import skips addresses already present and says
so). Honest limits: local only — no CardDAV/Google/iCloud
sync, no address verification, vCard photos preserved but not
decoded, no GUI surface or screenshots yet.

## Leap-15: IMAP quota (2026-12-18)

`src/quota.rs`: RFC 2087 quota with RFC 9208 `QUOTA=RES-*`
capabilities. Bounded, no-panic parsing of untagged
`QUOTAROOT`/`QUOTA` responses (unknown resources preserved,
duplicates last-wins, malformed lines refused whole),
pressure classification (ok/warning at 80%/critical at
95%/over), headroom and reclaim-to-target math (`STORAGE`
is KiB, `MESSAGE`/`MAILBOX` are counts, other units never
guessed), and `SETQUOTA` request validation. `ImapClient`
gains `get_quota_root` / `get_quota` / `set_quota`, refused
locally when the server is known not to advertise quota; a
`SETQUOTA` refusal (admin-only on most servers) surfaces.
The sync cycle refreshes the INBOX quota root best-effort
when quota was advertised on the connection and persists
snapshots in the mailbox store (`quota` field, fetched-at
stamped, stale after 24h); a quota failure is reported on
the sync report and never fails the sync. Agent verb
`mailbox_quota` reads the snapshots (empty = unknown, never
"ok"; no live fetch in the facade). Honest limits: no
real-server proof yet, no GUI quota surface/screenshots yet.

## CardDAV sync planning (2026-12-18)

`src/carddav.rs`: the transport-free half of CardDAV
(RFC 6352) address-book sync. Discovery request builders
(current-user-principal -> addressbook-home-set -> collection
list) and a bounded, namespace-agnostic multistatus parser
(display name, getctag, sync token, max-resource-size,
supported vCard versions; DOCTYPE/entities refused),
sync-collection (RFC 6578) / addressbook-multiget /
addressbook-query REPORT builders (query property allow-list,
needle XML-escaped), and conditional PUT/DELETE builders
(`If-None-Match: *` creates, `If-Match` updates/deletes) as
plain `DavRequest` data - the host owns sockets, TLS and
credentials, and no credential appears in a built request.
A persisted sync state (collection, sync token, ctag,
per-contact href/ETag/base hash; strict versioned text format)
feeds a three-way planner (local vs remote vs base):
upload/download/delete/conflict/unchanged/skip per contact,
deletes only when explicitly allowed, absence in an
incremental listing never read as deletion, both-sides edits
always conflict. Downloaded vCards apply into the address
book with duplicate-e-mail refusal preserved. Honest limits:
no network transport/auth/GUI surface, no real-server proof,
FNV-1a hash is change detection only, group-card semantics
not modelled.

## Delivery / disposition notifications (2026-12-18)

`src/dsn.rs`: bounded RFC 3464 `message/delivery-status` parsing
(reporting MTA, per-recipient Final/Original-Recipient, Action,
RFC 3463 enhanced status with human labels, Diagnostic-Code,
Remote-MTA, retry dates) and RFC 3798 MDN read-receipt parsing
(action/sending mode, displayed/deleted/etc. plus modifiers).
`plan_dsn_follow_up` reconciles a DSN against the addresses
actually sent to: delivered needs nothing, delayed waits (never
read as final failure), dead-address permanent failures suggest
fix/remove, other permanent failures need review, and recipients
outside the sent set are flagged unmatched (possible forged DSN).
Nothing auto-resends, suppresses, or deletes; a displayed MDN is
labelled as display evidence, never proof of reading. Honest
limits: library/planner only, no GUI bounce surface yet, no
real-server DSN corpus proof.

ARC chain validation/planning (RFC 8617, structure only, signatures unverified) lives in `src/arc.rs`; see `GAPS.md`.

## Sieve no-silent-drops depth (#820, 2026-12-22)

Audit of #820 after the RFC corpus/hostile sweep landed found
constructs still parsed-then-dropped or silently downgraded;
all are now retained or refused by name: vacation RFC 5230
`:from`/`:handle`/`:addresses`/`:mime` in the AST (validated),
`:seconds` refused; `ereject` distinct from `reject` with its
own capability; body RFC 5173 `:raw`/`:text` transform in the
AST (`:content` refused, `:raw` preview diagnostic); bracketed
string-list where one string belongs refused; envelope parts
other than `from`/`to` and invalid header field names are
validation errors; variables flag form refused by name; single
leading BOM accepted. Honest limits unchanged: no real
ManageSieve server proof, no vacation sending from the parser.

## CardDAV Digest authentication (2026-12-22)

`src/dav_digest.rs` + transport wiring in
`src/carddav_transport.rs`: RFC 7235 `WWW-Authenticate`
challenge parsing (bounded; duplicate known params refused,
never first-wins) and an RFC 7616 Digest responder — MD5 /
MD5-sess / SHA-256 / SHA-256-sess / SHA-512-256 /
SHA-512-256-sess (strongest offered algorithm wins,
SHA-512-256 over SHA-256 over MD5, in either offer order), `qop=auth` preferred with `auth-int`
(entity-body hash) accepted and other qop values refused by
name, RFC 2069 no-qop form, `stale=true` re-challenges
retried a bounded number of times while a non-stale
re-challenge after an answer is a wrong-password rejection
with no retry loop, `charset=UTF-8` `username*` (RFC 8187)
and `userhash=true` honoured, nonce-count increments per
request under one nonce and never wraps. `DavAuth::Digest`
never sends the password; the GUI's `DavAuth::Basic` session
upgrades to Digest when a 401 offers it, so Digest-only
servers (many Radicale/DAViCal/Baikal deployments) now work
with no UI change; a Bearer token is never downgraded into
a Digest password hash. The session reports the scheme the
server accepted (`auth_scheme()`). Calendar's CalDAV
responder gained the same `userhash` handling and a
password-redacted `Debug`; Calendar's CalDAV responder
answers SHA-512-256/-sess the same way. Honest limits: no
`auth-conf`, challenge `domain` ignored
(credentials stay pinned to the configured origin), MD5
only where the server mandates it, and no real-server proof
yet — RFC 7616 worked example plus mock-stream tests only.

## Multi-byte charsets (2026-12-22)

`src/charset_mb.rs` + generated `src/charset_mb_tables.rs`:
Japanese (Shift_JIS/Windows-31J incl. CP932 NEC/IBM
extensions and halfwidth katakana, EUC-JP incl. JIS X 0212,
stateful ISO-2022-JP), Chinese (GBK with the `gb2312` label
decoding as GBK, GB18030 incl. its four-byte astral plane,
Big5-HKSCS incl. its four two-scalar sequences), and Korean
(Windows-949 with the `euc-kr` label decoding as 949,
ISO-2022-KR), ISO-2022-CN(-EXT) (GB2312-80 and CNS 11643
planes 1-7, SO/SI locking shifts and SS2/SS3 single-shifts;
ISO-IR-165 `ESC $ ) E` mapped into G1, 8,388 entries), and
JIS X 0213 in all
three forms (ISO-2022-JP-3/2004 ESC $ ( O/P/Q states,
EUC-JISX0213/EUC-JIS-2004, Shift_JISX0213/Shift_JIS-2004,
with the 2000/2004 revision split), mail now decodes in
bodies, RFC 2047
encoded-words, and RFC 2231 parameters instead of falling
back to lossy UTF-8. Tables are packed sorted
`(code << 16) | scalar` entries, binary-searched; invalid
or truncated sequences yield U+FFFD and resync one byte
later. Honest limits: decode-only, ISO-IR-165 G1-only
(G2/G3 forms unmapped, per RFC 1922),
JIS X 0213 0x8F codes outside the assigned plane-2 rows
refused rather than reinterpreted as JIS X 0212, CP932
user-defined gaiji decode to private-use scalars as in
other clients, and no real-provider Japanese/Chinese/
Korean mailbox proof yet.
## Remaining single-byte charsets (2026-12-22)

`decode_charset` in `src/lib.rs` now covers the rest of the
single-byte family that used to fall back to lossy UTF-8:
ISO-8859-3/-4/-6/-8/-10/-11/-13/-14/-16, Windows-874 and
-1253..-1258, IBM866, MacRoman, and TIS-620, with IANA alias
spellings (`latin3`, `csISOLatinArabic`, `iso-8859-8-i`,
`cp866`, `x-mac-roman`, ...). Tables were enumerated byte by
byte against a reference codec and are pinned whole (all 256
bytes: codepoint sum + replacement count per charset);
undefined slots and the ISO C1 range decode as U+FFFD in
sync, never raw controls. Windows-874, ISO-8859-11, and
TIS-620 keep separate tables because they genuinely differ
at 0x80..=0xA0. Honest limits: decode-only (compose stays
UTF-8), ISO-8859-8 visual-ordering mail is decoded as
written (no bidi reordering), and no real-provider mailbox
proof for these charsets yet.

## POP3 client (2026-12-22)
`src/pop3.rs`: Crabby previously had no POP3 client at all
(autodiscovery recorded POP3 servers only to refuse them).
Now a full protocol client over any transport: RFC 1939
session state machine (authorization/transaction/update),
CAPA (RFC 2449; a refusal means capabilities unknown, not
unsupported), STLS upgrade (RFC 2595, pre-TLS capability and
APOP-timestamp state discarded and CAPA re-read), USER/PASS,
APOP (RFC 1939 worked-example digest pinned), SASL PLAIN and
XOAUTH2/OAUTHBEARER via `AUTH` (RFC 5034/7628, JSON error
challenge answered with the empty response, only its status
surfaced), STAT/LIST/UIDL (single and full listings;
duplicate numbers or uidls refused), TOP, RETR
(dot-unstuffed, CRLF preserved, size-capped with bounded
drain so an oversized message does not kill the session),
DELE/RSET/NOOP/QUIT (deletions commit only on QUIT), and
`RESP-CODES` extraction (`[AUTH]`, `[IN-USE]`, ...).
Credentials are refused on plaintext for every mechanism,
server error text is secret-scrubbed, and CR/LF injection in
username/password is refused before sending. The
`fetch_new` executor dedupes on UIDL (refusing to run
without it rather than re-download or lose mail), marks a
message seen only after its bytes arrive complete, records
per-message failures without aborting the pass, and deletes
after download only on explicit opt-in (leave-on-server is
the default).

Account wiring (2026-12-22, chief lane 3): POP3/SMTP is a
third account kind beside IMAP/SMTP and JMAP. The store
persists the POP3 server, the delete-after-download opt-in
(default off), and the seen-UIDL set (validated, sorted,
capped at 100,000 on load/record; kept across edits that do
not change host/username, reset when they do). The setup
dialog offers POP3 host/port/TLS/username plus the
delete-after-download toggle; autodiscovery POP3 servers
are selectable and fill a POP3/SMTP form when no usable
IMAP server is offered (IMAP stays preferred). A sync cycle
downloads only new-by-UIDL mail into the local Inbox
(labelled `pop3:<uidl>`, local rules run), records seen
UIDLs only for messages actually imported (an aborted pass
re-fetches rather than losing mail), then drains the SMTP
outbox; POP3 has no server folders, so sent mail stays in
local Sent and nothing is APPENDed. Honest limits:
mock-stream tested offline; real-server proof and
setup-dialog screenshots (Light/Dark/Glass) still owed.
the default). Autodiscovery wording now says POP3 account
setup is not wired yet instead of claiming no client
exists. Honest limits: protocol + sync-executor layer,
mock-stream tested offline; POP3 account kind in the store,
account-setup GUI wiring, seen-uidl persistence, and
real-server proof are still owed.
## SMTP submission extensions (2026-12-22)
`SmtpSendOptions` in `src/protocol.rs` now also carries the
remaining standard `MAIL FROM` submission extensions:
REQUIRETLS (RFC 8689; refused locally on a plaintext
connection and when not advertised, never silently dropped),
FUTURERELEASE (RFC 4865 `HOLDFOR=`/`HOLDUNTIL=` with strict
UTC date-time validation and the advertised maximum enforced),
DELIVERBY (RFC 2852 `BY=<seconds>;<R|N>[;T]`, advertised
return-mode minimum enforced, notify mode exempt), and
MT-PRIORITY (RFC 6710, -9..=9, envelope only). EHLO parsing
reads the advertised limits (`FUTURERELEASE <max>`,
`DELIVERBY [<min>]`); garbled/hostile limit values read as
unknown rather than guessed. Every option is gated on its
EHLO advertisement before `MAIL FROM` and reported on
`SmtpReceipt`. Since 2026-12-23 these options (and DSN)
are end to end: compose delivery chips (DSN / Require TLS /
Priority / Hold / Deadline; `src/send_options.rs`), strict
bounded persistence on drafts and queued messages (corrupt
records park as Failed, never silently plain), the SMTP
drain sends exactly the queued options, MT-PRIORITY adds
the message header at queue time, and JMAP submission
refuses non-default options by name. Honest limits: the
REQUIRETLS delivery guarantee belongs to the relay chain,
ENVID/HOLDUNTIL/DELIVERBY-trace have no dedicated GUI field,
chip screenshots are owed, and no real-provider proof yet.

## Sieve date extension (2026-12-22)

`src/sieve.rs`: RFC 5260 `date` and `currentdate` tests,
previously a parse error (`date` was recognised but not
implemented). All 13 date parts (year/month/day/date/julian
Modified Julian Day/hour/minute/second/time/iso8601
restricted form with `Z` for zero offset/std11/zone/weekday
0=Sunday), `:zone "+hhmm"` offsets (strictly validated,
hours 00..=23, minutes 00..=59) and `:originalzone` in any
tag order, both together refused, match types/comparators
through the existing path, validator requiring
`require "date"` and checking header name, keys, and zone
range. Local preview evaluates the stored `Date` instant
(`exists "Date"`/`header "Date"` now agree with it; unknown
date is absent, never epoch); `currentdate` uses a
caller-supplied clock in `SieveContext` (one instant for the
whole evaluation), `:originalzone` a caller-supplied
original offset, and a zoneless test a caller-supplied local
offset — missing facts are a named diagnostic plus false,
never guessed, and zoneless preview without a local offset
uses UTC and says so. Date tests on headers other than
`Date` (e.g. `Received`) are named false in preview because
raw headers are not retained. The sibling `index` extension
(`:index`/`:last`) and the relational/variables/subaddress/
duplicate/editheader/ihave/mailbox/special-use/mime/
foreverypart/spamtest/virustest/include family are
implemented in `src/sieve_ext.rs` and wired through the
parser, validator, and local preview evaluator (2026-12-22,
chief lane 3): tests/actions parse, validate against
`require`, and preview-evaluate from caller-supplied context
facts (scores, mailbox lists, duplicate ledgers, included
scripts), never guessed; all inputs bounded, hostile input
refused by name or a named non-match. Honest limits: no real
ManageSieve server proof, no local-timezone database,
server-side execution/storage remains host/server concern,
local rule date conditions still generate no Sieve.

## IMAP shared folders: NAMESPACE, ACL, METADATA (2026-12-22)
`src/imap_shared.rs`: the shared-folder protocol surface
that previously had no code at all. RFC 2342 NAMESPACE
discovery (personal/other-users/shared prefixes with
delimiters and extension parameters preserved, `NIL`
groups honoured, longest-prefix `classify` labelling),
RFC 4314 ACL (rights model over `l r s w i p k x t e a`
with vendor/legacy letters preserved verbatim, identifier
classification for anyone/authenticated/owner/user/group
including `-` negative rights, GETACL, SETACL
add/remove/replace, DELETEACL, LISTRIGHTS, MYRIGHTS, and
effective-rights computation for a principal), and
RFC 5464 METADATA (GETMETADATA with `MAXSIZE`/`DEPTH`
options, SETMETADATA with `NIL` delete, `/private/` /
`/shared/` entry-name validation, literal values, and
`LONGENTRIES`/`TOOMANY`/`NOPRIVATE` partial-answer codes
surfaced in the result). Every command is
capability-gated by name: unadvertised extensions are
refused locally with nothing sent, and server annotations
(the empty mailbox name) require `METADATA-SERVER`.
Honest limits: protocol layer only — no shared-folder GUI
or sharing dialog yet, folder sync still lists through
the existing LIST path rather than namespace prefixes,
SETMETADATA values must be quoted-string-safe text (no
literal upload), and real Cyrus/Dovecot proof is still
owed.
## IMAP access extensions (2026-12-22)

`src/imap_access.rs` plus `ImapClient` methods in
`src/protocol.rs` cover the standard message-access/append
extensions that previously had no code: BINARY (RFC 3516,
decoded part fetch chunked under a caller cap with
BINARY.SIZE verification, `BINARY` literal8 APPEND),
CATENATE (RFC 4469, TEXT literals + validated credential-free
`imap://` URL parts, so forwarding need not re-upload the
original), MULTIAPPEND (RFC 3502, per-message flags/date,
APPENDUID set capped at messages sent), APPENDLIMIT
(RFC 7889, `APPENDLIMIT=n` pre-flight refusal; bare token
means unpublished limit), UNSELECT (RFC 3691, local selection
clears only on tagged OK), SAVEDATE (RFC 8514), PREVIEW
(RFC 8970, length/FUZZY parameters, fuzzy marker preserved),
OBJECTID (RFC 8474 EMAILID/THREADID, charset/length
validated) and STATUS SIZE (RFC 8438) + MAILBOXID via
`status_extended`. Every command is capability-gated by
name: an unadvertised extension is refused locally with
`MailError::Unsupported` and nothing is sent. Honest limits:
protocol layer only -- sync/GUI still use `BODY.PEEK`
re-fetch and single APPEND, no real-server proof yet.

## IMAP URLAUTH authorized URLs (2026-12-23)

`src/imap_urlauth.rs`: RFC 4467 URLAUTH over RFC 5092 IMAP
URLs. Strict bounded parse/build (owner userid required for
minting, passwords/fragments/unknown parameters refused,
`;EXPIRE=` RFC 3339, access identifiers
`submit+`/`user+`/`authuser`/`anonymous`, mechanism tokens,
>=128-bit hex tokens redacted in `Debug`/logs), a minting
planner that warns on anonymous access and missing expiry,
and capability-gated wire methods: batch `gen_urlauth`
(returned tickets verified against the requested
message/access/expiry/mechanism), `urlfetch` (per-URL `NIL`
honoured, echo verified), `resetkey` revocation
(`[URLMECH]` parsed, mechanism data redacted), and
`append_catenate_authorized`, which mints plain/rump
CATENATE URL parts before the APPEND so forwarding copies
server-side under a scoped ticket. Agent facade verb
`plan_urlauth` is read-gated and stateless (bus catalog
wiring owed). Honest limits: protocol layer only, no GUI
surface, no BURL submission use, no real-server proof yet.

## IMAP NOTIFY push notifications (2026-12-22)
`src/imap_notify.rs`: RFC 5465 NOTIFY, previously zero
code (push was IDLE on the selected folder plus polling
every other folder). Subscription model over the
`selected` / `selected-delayed` / `personal` /
`subscribed` / `subtree` / `mailboxes` filters with all
eight RFC events plus vendor events preserved by name,
validated `MessageNew`/`FlagChange` fetch-attribute
lists (UID required, `BODY[...]` sections bounded),
`STATUS` initial-status request, duplicate/conflict
refusals by name and an explicit opt-in `normalized()`
dedupe. `notify_set` returns the initial untagged
notifications parsed; `parse_notification` types
`NOTIFICATIONOVERFLOW`, EXISTS/RECENT/EXPUNGE, VANISHED,
FETCH (UID/FLAGS/MODSEQ extracted, other items
preserved), LIST, STATUS, and METADATA lines, unknown
lines preserved verbatim, hostile lines refused by
name. Capability-gated on `NOTIFY` (unadvertised =
refused locally, nothing sent). Honest limits: protocol
layer only — sync/GUI still IDLE+poll (no NOTIFY-driven
resync wiring or GUI surface yet), notifications during
other commands are not routed out of the command loop,
and real Cyrus/Dovecot/Gmail proof is still owed.
