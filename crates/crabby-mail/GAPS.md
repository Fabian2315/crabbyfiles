# Crabby Mail — honest gaps

What exists (all in `crates/crabby-mail`, pure Rust, audited
deps only, no C/frameworks/webview, no telemetry): local-first
three-pane GUI (Light/Dark/Glass, opaque reading/compose),
IMAP/SMTP over TLS with incremental multi-folder sync, IDLE
resync, offline Outbox with undo-send, sent APPEND and draft
upload, OAuth XOAUTH2 when a client id is configured,
threading/search/rules/smart folders/snooze, calendar-invite
RSVP drafts, list-unsubscribe, .eml/mbox import/export,
en/es/fr/de chrome (`--locale` strict), and 21 `mail.*` agent
verbs on the suite bus (sensitive metadata/body reads,
confirmation-gated mutations, queue behind its own opt-in;
send/permanent-delete/sync catalog entries unavailable).
Detail: `README.md`, `docs/CRABBY_MAIL.md`.

Known gaps / not proven:

- IMAP4rev2/REPLACE/limits (2026-12-23): implied-capability
  handling, best-effort `ENABLE IMAP4rev2`, STATUS DELETED,
  atomic `UID REPLACE` draft save and RFC 9738 limit
  pre-flight are in with mock-server tests; no real-server
  proof (Cyrus/Dovecot/Stalwart/Gmail variants) yet, and the
  real-Windows Mail launch retest is still owed.

- Sieve (Leap-4/5/6): parser/validator/evaluator,
  rules-to-Sieve generation, ManageSieve framing and a
  transport session over any stream (`ManageSieveSession`,
  SASL PLAIN refused on plaintext, bounded replies) are in
  (`src/sieve.rs`, offline mock tests); `:regex` is
  implemented locally since Leap-5 (`src/regex.rs`,
  POSIX-ERE subset, bounded; no backreferences/collating
  symbols). Vacation replies plan with RFC 5230/3834
  suppression (incoming `Auto-Submitted` modelled since
  Leap-6), queue as real Outbox drafts, and record a
  persistent per-sender ledger; Leap-7 adds the automatic
  trigger (`VacationConfig` + `run_vacation_trigger`, bounded
  idempotent passes queueing Outbox drafts). Since 2026-12-22
  the GUI surface is in: non-JMAP accounts edit the local
  config in the vacation dialog (`VacationForm`, repeat
  window + `:addresses`, whole-UTC-day window) and the GUI
  host runs the trigger after a sync cycle lands new mail
  (`MailStore::run_local_vacation_trigger`, persistent Outbox
  queue entries, ledger-idempotent; no background daemon,
  dialog screenshots owed) — but there is still no real-server
  (4190/STARTTLS socket) proof. The `date` extension
  (RFC 5260) landed 2026-12-22: `date`/`currentdate` tests,
  all 13 date parts, `:zone`/`:originalzone`, validated and
  preview-evaluated; preview limits are honest — only the
  stored `Date` instant is retained (other date headers such
  as `Received` are named false in preview, not guessed),
  `:originalzone` needs the caller-supplied original offset,
  `currentdate` needs a caller-supplied clock, and a test
  with neither zone argument previews in UTC (named in
  diagnostics) because the crate has no local-timezone
  database. The sibling `index` extension (`:index`/`:last`)
  and the relational/variables/subaddress/duplicate/
  editheader/ihave/mailbox/special-use/mime/foreverypart/
  spamtest/virustest/include extensions landed 2026-12-22
  (chief lane 3, `src/sieve_ext.rs` wired through parser,
  validator, and local preview evaluator): relational
  `:count`/`:value` incl. `i;ascii-numeric`, index selection,
  subaddress `:user`/`:detail`, variables `set` modifiers +
  `${...}` expansion incl. match variables, duplicate
  tracking ledger, editheader add/delete planning (protected
  headers and CRLF injection refused), ihave capability
  check, mailboxexists + special-use mapping + fileinto
  `:create` planning, spamtest/virustest percent scores,
  mime/foreverypart part walking with break, include
  resolution with cycle/depth refusal — all bounded, facts
  only a server/host can know (scores, mailbox lists,
  duplicate ledgers, included scripts) caller-supplied and
  never guessed. Honest limits: local preview semantics
  only, no real ManageSieve server proof; server-side
  execution/storage (duplicate ledger persistence, included
  scripts, mailbox creation) remains host/server concern;
  GUI surface unchanged. PGP still absent.
- Sender authentication (Leap-8): SPF/DKIM/DMARC verdicts are
  read from the receiving server's `Authentication-Results`
  (topmost only) / `Received-SPF` headers at import, aligned
  against `From:` (organizational-domain approximation, no
  full public-suffix list), bannered in the reading pane when
  failed/caution, and exposed via the in-crate
  `sender_authentication` agent verb. No DNS lookups, no DKIM
  signature verification of our own, no ARC chain validation;
  banner screenshots (Light/Dark/Glass) owed.
- POP3 (2026-12-22): protocol client + UIDL download
  executor in `src/pop3.rs` (CAPA/STLS/APOP/SASL
  PLAIN/XOAUTH2/OAUTHBEARER, LIST/UIDL/TOP/RETR/DELE,
  delete-after-download opt-in only, credentials refused
  on plaintext, mock-stream tests). Account kind landed
  2026-12-22 (chief lane 3): POP3/SMTP accounts in the
  store (`Account.pop3` + persisted seen-uidl set, capped
  and validated on load), account-setup GUI third protocol
  with delete-after-download toggle (default leave on
  server), autodiscovery POP3 servers selectable (applied
  when no usable IMAP is offered), sync cycle downloads
  new-by-UIDL into the local Inbox and drains SMTP (no
  server Sent/Drafts exist for POP3). Still owed:
  real-server proof, setup-dialog screenshots
  (Light/Dark/Glass).
- IMAP shared folders (2026-12-22): NAMESPACE (RFC 2342),
  ACL (RFC 4314), and METADATA (RFC 5464) protocol support
  in `src/imap_shared.rs` (discovery + classification,
  rights model with vendor letters preserved,
  GETACL/SETACL/DELETEACL/LISTRIGHTS/MYRIGHTS,
  effective-rights computation, GET/SETMETADATA with
  MAXSIZE/DEPTH and partial-answer response codes;
  capability-gated, mock-stream tests). Still owed: a
  shared-folder GUI/sharing dialog, namespace-scoped sync
  listing, literal SETMETADATA values, and real
  Cyrus/Dovecot proof.
- Real-account IMAP/SMTP interop still owed (IDLE, APPEND,
  expunge, CONDSTORE, SPECIAL-USE/LIST-EXTENDED, LIST-STATUS,
  PIPELINING/BDAT/8BITMIME/SMTPUTF8, DSN) — see
  `docs/TESTING_BACKLOG.md` Mail section.
- OAuth sign-in against a real provider owed; no embedded
  client id (`docs/CRABBY_MAIL_OAUTH.md`).
- TLS 1.3-only foundation client: TLS 1.2-only servers fail
  the handshake; no revocation checking.
- HTML mail renders as safe extracted text, never HTML; no
  remote content, links not actionable. Charsets beyond
  UTF-8/ASCII, ISO-8859-1/-2/-5/-7/-9/-15,
  Windows-1250/-1251/-1252, KOI8-R/-U, UTF-16/32, the
  remaining single-byte family landed 2026-12-22
  (ISO-8859-3/-4/-6/-8/-10/-11/-13/-14/-16,
  Windows-874/-1253..-1258, IBM866, MacRoman, TIS-620;
  decode-only, undefined slots U+FFFD, tables enumerated
  against a reference codec), and the
  multi-byte set landed 2026-12-22 (`src/charset_mb.rs`:
  Shift_JIS/Windows-31J, EUC-JP, ISO-2022-JP, GBK/GB2312,
  GB18030 incl. four-byte plane, Big5-HKSCS,
  EUC-KR/Windows-949, ISO-2022-KR; decode-only, U+FFFD
  one-byte resync on invalid sequences) fall back to lossy
  UTF-8. ISO-2022-CN(-EXT) landed 2026-12-22 (GB2312-80 +
  CNS 11643 planes 1-7, SO/SI + SS2/SS3 single-shifts;
  ISO-IR-165 (`ESC $ ) E`, G1 only) mapped 2026-12-22,
  8,388 entries). JIS X 0213 landed 2026-12-22
  (ISO-2022-JP-3/2004 states ESC $ ( O/P/Q,
  EUC-JISX0213/EUC-JIS-2004, Shift_JISX0213/Shift_JIS-2004;
  2000 vs 2004 revision split honoured, decode-only, 0x8F
  codes outside assigned plane-2 rows refused rather than
  read as JIS X 0212). Still owed: real-provider CJK
  mailbox proof. Date labels
  are UTC.
- Attachments over 10 MiB are metadata-only locally with
  on-click part re-fetch (64 MiB cap); no file-picker dialog
  (attach by typed path).
- Sync-engine status/error detail stays English; only chrome
  is localized. Native-speaker review of es/fr/de at real
  window sizes owed.
- Screen-reader pass (Orca/Narrator/VoiceOver) over the a11y
  registry owed; real Windows/macOS runs owed.
- Address book (Leap-9): local contacts/groups/vCard/CSV/
  autocomplete in `src/contacts.rs`; CardDAV sync planning
  (discovery/reports/three-way planner/state) in
  `src/carddav.rs`, and since the 2026-12-18 swoop a live
  transport + sync-round executor in
  `src/carddav_transport.rs` (bounded HTTP/1.1 over a
  host-provided stream, Basic/Bearer only over HTTPS or
  loopback, same-origin redirects, discovery chain,
  sync-collection with full-listing fallback, batched
  multiget, conditional uploads/deletes, token advances
  only on a clean round) plus a `carddav_sync_preview`
  agent verb and a tested sync UI model. Since Chunk 3
  (2026-12-18) the GUI dialog paints that model (sidebar
  Contacts entry, server/username/session-only password,
  deletes toggle, conflict/failure rows) and dials for real
  on a worker thread (foundation TLS, plain loopback only,
  discovery when unconfigured, address book/state/server
  sidecars, password never persisted). Digest auth landed
  2026-12-22 (`src/dav_digest.rs`: RFC 7616 MD5/SHA-256,
  -sess, qop auth/auth-int, stale, charset username*,
  userhash; Basic sessions upgrade on a Digest 401, Bearer
  never downgrades). SHA-512-256/-sess landed 2026-12-22
  in both Mail CardDAV and Calendar CalDAV responders
  (strongest offered algorithm wins; foundation
  `sha512_256` from the audited `sha2` crate). Still owed: OAuth
  flow and real-server proof.
- DSN/MDN (2026-12-18, GUI Leap-26): RFC 3464 delivery-status
  + RFC 3798 disposition parsing and a safe follow-up planner
  in `src/dsn.rs` (delayed is never final, permanent failures
  are never auto-resent, unmatched recipients flagged), with
  the delivery-center dialog and reading-pane report banner
  (`src/delivery.rs`); real-server DSN corpus proof still owed.
- ARC (2026-12-18, GUI Leap-26, crypto Leap-27): RFC 8617
  chain structural validation and advisory trust/sealing
  planners in `src/arc.rs`, reading-pane banner stays
  structural (stored mail has no raw bytes), and
  `src/arc_verify.rs` verifies rsa-sha256/ed25519-sha256
  signatures over a caller-supplied raw message + DKIM TXT
  records; real-server corpus proof still owed, so ARC never
  overrides DMARC here.
- Not yet released as a standalone download; .eml/mbox
  associations proposed only, nothing registered with any OS.

Leap-2 notes (2026-12-17): bounds above are enforced locally and
unit-tested, but not yet exercised against real servers or real
Windows/macOS filesystems; the 8-bit body path still sends to
servers that do not advertise 8BITMIME (BODY=8BITMIME is only
declared when advertised) by existing design; charsets beyond
the listed set still fall back to lossy UTF-8; agent `health`
is a library facade verb, bus wiring/catalog counts are owned
outside this crate and unchanged by Leap-2.

MIME corpus notes (2026-12-21): `tests/mime_hostile_corpus.rs`
pins RFC 5322/2045-2049 parse+generate round trips (groups,
comments, CFWS, digest defaults, transport padding, QP
generation, injection refusal). Still owed/honest: real-server
IMAP/SMTP interop and other clients importing our .eml/mbox;
multi-byte charset tables (Shift_JIS/GB18030/EUC-JP) fall back
to lossy UTF-8; duplicate singleton headers read first-wins
rather than being
rejected; a multipart with no/invalid boundary is preserved as
raw body text, not reconstructed.

Sync reconciliation notes (2026-12-21): UIDVALIDITY changes
relabel pending-move copies filed in other folders by
Message-ID and start a fresh modseq epoch; flag records are
modseq-ordered; duplicate local copies of one UID reconcile
together; IDLE events require a label naming that folder and
validity; vanished mailboxes are reported with local mail
kept. Still owed/honest: UID reuse inside one validity is
only detected on batched-header cycles (CONDSTORE/QRESYNC
records carry no Message-ID, so a reused UID there keeps the
old body until a header cycle); a pending move whose message
falls outside the sync window on a validity change loses its
stale label and becomes local-only until the server copy
re-enters the window; a move that landed on the server but
whose local label rewrite was lost (crash between MOVE and
persist) can still duplicate on the next destination sync;
real-server proof for all of the above is still owed.

Mailbox notes (2026-12-22): quoted-string local parts and
domain literals (IPv4, tagged IPv6, general `[tag:content]`)
parse and canonicalise in `src/mailbox.rs`, wired through
address lists, `Address::full()`, SMTP envelope validation,
contacts, and Sieve address parts. Still owed/honest:
real-server acceptance of quoted/literal envelope addresses;
general-literal content restricted to list-safe characters
(no parentheses/commas/semicolons/spaces); empty quoted local
parts and untagged `[::1]` refused by design; ASCII only in
this parser (SMTPUTF8 envelope path separate in
`src/protocol.rs`); account autodiscovery refuses literal
domains rather than looking them up.

SMTP submission-extension notes (2026-12-22, compose/outbox
half 2026-12-23): REQUIRETLS (RFC 8689), FUTURERELEASE
(RFC 4865), DELIVERBY (RFC 2852), MT-PRIORITY (RFC 6710)
and DSN (RFC 3461) are implemented at the protocol layer
in `src/protocol.rs` (`SmtpSendOptions`, EHLO limit
parsing, pre-`MAIL FROM` gates, receipt reporting,
mock-server tests) and now end to end: strict bounded
serialize/parse, persisted on `ComposeDraft` and
`QueuedMessage` (old stores load as plain; a corrupt
queued record parks as Failed with the reason named,
never a silent plain send), compose delivery chips
(DSN / Require TLS / Priority / Hold / Deadline,
`src/send_options.rs` form model, a11y labels), queueing
carries options draft -> outbox on the GUI, agent and
vacation paths, the SMTP drain sends exactly the queued
options, MT-PRIORITY also adds the RFC 6710 message
header at queue time, and JMAP submission refuses
non-default options by name leaving mail queued. Still
owed/honest: real-provider proof (advertisement variants,
server refusal codes for over-limit holds/deadlines,
REQUIRETLS behaviour across a real relay chain), compose
chip screenshots (Light/Dark/Glass), and DSN ENVID /
HOLDUNTIL / DELIVERBY trace have no dedicated GUI field
(they persist and send when set on the draft record).

IMAP search-extension notes (2026-12-22): ESEARCH (RFC 4731),
ESORT (RFC 5267), SEARCHRES (RFC 5182), SORT/THREAD
(RFC 5256, DISPLAYFROM/DISPLAYTO RFC 5957) are implemented at
the protocol layer in `src/imap_esearch.rs` + `ImapClient`
methods (capability-gated by name, bounded parsers,
mock-server tests). PARTIAL (RFC 9394) and FUZZY (RFC 6203)
landed 2026-12-22 in the same module: paged SEARCH/ESORT
return option (from-start and from-end ranges, NIL pages,
ALL+PARTIAL refused locally, CONTEXT=SEARCH/SORT spellings
honoured at the gate), `UID FETCH (PARTIAL ...)` header
pages with optional CHANGEDSINCE, `FUZZY (...)` criteria
wrapping, RELEVANCY scores and sort key (RELEVANCY without
FUZZY refused locally; matching stays server-defined).
Still owed/honest: sync/GUI wiring (plain `UID SEARCH` +
local sort/thread remain the live path; no paged/fuzzy GUI
surface), and real-server (Cyrus/Dovecot/Gmail) proof of
advertisement spellings, ESORT ALL ordering, saved-result
lifetime across SELECT/EXPUNGE, PARTIAL page stability
while the mailbox changes, and FUZZY relevancy behaviour.
IMAP access-extension notes (2026-12-22): BINARY (RFC 3516),
CATENATE (RFC 4469), MULTIAPPEND (RFC 3502), APPENDLIMIT
(RFC 7889), UNSELECT (RFC 3691), SAVEDATE (RFC 8514),
PREVIEW (RFC 8970), OBJECTID (RFC 8474) and STATUS=SIZE
(RFC 8438) are implemented at the protocol layer in
`src/imap_access.rs` + `src/protocol.rs` (capability-gated,
bounded parsers, mock-server tests). Still owed/honest:
sync/GUI wiring (attachment re-fetch still transfer-encoded
`BODY.PEEK`, filing still single APPEND, no preview/save-date
in the reading pane) and real-server proof (Cyrus/Dovecot/
Gmail advertisement and refusal variants).
IMAP URLAUTH notes (2026-12-23): RFC 4467 in
`src/imap_urlauth.rs` + `ImapClient` methods -- strict
RFC 5092 URL parse/build, `;EXPIRE=`, access identifiers,
batch `GENURLAUTH` with minted-ticket verification against
the request, `URLFETCH` with per-URL NIL, `RESETKEY`
revocation with `[URLMECH]` parsing, CATENATE minting via
`append_catenate_authorized`, and a read-gated stateless
agent `plan_urlauth` verb (bus catalog wiring owed).
Tokens are pawn tickets: redacted in Debug/logs/audit,
passwords in URLs refused by name. Still owed/honest:
no GUI surface, no BURL (SMTP) submission use, and
real-server proof (Cyrus/Dovecot advertisement, dummy-key
OK for invalid userids, RESETKEY/URLMECH variants).
IMAP NOTIFY notes (2026-12-22): RFC 5465 protocol support
in `src/imap_notify.rs` (event-group subscription model
with validation/normalisation, `NOTIFY SET [STATUS]` /
`NOTIFY NONE`, typed bounded parsing of the untagged
notifications incl. `NOTIFICATIONOVERFLOW`;
capability-gated, mock-stream tests). Still owed/honest:
sync/GUI still IDLE on the selected folder and poll the
rest (no NOTIFY-driven resync wiring, no GUI surface),
notifications arriving during other commands are not
routed out of the command loop, and real
Cyrus/Dovecot/Gmail proof (incl. overflow behaviour and
`selected-delayed` timing) is still owed.
IMAP Gmail/WITHIN/ID notes (2026-12-23): Gmail
`X-GM-EXT-1` (labels FETCH/STORE/SEARCH, `X-GM-MSGID`/
`X-GM-THRID` FETCH/SEARCH, `X-GM-RAW` search), RFC 5032
WITHIN (`OLDER`/`YOUNGER`), and RFC 2971 ID are
implemented at the protocol layer in `src/imap_gmail.rs`
+ `src/protocol.rs` (capability-gated by name, strict
modified-UTF-7 label codec, bounded parsers, mock-server
tests; ID announces product name/version/vendor only).
Still owed/honest: sync/GUI wiring (Gmail labels still
sync as folders, threading is still local, no label or
raw-search GUI surface, ID is not sent automatically on
connect), and real-Gmail proof (label encoding variants,
system-label set, `X-GM-RAW` refusal codes) plus
Cyrus/Dovecot WITHIN/ID proof.
IMAP MULTISEARCH notes (2026-12-23): RFC 7377 multimailbox
`ESEARCH IN (...)` is implemented at the protocol layer in
`src/imap_multisearch.rs` + `ImapClient::multisearch`
(source specifiers incl. `subtree-one`, `selected-delayed`
and reserved scope options refused by name, per-mailbox
TAG/MAILBOX/UIDVALIDITY correlators, SAVE only for
sole-`selected`, capability-gated, mock-server tests).
Still owed/honest: sync/GUI wiring (no cross-folder search
surface; selected-folder `UID SEARCH` remains the live
path) and real-server (Cyrus/Dovecot) proof of source
resolution, silent no-match mailboxes, and `[LIMIT]`
partial-result behaviour.
