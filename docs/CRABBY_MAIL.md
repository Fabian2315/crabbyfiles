# Crabby Mail backend

Local-first mail client core (`crates/crabby-mail`) on the Crabby
UI engine: pure Rust, own UI, no frameworks or webview, no
telemetry, no new dependencies. Credentials are refused on
plaintext transports and are never written to the local JSON
store or logged. A password lives in the session vault, is read
once from `CRABBY_MAIL_PASSWORD`, or — only on explicit opt-in —
is stored in the OS keychain (`src/keychain.rs`: freedesktop
Secret Service on Linux, Windows Credential Manager, macOS
Keychain; no file fallback on other platforms). OAuth refresh
tokens live in the OS keychain; access tokens stay in memory.

## Implemented

- **Local model**: accounts (password or OAuth auth method),
  folders (Inbox/Outbox/Sent/Drafts/Trash/Spam/Archive/custom),
  flags, labels, threading (References/In-Reply-To with subject
  fallback), search, rules, compose drafts with autosave state
  and server-copy tracking, JSON store on disk (older stores
  without the newer fields still load).
- **MIME**: header unfolding, RFC 2047 encoded-words, address
  lists, multipart walking with text extraction and attachment
  metadata, base64/quoted-printable, HTML-only mail shown as
  safe extracted text (no scripts, images, or link following).
- **IMAP** (RFC 3501 subset over the foundation TLS 1.3 client):
  STARTTLS with downgrade refusal, LOGIN and SASL XOAUTH2, LIST
  with special-use mapping, SELECT/EXAMINE, UID SEARCH (incl.
  `HEADER Message-ID` and UID ranges), header/body FETCH
  (`BODY.PEEK`, so sync never marks mail read), UID STORE flags,
  EXPUNGE / UID EXPUNGE, CREATE, APPEND with UIDPLUS
  `APPENDUID`, IDLE (RFC 2177), CONDSTORE (RFC 7162:
  `ENABLE CONDSTORE` with refusal fallback to
  `SELECT (CONDSTORE)`, HIGHESTMODSEQ/`[NOMODSEQ]`,
  `CHANGEDSINCE` flag fetch, conditional
  `UID STORE (UNCHANGEDSINCE m)` with `[MODIFIED uid-set]`
  conflict reporting), QRESYNC (RFC 7162: `ENABLE QRESYNC`,
  `SELECT (QRESYNC (...))` VANISHED (EARLIER) +
  changed-flag FETCH, `CHANGEDSINCE ... VANISHED`).
- **Incremental live sync** (`src/wiring.rs` cycle): multi-folder
  sync de-duplicated by UIDVALIDITY+UID label and Message-ID,
  with per-folder persisted state (UIDVALIDITY, HIGHESTMODSEQ,
  last UID). Flag changes come via QRESYNC or CONDSTORE
  `CHANGEDSINCE` when available, else one batched header
  FETCH per 50 known UIDs; a `[NOMODSEQ]` folder clears its
  stored modseq and uses the batched fallback. Messages another client expunged/moved are removed
  locally (labelled UIDs only; locally filed copies are never
  touched). A UIDVALIDITY change strips stale labels and
  re-matches by Message-ID instead of duplicating or deleting.
- **IDLE push**: one persistent connection per account (one
  login, DONE + re-IDLE rounds) triggers resync on new mail,
  with exponential-backoff reconnect and a labeled 5-minute
  polling fallback when the server has no IDLE. An auth
  failure mid-watch (expired OAuth token) triggers a sync
  cycle, which refreshes the token and respawns the watcher
  with the new credential instead of backing off forever.
- **APPEND wiring**: sent mail is filed to the server Sent
  folder through a persisted pending-append queue — failures
  back off and retry on later cycles, retries first search by
  Message-ID so a crash after a successful APPEND cannot file a
  duplicate, `[TRYCREATE]` creates the folder and retries, and
  the APPENDUID is labelled onto the local Sent copy. Changed
  compose drafts upload to server Drafts, replacing the
  previous server copy (APPEND + UID EXPUNGE when UIDPLUS is
  available).
- **SMTP submission**: EHLO, STARTTLS, AUTH PLAIN/LOGIN and
  AUTH XOAUTH2 (encrypted only), MAIL/RCPT with
  partial-rejection reporting, DATA with dot-stuffing, Bcc
  envelope-only, persistent offline outbox queue with
  retry/backoff that drains into Sent locally.
- **OAuth2** (`src/oauth.rs`, docs/CRABBY_MAIL_OAUTH.md):
  provider presets (Google/Microsoft/Yahoo), PKCE S256,
  loopback redirect listener, HTTPS token exchange/refresh/
  revocation over the foundation TLS client, proactive refresh
  before each cycle, `invalid_grant` -> sign-in-expired state.
  The account dialog offers provider sign-in only when a client
  id is configured (`CRABBY_MAIL_OAUTH_CLIENT_ID_<PROVIDER>`);
  Crabby has no registered client id embedded yet.

## Honest gaps

- No registered OAuth client IDs yet (project-owner
  registration task; Google also needs restricted-scope
  verification). Until then OAuth sign-in completes only with a
  user-supplied client id, and password/app-password auth is
  the default path.
- Keychain backends are mock/unit-tested (Secret Service value
  shapes, in-memory store); live Secret Service / Credential
  Manager / macOS Keychain round trips still need real-desktop
  verification. A locked keyring that needs an interactive
  unlock prompt surfaces as an honest error, not a prompt.
- APPEND uses RFC 7888 LITERAL+ / LITERAL- (4096-octet
  cap) non-synchronizing literals when advertised and
  synchronizes otherwise. No Sieve (rules run locally), no
  PGP/S/MIME.
  QRESYNC seq-match-data is never sent (known-UIDs form only).
  Local flag edits and permanent deletions are persisted as
  pending server changes and pushed on sync before importing
  (batched `UID STORE +|-FLAGS` deltas; `+FLAGS (\Deleted)` +
  `UID EXPUNGE`, refused without UIDPLUS with an import guard
  against resurrection). Per-message CONDSTORE modseqs are
  persisted (FETCH/QRESYNC/CHANGEDSINCE records, cleared on
  `[NOMODSEQ]`) and the flag push is conditional
  (`UNCHANGEDSINCE m`) when a modseq is known: a message
  another client touched first reports a conflict, adopts
  the server state, and keeps the local delta pending for
  the next cycle instead of silently overwriting. Without a
  modseq the push stays unconditional (last-writer-wins).
- TLS is the foundation TLS 1.3-only client; servers requiring
  TLS 1.2 fail the handshake. All protocol tests run against
  in-process loopback mock servers; no real-server interop has
  been verified yet.

## Whole-app completion (2026-12-17)

- **Multi-account**: account switcher panel (add / edit /
  switch); each account keeps its own folders, queue, pending
  changes and credential (keychain load on switch, previous
  credential dropped, IDLE watcher stopped). The active
  account persists in the store (`active_account_id`, absent
  in older stores) and opens on launch.
- **Import/export** (`src/interop.rs`): `.eml` export of the
  selected message and mbox export of the folder to
  ~/Downloads; `.eml`/mbox import from a local path in the
  smart panel (mboxrd `>From ` unescaping, `X-Status` flags,
  Message-ID dedupe, size/count caps, honest report).
  Export serializes the stored message, not the wire
  original; metadata-only attachments export as a labelled
  placeholder part, never invented bytes.
- **List-Unsubscribe** (RFC 2369/8058): header persisted on
  sync/import; mailto opens a prefilled draft, https links
  are shown and never fetched automatically (one-click POST
  included - no tracking behaviour). http targets are not
  offered.
- **Calendar invites**: `text/calendar` parts keep their
  bytes; the reading pane shows an invite card (summary,
  start, organizer, location) with Accept/Tentative/Decline
  opening an RSVP compose draft carrying a `METHOD:REPLY`
  calendar part. Nothing is sent by opening the draft.
- **Accessibility**: shared SuiteA11y wiring - every
  clickable control registered with name/role/state in Tab
  order (modals included), focus ring, Enter activation via
  the same click path, status announcements, semantics tree
  publishes clean in tests. No real screen-reader proof yet.
- **i18n** (`src/i18n.rs`): window chrome catalog in
  English/Spanish/French/German from `CRABBY_LOCALE` /
  `LC_ALL` / `LANG`. Sync status/error detail stays English
  for now - labelled, not machine-mangled.
- **Agent facade**: `list_accounts` / `set_active_account`,
  `export_message_eml` / `export_folder_mbox` (body grant,
  audited), `import_mail` (control + confirmation),
  `unsubscribe_actions`, `calendar_invite`,
  `create_rsvp_draft` (draft only). All 45 Mail facade
  verbs are bus-wired as of Leap-23, including
  `pgp_key_summaries`, `pgp_assess_message` (body grant),
  `pgp_import_key` (always confirms, sensitive, undo
  removes newly added keys) and `mailbox_quota`. Still no
  credentials, transport, permanent delete, or sync verbs
  in the facade.
- **Message safety** (`src/safety.rs`): attachment risk
  (executable/script/shortcut, double-extension and RTLO
  disguises, extension vs Content-Type mismatch, macro/archive/
  disk-image/html cautions), link heuristics (display-domain
  mismatch, userinfo-hidden host, IP/punycode/mixed-script
  hosts, shorteners, http credential links), and sender-spoof
  signals, each with reasons and a worst-risk banner level.
  Heuristic triage over metadata and visible text only: not
  antivirus, archives are not unpacked, links are never
  fetched or resolved. Read-receipt (MDN, RFC 8098) policy
  planner: never/ask/own-domain/always, list and auto-submitted
  mail always refused, draft builder only - nothing is sent.
  Agent facade: `assess_message_safety` (read, audited; body
  links only with the body grant). Reading-pane banner
  landed Leap-23: caution/dangerous mail banners above the
  OpenPGP/auth banners with expandable reason lines
  (sender/attachment/link), click + a11y toggle, localized
  title/details strings (en/es/fr/de); safe mail stays
  quiet. Heuristic only - still not antivirus.
- **IMAP quota** (`src/quota.rs`, Leap-15): RFC 2087 with
  RFC 9208 `QUOTA=RES-*` capabilities. Bounded no-panic
  `QUOTAROOT`/`QUOTA` parsing (unknown resources preserved,
  malformed lines refused whole), pressure classification
  (warning 80%, critical 95%, over), headroom/reclaim math
  (`STORAGE` KiB; `MESSAGE`/`MAILBOX` counts; other units
  never guessed), validated `SETQUOTA`. Client verbs
  `get_quota_root`/`get_quota`/`set_quota` refuse locally
  when quota is known unadvertised; server refusals surface.
  Sync refreshes the INBOX root best-effort when advertised
  and persists snapshots (stale after 24h); a quota failure
  is reported and never fails sync. Agent facade:
  `mailbox_quota` (read, audited; empty means unknown, never
  assumed ok; no live fetch). GUI quota surface landed
  Leap-23: accounts-panel strip with summary, pressure bar
  and staleness, unknown stated honestly (including JMAP
  accounts, whose quota is not fetched). No real-server
  proof yet.
- **CardDAV sync planning** (`src/carddav.rs`): RFC 6352
  discovery builders + bounded multistatus parser (DOCTYPE
  refused), RFC 6578 sync-collection / multiget / query
  REPORT builders, conditional PUT/DELETE (`If-None-Match` /
  `If-Match`) as host-transported `DavRequest` data with no
  credentials, persisted sync state (token/ctag/href/ETag/base
  hash), and a three-way planner (deletes opt-in only,
  incremental absence is not deletion, both-sides edits
  conflict). Downloaded cards apply with duplicate-e-mail
  refusal. No transport/auth/GUI or real-server proof yet.

DSN/MDN: `crates/crabby-mail/src/dsn.rs` parses RFC 3464 delivery-status and RFC 3798 disposition notifications (bounded) and plans follow-ups against the sent set; permanent failures are never auto-resent and delayed notices are never final. Library/planner only; GUI surface and real-server proof owed.

ARC: `crates/crabby-mail/src/arc.rs` parses RFC 8617 ARC header sets (AAR/AMS/ARC-Seal) and validates chain structure (instance sequencing, complete sets, cv= progression, From signed); trust and sealing planners are advisory only. No cryptographic signature verification, DNS, GUI banner, or real-server proof yet; a structurally valid chain is never treated as authenticated.

JMAP: `crates/crabby-mail/src/jmap.rs` is a bounded RFC 8620/8621 client planning layer (session/capability negotiation with https-only credential-free endpoints, method-call request/response with result references, /get /changes /query /set planners, Email/Mailbox/Thread/Identity parsing with keyword<->flag mapping preserving unknown keywords, EmailSubmission and VacationResponse plans, blob/event-source URL templates, StateChange + sync-round planning, push-subscription and SearchSnippet plans). Transport + GUI account type landed Leap-23 (`src/jmap_sync.rs`): HTTPS-only session discovery (redirects stay HTTPS, downgrade refused by name), Bearer token or Basic app-password auth (OAuth tokens always Bearer; the credential never appears in errors/logs and is never written to the mailbox file), requests pinned to the session's api/upload/download endpoints, Mailbox/get mapping onto local folders (role + custom, remote ids persisted), initial Email/query+get sync paging newest-first past 200 per mailbox (2000-per-mailbox cap, footer progress + cancel, Email state recorded only on complete paging so a cancelled/capped sync resumes next cycle), incremental Email/changes with destroyed-message removal and full resync on cannotCalculateChanges, attachment metadata with on-demand blob download, and send via blob upload + Email/import + EmailSubmission/set filed into Sent when the server offers the submission capability - otherwise refused by name and mail stays queued, never fake-sent; retries reuse the recorded imported draft (or find it in Drafts by Message-ID) and suppress a duplicate when a submission already exists. Account dialog has an IMAP/SMTP | JMAP segmented control (session URL derived from the email domain when blank, auth-mode cycle, endpoint note); switching type clears the other config on save. Leap-24 closed the remaining JMAP surface: local flag/move/delete edits queue persistently (coalesced, offline-safe) and push via Email/set with ifInState state checks - each edit is classified against the server's current object (already-applied, patch, destroy, or named conflict such as another client filing the mail elsewhere or a read-only account), refusals/conflicts stay queued with the reason, and a pending destroy cannot resurrect from the pull; deleted server mailboxes prune locally (pending-edit mail kept visible in Inbox); Quota/get (RFC 9425) feeds the accounts quota strip and the mailbox_quota agent verb (unlimited/non-Email quotas skipped, unknown never shown as ok); the Accounts panel vacation dialog reads/queues VacationResponse (cached vs queued always labeled, queued push state-checked, named refusal without the capability); new mail watches the session eventSourceUrl EventSource (HTTPS-only, StateChange resync) with labeled 5-minute polling fallback. Scripted-transport tests only; real JMAP server proof is owed (TESTING_BACKLOG Mail section).

## Leap-25: autodiscovery, rules manager, search, attachments (2026-12-19)

- **Autodiscovery** (`src/autodiscovery.rs`): account-dialog
  "Find settings" tries Mozilla autoconfig
  (`autoconfig.<domain>` then `/.well-known/autoconfig`) and
  Microsoft Autodiscover POX (`autodiscover.<domain>` then
  the domain), HTTPS only with hosts pinned to the address
  domain or a subdomain. Redirects must stay HTTPS and
  domain-pinned (max 3); one same-domain Autodiscover
  redirect hop is followed, cross-provider redirects are
  refused by name. No Authorization header or password is
  ever sent; the address rides in the autoconfig query /
  Autodiscover body as those protocols specify. XML is
  bounded (256 KiB, depth 32, 4096 nodes, 32 servers),
  DOCTYPE/entity declarations and undefined entities are
  refused, and plaintext or POP3 servers are recorded with
  warnings but never selected. Best IMAP (993 implicit TLS
  preferred) and SMTP (587 STARTTLS preferred) fill the
  form; OAuth2-only results warn. RFC 6186 SRV names are
  listed in the plan (queried live since Leap-26, below).
  Agent facade: `autodiscovery_plan` and
  `parse_discovery_document` are stateless, read-gated,
  audited, sensitive reads; live discovery stays GUI-only.
- **Rules manager**: Smart folders -> Manage rules opens an
  opaque modal to create/edit/delete (confirming second
  click), reorder, enable/disable, match all/any, and set
  stop-processing. The editor covers the first condition
  (from/to/subject/body/domain/label/attachment-name,
  has-attachment, unread/flagged, date before/at-after as
  Unix seconds) and first action (move to named folder,
  label, read/unread, flag/unflag, Archive, Trash); extra
  conditions/actions are preserved untouched and the dialog
  says so. The list pages 8 rules at a time. Dry run counts
  matches on the account and samples subjects, changing
  nothing.
- **Search depth**: operator queries (`from:`, `subject:`,
  quoted phrases, negation, `OR`, `has:attachment`,
  date clauses supported by the index) run through the
  inverted index intersected with the current folder/smart
  base and ranked; plain words keep substring behavior and
  malformed operator queries fall back to plain words. The
  index is rebuilt per operator query over the base set
  (no persistent index claim). Up to four custom saved
  searches persist in the mailbox JSON (strict versioned
  text record; corrupt record loads as none), appear in
  Smart folders, retain operator semantics when reopened,
  and delete only after a confirming second click.
- **Save all attachments**: reading pane button for 2+
  attachments saves every stored-bytes part to Downloads
  with existing filename sanitization/collision naming,
  reports total size, and names metadata-only parts as
  skipped (click each to fetch) and failures by name.
- New chrome strings are localized en/es/fr/de; detailed
  dialog notices remain English, consistent with existing
  partial-catalog practice. Live provider/desktop proof is
  owed in TESTING_BACKLOG.

## Leap-26: SRV, contacts/CardDAV, delivery/ARC (2026-12-19)

- **SRV autodiscovery** (`src/srv.rs`): when HTTPS
  documents yield nothing usable, Find settings queries
  `_imaps`/`_imap`/`_submissions`/`_submission`/`_pop3s`
  SRV records through a pure-Rust bounded DNS wire client
  using the nameservers in `/etc/resolv.conf` (named
  refusal when none; no guessed public resolver). UDP
  only, 3s timeout, max 32 answers, transaction/question
  validation, compression-loop protection, TC truncation
  refused by name (no silent TCP retry), NXDOMAIN = no
  records. No DNSSEC validation: answers are
  unauthenticated DNS, so hosts fill the form for user
  confirmation. SRV delegation means hosts are not pinned
  to the mail domain, but must be plausible hostnames;
  `.` means not offered; `_pop3s` is recorded but not
  selectable (POP3 protocol client exists in
  `crates/crabby-mail/src/pop3.rs`; account-setup wiring
  owed). Only the service name leaves the
  machine - never the address local-part or a credential.
- **Contacts** (persisted in the mailbox JSON as vCard
  text): sidebar Contacts opens an opaque modal with
  search, paging, editor (name/e-mail/phone/organization/
  groups/favorite; extra addresses and unmodelled vCard
  lines preserved), confirm-delete, Write (compose),
  vCard export to Downloads, vCard/CSV import by typed
  path (32 MiB cap, duplicate/invalid skipped and
  counted), and history suggestions loaded as a draft
  for review, never auto-added. Duplicate e-mail is
  refused, never silently merged.
- **CardDAV** (`src/carddav_sync.rs`): HTTPS only.
  Discovery principal -> addressbook-home-set ->
  collections; every href (discovered or listed) must
  resolve to the configured origin or sync refuses by
  name, so a hostile listing cannot redirect the
  credential. Authenticated redirects are not followed.
  The password is typed per sync, held only in dialog
  state and the worker, and never persisted or logged;
  config (server/username/collection/last sync/error/
  sync state) persists without it. Sync is a full
  addressbook-query listing into the existing three-way
  planner: uploads use conditional PUT, downloads apply
  locally, conflicts are reported and left untouched,
  deletes happen only with the explicit allow-deletes
  toggle, per-card failures warn and keep base state for
  retry. Incremental sync-token/CTag use is not wired;
  large-book cost is owed proof.
- **Delivery center + ARC** (`src/delivery.rs`): MIME
  import captures bounded `message/delivery-status` /
  `message/disposition-notification` parts and ARC header
  lines into the store (older stores default empty).
  Sidebar Delivery lists reports newest-first, matched
  against Sent recipients: delivered / delayed /
  fix-or-remove / review-before-resend / unmatched
  (possible forged or mismatched). Draft-to-failed needs
  a confirming second click and only opens compose;
  nothing auto-resends. MDN displayed is labeled display
  evidence, not proof of reading. Reading-pane banners
  summarize the report and the ARC chain structure
  (valid/broken/unparseable, sealers named); signatures
  are not cryptographically verified and a valid chain
  is never presented as authentication.
- **Agent facade**: `search_contacts`, `add_contact`,
  `update_contact`, `delete_contact` (always confirms),
  `delivery_reports`, `arc_assessment`, `carddav_status`
  (status only - no password/transport in the facade).
  All sensitive at the bus; audit details carry counts/
  ids only, never addresses. Undo restores via vCard
  snapshot. New chrome en/es/fr/de; detailed notices
  English. Live proof owed in TESTING_BACKLOG.

## Leap-27: CardDAV incremental + ARC verification (2026-12-19)

- **CardDAV incremental sync**: a stored sync token now
  drives RFC 6578 sync-collection rounds; changed members
  are fetched with addressbook-multiget (chunked, hrefs
  collection-pinned), 404 tombstones honour the
  allow-deletes toggle, and local edits upload conditioned
  on the base ETag so a racing server edit fails 412.
  Expired token (403 `valid-sync-token`), unsupported
  report, or a truncated reply falls back to a full
  listing by name (`full-fallback` in the notice); bare
  401/403 credential refusals never fall back. Full rounds
  read the collection sync-token/CTag before listing so
  later changes replay. The token advances only when the
  round applied with no conflicts or per-card failures.
  `carddav_status` reports `sync_token_stored` (boolean
  only, never the token) and `synced_entries`.
- **ARC cryptographic verification** (`src/arc_verify.rs`):
  RFC 8617 validation over raw RFC 5322 bytes - highest
  AMS body hash + header signature and every ARC-Seal,
  DKIM simple/relaxed canonicalization, `rsa-sha256` and
  `ed25519-sha256` via the foundation pure-Rust verifiers.
  `rsa-sha1` is refused by name; revoked (`p=` empty) and
  testing (`t=y`) keys never pass; a missing key or
  algorithm is `Unverifiable`, never a pass. Keys come
  from the caller or, only on explicit request, system
  DNS TXT lookups (unauthenticated, no DNSSEC). Stored
  mail has no raw bytes, so the reading-pane banner stays
  structural; a pass means the chain signatures verify,
  not that any sealer is trustworthy.
- **Agent facade**: `arc_verify` (sensitive, audited with
  verdict/counts only; raw message + optional
  `name=record` TXT records, `fetch_dns` opt-in).

## Leap-28: TNEF, DKIM verification, S/MIME (2026-12-19)

- **TNEF (winmail.dat)** (`src/tnef.rs`): Outlook's
  `application/ms-tnef` part is decoded at MIME import and
  expanded into the real attachments and body instead of
  an opaque `winmail.dat`. Message attributes (subject,
  body, dates, sender TRP), the MAPI property block
  (subject, plain/HTML body, `PR_RTF_COMPRESSED` via LZFu
  decompression + RTF-to-text, sender, display To/Cc), and
  attachment attributes + per-attachment MAPI props (long
  filename, MIME tag, content-id, hidden/embedded flags)
  are modelled. Attribute checksums are verified (a
  mismatch skips that attribute with a named warning);
  OLE/embedded-message attachments are named, never
  decoded or executed. Everything is bounded (input,
  attributes, attachments, RTF output) and truncation/
  mutation swept. The decode summary persists on the
  message and banners in the reading pane (en/es/fr/de
  chrome); a failed decode keeps the part as a plain
  attachment with the failure named.
- **DKIM verification** (`src/dkim_verify.rs`): every
  `DKIM-Signature` on caller-supplied raw bytes is checked
  cryptographically (RFC 6376 canonicalization shared with
  ARC, rsa-sha256/ed25519-sha256; rsa-sha1 refused,
  revoked/testing keys never pass, missing key =
  Unverifiable). Identity (`i=`) must sit in the signing
  domain, `t=`/`x=` are judged against the supplied clock,
  only `q=dns/txt` is supported, `l=` unsigned trailing
  body is flagged, and relaxed alignment with the From
  domain is reported separately (`pass-aligned` vs
  `pass-unaligned`) so a third-party signature is never
  read as a DMARC pass. Keys are caller-supplied or, only
  on explicit request, fetched over system DNS TXT
  (unauthenticated, no DNSSEC). Stored mail has no raw
  bytes, so the reading-pane banner stays the receiving
  server's verdict; a pass is not trust.
- **S/MIME** (`src/smime.rs`): CMS `ContentInfo` parsing
  for SignedData (certificate summaries: subject, issuer,
  serial, validity, key algorithm, self-signed fact;
  SignerInfo verification: `messageDigest` against the
  encapsulated or detached content, then RSA PKCS#1 v1.5 /
  ECDSA P-256 / Ed25519 over the signed-attributes SET OF;
  SHA-1/MD5 digests refused by name) and EnvelopedData /
  AuthenticatedData (recipient kinds and content
  encryption algorithm summarised). There is no trust
  anchor store, revocation check, or private-key handling:
  a verifying signature is reported as verifying against
  the embedded certificate with the chain not validated,
  and encrypted mail is never decrypted. At import an
  S/MIME part records a persisted summary + banner, stays
  as an attachment, and opaque signed content becomes the
  body when no text part exists.
- **Agent facade**: `dkim_verify`, `tnef_inspect`
  (base64 part, summarised only), `smime_assess` (base64
  DER, optional detached content). All sensitive reads,
  audited with verdict/counts only.

## Leap-29: ManageSieve, conversation threading, duplicates (2026-12-19)

- **ManageSieve** (`src/managesieve_client.rs`, RFC 5804):
  capability/banner parsing (SASL mechanisms, SIEVE
  extensions, implementation, version, STARTTLS), an
  AUTHENTICATE plan that only offers PLAIN/LOGIN over TLS
  or loopback (credentials are session-only, never stored
  or logged; LOGIN challenge prompts are classified, never
  echoed), and builders + response parsers for
  LISTSCRIPTS, GETSCRIPT, PUTSCRIPT, SETACTIVE,
  DELETESCRIPT, RENAMESCRIPT, CHECKSCRIPT and HAVESPACE,
  including literal framing, the NO/BYE error taxonomy,
  script name/size validation, and active-script tracking.
  The Server Scripts dialog (`src/leap29_gui.rs`) lists
  scripts with an active badge, supports view/edit,
  activate/deactivate-all, two-click delete, and a check
  result line; when no server session exists it says so
  plainly instead of implying a connection. No live
  ManageSieve server proof is claimed (TESTING_BACKLOG).
- **Conversation threading** (`src/thread_view.rs`, JWZ):
  the References/In-Reply-To graph is built with
  missing-parent placeholder nodes, cycles broken
  deterministically, and subject-based grouping used only
  when a message carries no threading headers. Threads
  flatten with depth and roll up unread, flagged and
  attachment counts; collapse/expand persists in the
  store. The message list gains a conversation toggle,
  threaded rows with message-count badges, and a thread
  summary header.
- **Duplicates** (`src/duplicates.rs`): exact Message-ID
  groups plus near-duplicates by normalized
  subject/sender/body hash, each group carrying a keep
  recommendation (the most complete copy). Nothing is
  ever auto-deleted: the review dialog lets the user pick
  the keeper per group and only a confirmed plan moves
  the rest to Trash. The agent verb is assess-only.
- **Agent facade**: `managesieve_plan`, `managesieve_parse`,
  `thread_grouping`, `duplicate_assess` (sensitive reads;
  thread/duplicate replies carry counts/rollups only).

## Leap-30: mailing-list actions, Autocrypt readiness, compose crypto plan (2026-12-19)

- **Mailing-list actions** (`src/leap30.rs`, RFC 2369/2919/
  8058): `List-Post`, `List-Help` and `List-Subscribe` are
  now parsed and persisted alongside the existing
  `List-Id`/`List-Unsubscribe`/`List-Unsubscribe-Post`.
  Angle-bracket targets are split correctly, mailto
  subject/body are percent-decoded and sanitised, HTTPS
  hosts are extracted with userinfo stripped for the
  confirmation display (so a disguised host confirms as
  the real host), HTTP and exotic schemes are shown as
  refused and never followed, and `List-Post: NO` is
  honoured. The reading pane shows a mailing-list banner;
  the Mailing list dialog lists draft/confirm/refused
  rows. Mailto actions open a reviewable compose draft.
  One-click unsubscribe builds the exact POST plan
  (URL, host, content type, `List-Unsubscribe=One-Click`
  body) and needs explicit confirmation of the exact
  host; the live POST is session-gated and is not sent
  from the dialog. Nothing is ever auto-unsubscribed or
  fetched automatically.
- **Autocrypt Level 1** (`src/leap30.rs` over the existing
  `pgp_surface` harvest/peer state): `Autocrypt` and
  `Autocrypt-Gossip` headers are summarised (addr,
  prefer-encrypt mutual/nopreference, fingerprint, user
  IDs, created/expiry, expired/revoked, self-signature and
  addr-match warnings). Secret keydata is refused by name
  and no private material is retained. Gossip summaries
  are collected only for actual To/Cc recipients. Peer
  state carries last-seen timestamps; freshness is
  fresh/stale (35 days)/future/unknown, and the readiness
  dialog flags mutual/nopreference/gossip-only/stale/
  missing per recipient. Harvested keys are unverified;
  presence is not trust.
- **Compose crypto plan** (`src/leap30.rs`): a
  per-recipient PGP/S-MIME readiness matrix
  (present/expired/missing/untrusted/revoked; S/MIME
  certificates are caller-supplied summaries because the
  crate holds no S/MIME certificate store, and an
  unexpired supplied cert is still untrusted because the
  chain is not validated), a sign-only vs encrypt+sign
  decision, downgrade recipients who block sending until
  plaintext is explicitly confirmed for them, a
  memory-hole-style subject-protection plan (outer
  subject `...`, inner `Subject` + `Protected-Headers`),
  and secret-free draft crypto state persisted on the
  draft. Actual PGP sign/encrypt uses the existing
  verified compose path; S/MIME compose is honestly
  labelled plan-only. The Compose crypto dialog shows
  the matrix, encrypt/subject-protection toggles, and the
  Confirm plaintext action when a downgrade is blocked.
- **Agent facade**: `mailing_list_assess`,
  `autocrypt_assess`, `compose_crypto_plan` (sensitive
  reads, assess/plan only; nothing fetched, followed,
  posted, signed, encrypted, or sent).

- **S/MIME certificates + signing construction**
  (`src/leap31.rs`): a public-certificate-only store.
  PEM (multiple blocks) and raw DER import parse subject,
  issuer, serial, validity, key algorithm, email SANs,
  KeyUsage, ExtendedKeyUsage and CA basic constraints.
  Any private-key PEM block refuses the whole import;
  private keys are never imported, stored, or logged —
  the signing key is referenced only by an opaque
  OS-keychain handle. Warnings cover expired,
  not-yet-valid, expiring-soon, wrong KeyUsage, missing
  emailProtection EKU, missing email identity and
  self-signed names; every assessment also states that
  the chain is not validated and revocation is not
  checked. Per-identity default certs and recipient
  lookup (preferring usable, then latest expiry) feed the
  Leap-30 compose readiness matrix from real store state.
  CMS SignedData construction (opaque
  `application/pkcs7-mime` and clear-signed
  `multipart/signed`) signs the DER signed-attributes set
  through a `CmsSigner` callback so the private key never
  enters the crate; tests round-trip construction through
  the existing `assess_smime` verifier (tampered content
  fails). The certificate manager dialog lists certs with
  validity badges and a signing-plan summary; live GUI
  signing stays plan-only until the host binds a keychain
  signer, and the plan names that exact missing piece.
  Demo certs (dummy SPKI, no private material) are
  labelled demo wherever shown.
- **Canned responses** (`src/leap31.rs`): a template
  library (four builtins) with categories and
  `{name}`/`{sender}`/`{subject}`/`{date}`/
  `{sender_email}`/`{my_name}`/`{my_email}`/`{greeting}`
  placeholders. Unknown placeholders are named at
  validation; rendering reports unknown placeholders and
  missing values instead of silently dropping them.
  Insert renders into a compose draft (subject replaced
  only when empty or explicitly requested; body appended)
  and never sends. JSON export/import validates each row
  and names skipped rows; the library persists in the
  mail store and is re-validated on load (corrupt state
  restores builtins). The GUI export action currently
  reports readiness/byte count; it does not write a file.
- **Snooze + follow-up reminders** (`src/leap31.rs` over
  the existing snooze/follow-up queues): one assessment
  merges both queues with an injected clock, JWZ thread
  sizes, and thread-aware reply detection (Message-ID/
  References matching plus a later same-thread message
  from someone else). States are upcoming/due/overdue/
  replied/resurfaced; resurfaced snoozes count toward the
  badge. The reminder dialog snoozes/unsnoozes only on
  explicit clicks. Nothing is ever sent automatically.
- **Agent facade (Leap-31)**: `smime_cert_list`,
  `smime_cert_assess`, `template_list`,
  `template_render_plan`, `reminder_assess`, `snooze_plan`
  (sensitive reads, assess/plan only) and
  `smime_cert_import`, `smime_cert_remove`, `snooze_apply`
  (sensitive, always-confirm). Certificate output never
  includes DER or key material.

## Leap-32: contacts completion, import/export, smart folders, diagnostics

- **Contacts** (`src/contacts.rs` + `src/leap32.rs`):
  `Contact.birthday`/`anniversary` (`ContactDate`, yearless
  allowed), `categories` distinct from groups, and
  `photo_ref` (URI modelled; binary PHOTO preserved
  verbatim in extra lines, never decoded). vCard
  import/export round-trips BDAY, ANNIVERSARY, CATEGORIES
  (union of groups+categories written; both parse back)
  and PHOTO. Groups: rename (refuses merging into an
  existing name), membership editing, compose expansion
  with address dedupe and named skips. Duplicates:
  field-level merge plan with conflict flags; apply takes
  explicit take-other choices and is always-confirm;
  planning mutates nothing. Birthday records come from
  real contacts (`contact_date_records`).
- **Import/export** (`src/leap32.rs` over `interop`):
  Content-Length-bounded mbox splitting with separator
  fallback, dry-run plan (validation, Message-ID dedupe,
  quarantine with reasons, caps), confirmed apply into a
  folder. Export folder/thread/selection to mbox or .eml
  set with manifest JSON (counts, bytes, FNV-1a integrity
  checksums — not a security hash). The GUI shows the
  manifest/dry-run before any write; agent verbs return
  plans/manifests only and write no files.
- **Smart folders** (`SmartFolderBook`, persisted in the
  store, re-validated on load): operator queries validated
  by the search parser, live counts, pinning, edit
  (built-ins refuse; duplicate first), duplicate, delete
  with confirmation, JSON import/export with per-row
  warnings. Leap-25 saved searches remain separate.
- **Diagnostics**: redacted account panel and report
  (address shown as first letter + domain; no credentials,
  no message content), quota/TLS honestly unknown when
  never recorded, error explanations with suggested fixes,
  and a DNS/TCP/TLS/auth connection-test *plan* — running
  it needs a live session and the vault credential, which
  the model never sees; steps are `planned`, never passes.
- **Agent facade (Leap-32)**: `contact_group_list`,
  `contact_merge_plan`, `mailbox_import_plan`,
  `mailbox_export_plan`, `smart_folder_list`,
  `smart_folder_assess`, `account_diagnostics` (sensitive
  reads, assess/plan only) and `contact_merge_apply`,
  `mailbox_import_apply` (sensitive, always-confirm).

## Leap-33: query editing, retention, source/print, identities

- **Smart-query editing + mailbox files GUI**
  (`src/leap33.rs` + `src/leap33_gui.rs`, `--view smartedit`):
  editable query with live validation against the search
  operators; the inline error names the bad operator and
  Save is refused while invalid; built-ins refuse edit.
  Import: path entry, dry-run report with quarantine rows
  and dedupe counts, confirmed apply bound to the dry-run
  file hash/byte length (a changed file refuses). Export
  writes mbox + `.manifest.json`; diagnostics export copies
  a redacted summary to the clipboard and writes a redacted
  report file. Existing targets always need a second
  confirming click; nothing overwrites silently.
- **Retention/archive policies** (`FolderPolicyBook`,
  persisted in the store, re-validated on load): per-folder
  age/size rules, legal hold (book list or `legal-hold`
  label), flagged/unread exemptions, drafts/outbox/trash/
  future-dated never affected, dry-run rows with verdicts,
  confirmed apply moves to Archive/Trash only and re-checks
  legal hold; never permanent delete, never auto-run;
  0-day/0-byte policies refused. JSON export/import
  re-validated. `--view retention`.
- **Source inspector + print** (`--view sourceprint`):
  headers reconstructed from stored fields with an explicit
  note that the raw RFC 5322 block is not retained;
  SPF/DKIM/DMARC summary from recorded results; redacted
  copy shortens addresses and strips Autocrypt key material
  and goes to the real clipboard. Print preview lists
  headers/body/attachments with a page estimate and exports
  escaped standalone HTML (no scripts/remote refs) with
  overwrite confirm; printing itself is the OS dialog.
- **Identities/signatures** (`IdentityBook`, persisted
  re-validated, `--view identities`): multiple identities
  binding display name, email, reply-to, signature and
  crypto default (none/S/MIME sign/encrypt/PGP sign/encrypt)
  with readiness linked to the S/MIME cert store and PGP
  default; signature preview via the existing Signature
  type; private-key material in a signature is refused and
  no private keys are stored. JSON export/import validated.
  GUI add creates a validated placeholder identity and cycles
  the crypto default; full field editing is via JSON import
  or the agent upsert verb.
- **Agent facade (Leap-33)**: `smart_query_validate`,
  `retention_policy_list`, `retention_dry_run`,
  `message_source_inspect`, `print_preview_plan`,
  `identity_list` (sensitive reads, assess/plan only, no
  file writes) and `retention_apply`, `identity_upsert`
  (sensitive, always-confirm).

## Leap-34: focus queue, waiting-on, attachment audit, forecast

- **Focused inbox** (`src/leap34.rs` + `src/leap34_gui.rs`,
  `--view focus`): deterministic explainable score over
  stored fields (unread/flagged/age/direct/list/auto-
  submitted/attachment/known-correspondent/action-subject),
  every point listed as a reason; snoozed mail (existing
  Leap-3 snooze queue) hidden until due. Batch actions
  archive (confirming click, Archive folder only)/flag/
  snooze-tomorrow/mark-read; never delete.
- **Waiting-on** (`--view waiting`): Sent mail older than
  3 days with no stored message citing its Message-ID in
  In-Reply-To/References; nudge is draft text copied to
  the clipboard (nothing sent), Watch adds a Leap-3
  follow-up reminder. Absence of a stored reply is not
  proof of being ignored, stated in the UI.
- **Attachment audit** (`--view attachaudit`): risky
  extensions, disguised double extensions (e.g.
  `invoice.pdf.exe`), 10 MiB+ large, duplicate groups by
  filename+size with wasted bytes. Name/size only; files
  are never opened or deleted.
- **Folder forecast** (`--view forecast`): per-folder
  message count, stored bytes, 30-day growth rate; quota
  ETA only when a quota is supplied/recorded, otherwise
  labelled unknown.
- **Agent facade (Leap-34)**: `focus_queue`,
  `waiting_on_list`, `attachment_audit`, `folder_forecast`
  (sensitive reads) and `focus_batch_apply` (sensitive,
  always-confirm, never delete).
