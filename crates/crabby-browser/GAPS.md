# Crabby Browser -- honest gaps

What this browser is not yet, stated plainly. README.md covers
what is real today; this file is the owed list.

## Engine / JS limits
- Programmatic scrolling landed (Chunk-2, 2026-12-18):
  `window.scrollTo/scrollBy/scroll` (numeric + options),
  live `scrollX/scrollY` synced with shell scrolling,
  `element.scrollIntoView` (block start/center/end/nearest
  over layout element offsets), and
  `documentElement/body.scrollTop/scrollLeft` read/write,
  clamped by the laid-out viewport overflow (a propagated
  `hidden` axis refuses, as in browsers). Element scroll
  boxes landed after that: `el.scrollTop/scrollLeft`
  read/write, `el.scrollTo/scroll/scrollBy` (numeric +
  options), shell-synced `clientWidth/clientHeight/
  scrollWidth/scrollHeight` with metric clamping, every
  window/element request queued in order for the shell
  (applied + relaid out same frame), and coalesced
  non-bubbling `scroll`/`scrollend` events (capture
  ancestors see them; `onscroll` property handlers work on
  elements/window/document) at load/dispatch checkpoints
  for programmatic and shell wheel/drag/keyboard scrolls.
  Still owed: smooth scroll animation (behavior accepted,
  applied instantly, so `scrollend` fires at the same
  checkpoint), forced layout on metric reads (metrics are
  0 until the shell's first layout sync), `scrollIntoView`
  scrolling ancestor scroll boxes (page only today), and
  the Light/Dark/Glass trio for a scroll fixture.
- Cookies: curated Public Suffix List subset
  (`src/public_suffix.rs`, exact/wildcard/exception rules,
  private suffixes like `github.io`, US state second-level)
  drives same-site and `Domain=` rejection; CHIPS
  partitioned cookies (`Partitioned; Secure`, schemeful
  top-level-site key, persistence v3 with v1/v2 read compat)
  store/send under the third-party block only within their
  partition. Schemeful same-site landed (2026-12-22): the
  site is (scheme, registrable domain) end to end (engine
  plumbs the initiator/client scheme into the jar), so an
  http top level embedding https on one domain is cross-site
  (Strict withheld, third-party block applies) and vice
  versa; the Lax-Allow-Unsafe grace is modeled (Lax-by-default
  cookies only, 2 minutes from set/refresh, cross-site
  top-level unsafe-method navigation; explicit `SameSite=Lax`
  never); a top-level navigation target is first-party for
  the third-party block (previously Lax navigation cookies
  were refused wholesale under the default block, and form
  POSTs carried no initiator, so Strict rode cross-site
  posts -- both fixed, `fetch_request_from`). Still owed:
  full upstream PSL refresh (unlisted multi-label registries
  fall back to last-two-labels), partitioned
  `document.cookie` in cross-site iframes (no iframe model),
  a trustworthy-localhost scheme exception (http vs https on
  localhost counts cross-site today), pre-v3 profile files
  lose the Lax grace (set time was not recorded; fail-closed)
  and pre-schemeful CHIPS partitions do not match the new
  schemeful keys (those cookies simply stop being sent until
  re-set), and real-Windows proof of the cookie path.
- Redirects/cache (2026-12-21 depth): 20-hop cap (fetch
  spec), 303/301/302 method rewriting per spec (only POST
  becomes GET on 301/302; PUT/PATCH/DELETE keep method+body),
  entity headers dropped with the body, Authorization/
  Proxy-Authorization/Range/If-Range stripped cross-origin,
  fragment inheritance, cached permanent redirects followed
  through the same guards, cacheable statuses beyond 200
  (203/204/300/301/308/404/405/410/414/501), repeated
  Cache-Control/Vary lines combined, Age/Date corrected-age
  freshness, heuristic cap 24h, authorized GETs neither
  served from nor stored in cache, unsafe-method
  invalidation incl. same-origin Location/Content-Location.
  Cache directives depth (2026-12-22): RFC 5861
  `stale-while-revalidate` (serve stale with `Warning: 110`,
  then revalidate synchronously before returning -- fetch is
  synchronous, so no background thread; the next request
  gets the refreshed entry) and `stale-if-error` (transport
  failure or 500/502/503/504 only, `Warning: 111`, never
  masking a 4xx), both forbidden by `must-revalidate` /
  response `no-cache`; request `Cache-Control`
  (`no-store`/`no-cache`/`max-age`/`max-stale`/`min-fresh`/
  `only-if-cached`, legacy `Pragma: no-cache`); fetch()
  cache modes (`default`/`no-store`/`reload`/`no-cache`/
  `force-cache`/`only-if-cached`) wired through the JS
  `fetch()` init and `Request`, with GET/HEAD fetch() now
  using the HTTP cache; RFC 9111 section 3.5 authorized
  store/reuse exceptions (`public`/`s-maxage`/
  `must-revalidate`); fresh `immutable` entries survive
  reload; HEAD responses update/remove the stored GET entry
  without creating one; cache-entry disk format v2 tail
  (v1 entries still load, fields re-derived from headers).
  Multi-variant `Vary` + `Age` synthesis (2026-12-22):
  several stored responses per URI selected by the stored
  selecting request-header values (RFC 9111 4.1; engine
  passes the effective headers as sent -- Accept by kind,
  Accept-Language, Origin/Referer, custom fields -- while
  Cookie/Authorization never enter the cache layer), most
  recent suitable variant wins, per-variant
  freshness/revalidation/HEAD/no-store/authorized-reuse,
  unsafe-method invalidation drops every variant, caps of
  8 variants/URI, 16 selecting fields, 1 KiB selecting
  values (labeled), `Vary: *` and credential-field `Vary`
  (`Cookie`/`Authorization`) never stored and purge the
  URI's variants fail-closed, disk format v3 tail records
  the secondary key (v1/v2 entries load; a recorded key
  that does not match the stored `Vary` header, a
  credential key, or trailing junk refuses the entry;
  non-varying entries keep their legacy file name), and
  served entries carry a synthesized `Age` (corrected
  initial age + resident time) instead of replaying the
  stored value. Still owed: background (async)
  stale-while-revalidate revalidation, and real-Windows
  proof of the whole network path (TLS
  root-store fix landed earlier is still not
  real-Windows-proven).
- WebSocket protocol model landed (2026-12-22,
  `src/websocket.rs`): RFC 6455 client handshake (request
  build, accept verification, subprotocol selection, any
  selected extension refused since none is offered), frame
  codec + streaming decoder (masking rules, minimal lengths,
  RSV/reserved-opcode/control rules, over-cap declared
  lengths fail on the header), message reassembly (UTF-8,
  close rules), WHATWG URL/subprotocol/`close()` rules,
  mixed-content block, and the ready-state/`bufferedAmount`
  state machine with automatic pong/close echo. Still owed:
  the JS `WebSocket` constructor and live socket wiring
  (event delivery needs checkpoint integration with the
  synchronous interpreter plus a non-blocking transport
  beside synchronous fetch; `binaryType`/`bufferedAmount`
  JS surface comes with it), `permessage-deflate` and any
  other extension, handshake redirect following, cookies on
  the handshake from the jar at connect time (the request
  builder accepts a computed `Cookie:` value; nothing calls
  it live yet), and real-server/real-Windows proof. Message
  cap is a labeled 16 MiB subset limit (fail 1009).
- Image submit buttons submit click coordinates
  (`name.x`/`name.y`, bare `x`/`y` unnamed, keyboard centre)
  through forms + shell wiring.
- Own HTML/CSS engine slice, not the full web platform:
  complex sites will not render like Chrome/Firefox. No
  transforms on main yet; flex/grid, `@media`/`@supports`/
  `@layer`/`@container` are subsets/approximations (see
  README).
- CSS transitions/animations core landed (Leap-20,
  `src/css_anim.rs`) and the paint-loop clock landed
  (Leap-21, `src/anim_clock.rs`): the shell ticks a retained
  runtime before each page layout at a 16ms cadence while
  anything is active (single wake at a long delay's end,
  idle pages cost no frames), sampled values drive real
  layout/paint (width/height/min/max/margin/padding/
  offsets/font-size/line-height/opacity/color/background/
  border-width/color/gap/flex-grow/z-index/visibility),
  transitions trigger on base computed-value changes with
  spec reversing and cancellation, pause freezes/resumes,
  spec changes restart, `display: none` cancels, and
  animation/transition events dispatch into the page realm
  (`--page cssanim` fixture, `CRABBY_BROWSER_ANIM_MS` pins
  a frame). The Web Animations API landed in Leap-22
  (`src/web_anim.rs` + JS facades): `element.animate`
  (array/property-indexed keyframes, offset distribution,
  composite add/accumulate, iteration-composite),
  `Animation`/`KeyframeEffect` constructors,
  `document.timeline`, `getAnimations`, play/pause/cancel/
  finish/reverse/seek/rate, `commitStyles`/`persist` with
  auto-removal, finish/cancel events and promises, sampled
  by the same clock between CSS animations and transitions
  (`--page webanim` fixture). Still owed there: CSS
  animations/transitions reflected as
  `CSSAnimation`/`CSSTransition` in `getAnimations`,
  scroll/view timelines, pseudo-element targets, pending
  play/pause tasks (`pending` is always false, `ready`
  already resolved), detached-target painting, and the
  Light/Dark/Glass trio for `--page webanim`. `transform` is not
  modeled on main yet so transform keyframes sample but do
  not move boxes; `::before`/`::after` animations are not
  clocked; percentage-vs-px interpolation is same-unit
  only (no reference box at sample time); element identity
  is the child-index path, so sibling-shifting DOM
  mutations can hand an animation to another element;
  iteration events coalesce to one per tick; a backgrounded
  page freezes and reconciles in one tick on return;
  `@keyframes` inside conditional group rules collected
  unconditionally. Light/Dark/Glass screenshot trio for
  `--page cssanim` owed (no screenshot sweep in bundle).
- JavaScript is a subset interpreter (classes/modules/regex/
  async slices); many web apps will not run, heavy JS sites
  may render partially. Not Chrome/Firefox parity, and not
  claimed as such anywhere.
- Hostile-page caps are labeled subset limits, not spec
  behaviour: weighted JS parse-depth budget (about 190 nested
  blocks/assignments, 70 nested parens; parsing runs on a
  dedicated 16 MiB-stack thread), per-activation
  eval/exec nesting caps, expression-chain cap, DOM depth
  256 on appendChild with cycle rejection, cyclic
  JSON.stringify throws TypeError, regex group nesting 64 /
  matcher frames 384 (simple repeats iterative), media
  condition nesting 32, `@supports` group nesting 32
  (`not`/`and`/`or` chains iterative), media `calc()`
  factor nesting 32, selector combinator chains 64,
  32,768 CSS rules / 4,096 declarations per block, and
  250,000 HTML elements per document. Past a cap the page
  degrades or the script errors; it must not abort the
  process. Deep acyclic JS values drop iteratively; cyclic
  values still leak (no GC).
- Print paginates reader text extraction: layout/images not
  reproduced, no OS print spooler, non-Latin-1 becomes `?`.
- Service workers run (Leap-17/18/19: register/install/
  activate, Cache Storage, fetch interception, persistence,
  clear-data, live clients, postMessage with transferred
  MessageChannel ports, `statechange`/`updatefound` firing,
  background sync, navigation preload, retained killable
  realm) but dispatch is synchronous on the calling thread.
  Leap-19 lands the payload half of the worker-thread
  prerequisite (message payloads are an owned `Send` clone
  graph, `src/message_clone.rs`); the interpreter value
  model itself is still `Rc`-based, so no worker thread is
  claimed. Message delivery runs at synchronous
  drain/checkpoints (load finish, page-event dispatch,
  register/postMessage/startMessages return, worker-event
  drain), queues/tasks/ports/channels are bounded, array
  holes clone as `undefined`, and some host objects without
  a type marker clone as plain objects instead of throwing.
  No push, periodic sync or notifications (absent APIs).
  No WebRTC/media capture, no sync account,
  no password manager.
- Extensions: the manifest model landed (2026-12-22,
  `src/extensions.rs`): MV2/MV3 `manifest.json`
  parse/validate with all diagnostics collected, Chrome
  match patterns + glob matching, and a permission-risk /
  host-access install-consent inventory, over a strict
  bounded JSON parser (duplicate keys refused). The package
  layer landed on top of it (2026-12-22,
  `src/extension_package.rs`): CRX3 header parse with
  RSA/ECDSA proof verification over the signed data,
  `crx_id` binding and extension-ID derivation, legacy CRX2
  (SHA-256 signatures verified; SHA-1-era signatures are
  reported unverified and not installable), plain-zip
  sideload packages (ID from the manifest `key` when
  present), a bounded zip reader (zip64, self-extracting
  prefix shift, stored/deflate, CRC-32, encrypted/symlink/
  traversal/duplicate/case-collision refusal, entry/size/
  ratio caps), manifest cross-checks (root `manifest.json`,
  every referenced file present, declarativeNetRequest
  rulesets loaded and validated from the package,
  `_locales` `__MSG_` name/description resolution), and a
  contained unpack-to-directory writer. The
  installed-extension registry landed on top of the package
  layer (2026-12-22, `src/extension_registry.rs`):
  consent-gated install/update/uninstall (unsigned opt-in,
  downgrade/vetting-downgrade refusal, escalation warnings),
  enable/disable, optional permission/host grant+revoke
  (revoked host access survives updates), static-ruleset
  enablement, atomic dynamic/session rule updates,
  cross-extension evaluation with per-extension permission
  and host-access enforcement (suppressed-rule reporting,
  modifyHeaders merged across extensions, per-tab
  allowAllRequests grants), permission-gated matched-rule
  feedback, content-script/web-accessible/`chrome-extension://`
  queries, and bounded persistence that re-validates on
  load. The compiled rule index landed on top of the
  registry (2026-12-22, `CompiledRuleIndex` in
  `src/declarative_net.rs`): every pool (enabled static,
  dynamic, session) is bucketed by positive
  `requestDomains`, by a required literal substring of its
  `urlFilter`/`regexFilter` in an Aho-Corasick automaton, or
  always-checked when neither discriminates (no filter,
  sub-3-char literal, regex with no provably required
  literal, index-cap overflow); evaluation narrows to a
  candidate superset in original pool order and still runs
  the full condition check on each candidate, so decisions,
  suppressed reporting, and truncation are identical to the
  linear scan (differentially tested, seeded + hostile;
  30,000-rule pools narrow to a handful of candidates). A
  pool mutated behind its index is fingerprint-detected and
  re-indexed on next evaluation. Still owed: everything
  that makes an extension run
  load. Per-extension storage isolation landed on top of
  the registry (2026-12-22, `src/extension_storage.rs`):
  the `chrome.storage` model -- local/sync/session/managed
  areas keyed by validated extension ID (one extension can
  never read, overwrite, exhaust, or enumerate another's
  data), Chrome quotas (local/session 10 MiB, sync 100 KiB
  / 8 KiB per item / 512 items) and sync write-rate limits
  (120/minute, 1800/hour), all-or-nothing batches with
  `onChanged`-shaped change records, `get` defaults /
  `getKeys` / `getBytesInUse`, managed read-only policy
  area, session memory-only with trusted-context access
  levels, `storage`/`unlimitedStorage` permission gating,
  and bounded persistence re-validated on load (session
  data and the sync write-rate log excluded; sync is
  stored locally, no account-sync transport). Still owed:
  everything that makes an extension run
  -- content-script injection, background service-worker
  hosting, the `chrome.*`/`browser.*` API surface
  (including dispatching it into the storage model),
  options/popup/action UI, update checks, an
  install/consent UI driving the
  load. The content-script injection planner landed on top
  of the registry query (2026-12-22,
  `src/content_script_injection.rs`): deterministic
  phase/frame/extension ordering over a tab frame tree
  (`document_start`/`end`/`idle`, CSS before JS per entry),
  `all_frames` gating, `match_about_blank` /
  `match_origin_as_fallback` creator-URL inheritance for
  about:/srcdoc/data:/blob: frames, restricted-scheme and
  file-access refusal, granted-host-access gating with
  named skip reasons, ISOLATED/MAIN worlds (manifest
  `world` + `match_origin_as_fallback` now parsed), the
  `chrome.scripting` dynamic-registration model
  (register/update/unregister/get, `persistAcrossSessions`,
  bounded persistence re-validated on load), one-off
  `executeScript`/`insertCSS` planning (host-access or
  `activeTab` gating; function injection refused by name),
  and navigation lifecycle records (new document re-injects,
  same-document does not, failed steps release for retry).
  Still owed: everything that makes an extension run
  -- executing planned injections in a real isolated-world
  runtime, background service-worker
  hosting, the `chrome.*`/`browser.*` API surface,
  load. The background-host lifecycle model landed on top of
  the manifest `background` declaration (2026-12-22,
  `src/extension_background.rs`): MV3 service-worker / MV2
  event-page / MV2 persistent-page state machine with
  generation-tagged incarnations (stale completions refused),
  install/update unconditional wake, `runtime.onStartup`
  wake only for synchronous listeners (persistent pages
  always start), synchronous-top-level listener registration
  as the wake rule over a permission-gated known-event
  catalog (async registration named non-waking), bounded
  queued delivery while starting, 30s idle termination and
  5-minute MV3 max lifetime (activity extends idle only,
  persistent pages exempt), start-timeout/failed-start/crash
  exponential backoff with crash-loop quarantine lifted by
  update or reset, enable/disable/uninstall/update/shutdown
  transitions with named skip reasons, and bounded
  persistence re-validated on load (running contexts restore
  stopped). Still owed: everything that makes an extension
  run -- content-script injection, executing the planned
  background incarnations in a real runtime, the
  `chrome.*`/`browser.*` API surface,
  options/popup/action UI, update checks, per-extension
  storage isolation, an install/consent UI driving the
  registry, wiring registry decisions into the live fetch
  path (evaluation returns a decision; nothing is blocked
  or rewritten yet), and `_metadata/` verified-contents proof
  checking (inventoried with a warning today). Inspecting,
  load. The update-check model landed beside the registry
  (2026-12-22, `src/extension_update.rs`): manifest
  `update_url` check planning (single + batched `x=id...`
  request URLs, https-only with a local-http development
  exception, credential/fragment/backslash/pre-existing-`x=`
  refusal), a strict bounded `gupdate` XML manifest parser
  (DOCTYPE/CDATA/processing-instruction/unknown-entity/
  duplicate-attribute/duplicate-appid refusal, invalid
  appids skipped and counted), the offer decision engine
  (equal/downgrade refusal, `codebase` re-validated,
  `hash_sha256`/`size` validated and size capped by the
  package cap, `prodversionmin` deferral, downloaded-package
  verification against the offer), and check scheduling
  (periodic interval with deterministic jitter, exponential
  failure backoff, manual-check throttling, declined-version
  suppression, bounded persistence re-validated on load).
  Still owed: everything that makes an extension run
  hosting, the `chrome.*`/`browser.*` API surface,
  options/popup/action UI, per-extension
  storage isolation, an install/consent UI driving the
  or rewritten yet), a compiled rule index (evaluation is a
  linear scan), and `_metadata/` verified-contents proof
  checking (inventoried with a warning today). The
  update-check model likewise decides only: nothing fetches
  the planned request, downloads a `codebase`, or installs
  an offer yet (that wiring, a store/Omaha-protocol-3
  client for extensions without an `update_url`, the
  `chrome.runtime.requestUpdateCheck` JS surface, and
  rollback/differential updates are still owed; interval,
  backoff and manual-throttle constants are labeled subset
  choices, not Chrome-exact). Inspecting,
  unpacking, or registering a package executes nothing. The
  action/popup/options/side-panel UI state model landed
  beside the registry (2026-12-22,
  `src/extension_action.rs`): global vs per-tab overrides
  for title/popup/icon/enabled/badge text and colors over
  the manifest defaults (explicit popup clearing distinct
  from never-set, so `onClicked` vs popup is a real state),
  page-action per-tab visibility, per-tab reset on
  navigation (side-panel per-tab options survive it, die
  with the tab), click dispatch in Chrome's order
  (hidden/disabled, `openPanelOnActionClick`, popup, queued
  `onClicked`), one-popup sessions clamped to Chrome's
  25x25..800x600 bounds with focus-loss/navigation close,
  options-page embedded vs open-in-tab decisions with
  focus-existing (the manifest model now retains
  `options_ui.open_in_tab` and `side_panel.default_path`,
  and the package layer cross-checks the panel page),
  `sidePanel`-permission-gated default/per-tab panel
  options, panel behavior and per-window panel sessions
  whose content follows the active tab, and toolbar
  pinning/order with bounded persistence re-validated on
  load (runtime badge/title/popup state is not persisted,
  as in Chrome; title/badge/per-tab caps and the default
  badge background are labeled subset choices, and manifest
  `default_icon` sizes are lost by the manifest model so
  those icons carry unknown size). Still owed on this
  surface: shell rendering of toolbar buttons/popups/
  options/side panels (Light/Dark/Glass), executing those
  pages, `setIcon` imageData, and the `chrome.*` dispatch
  into the model. The context-menu/command backing model
  landed 2026-12-22 (`src/extension_menus.rs`):
  per-extension `contextMenus` registry (create/update/
  remove/removeAll, normal/checkbox/radio/separator, parent
  trees with cycle/depth refusal, contexts incl.
  action/page_action/browser_action/tab, document/target
  URL match patterns, `%s` selection substitution, radio
  exclusivity/checkbox toggling, MV2 `onclick` vs MV3
  `onClicked`), deterministic render plan with Chrome's
  extension-submenu grouping, click dispatch with full
  `OnClickData`, manifest `commands` retained in full with
  shortcut parsing/validation, four-suggested cap,
  cross-extension conflict detection, user remaps,
  `commands.getAll` shaping, onCommand/`_execute_*`
  dispatch planning, dispatch wiring for
  `contextMenus.create/update/remove/removeAll` and
  `commands.getAll`, and bounded persistence re-validated
  whole on load. Still owed there: shell rendering of the
  menu plan (Light/Dark/Glass), a native key listener, and
  executing extension handlers. The bookmarks backing model
  landed 2026-12-22 (`src/extension_bookmarks.rs`): one
  profile-global `chrome.bookmarks` tree (permanent root /
  Bookmarks bar / Other / Mobile folders, stable string
  IDs, `parentId`/`index` ordering, `dateAdded` /
  `dateGroupModified`), create/update/move/remove/
  removeTree, get/getChildren/getRecent/getSubTree/
  getTree/search (free-text token-AND and exact
  `{title, url}` query objects), policy-managed
  `unmodifiable: "managed"` nodes extensions cannot touch,
  import-bracket event suppression
  (onImportBegan/onImportEnded), onCreated/onRemoved/
  onChanged/onMoved/onChildrenReordered deliveries
  broadcast to every listening extension through the
  dispatch core, a bridge to/from the flat
  `library::Bookmarks` shell model (import dedupes by URL),
  and bounded persistence re-validated whole on load (API
  host state v3; v1/v2 states still load). Still owed
  there: the shell bookmarks page adopting the tree (it
  still reads the flat library model), executing extension
  handlers, sync transport, and `javascript:` bookmarklets
  (refused by the library model's click-to-run rule, a
  labeled subset choice).
  The declarativeNetRequest static-ruleset model landed on top
  of the manifest model (2026-12-22,
  `src/declarative_net.rs`): ruleset parse/validate with
  collected diagnostics, Chrome `urlFilter`/`regexFilter`
  matching, all six actions, priority + action-precedence
  evaluation, redirect transform/regex-substitution
  resolution, and merged modifyHeaders ops.
  The `chrome.*`/`browser.*` API dispatch core landed above
  those models (2026-12-22, `src/extension_api.rs`): a
  120+-entry catalog gated by permission, manifest version,
  and caller context (content scripts restricted to the
  Chrome subset, external pages only to
  `externally_connectable` targets), MV3 promise vs MV2
  callback/`lastError` shaping, real dispatch into storage
  (with `storage.onChanged` deliveries),
  declarativeNetRequest dynamic/session/static/matched-rules,
  permissions contains/getAll/request-plan/remove,
  runtime identity/manifest/`getURL` plus sendMessage/
  connect port routing with sender validation, alarms
  scheduling/firing, action/browserAction/pageAction
  per-tab state with click planning, i18n predefined
  messages, tabs messaging, contextMenus/commands, and
  bookmarks (profile-global tree, events broadcast to all
  listeners); namespaces without a
  backing model (cookies, history, downloads,
  notifications, webNavigation, webRequest,
  messages, tabs messaging, and (2026-12-22,
  `src/extension_cookies.rs`) `cookies.get`/`getAll`/`set`/
  `remove`/`getAllCookieStores` into a backing model over
  the real jar: normal + incognito stores, host-access
  gating per granted match pattern, domain/path/secure/
  session/name filters, CHIPS `partitionKey`, `sameSite`
  incl. `unspecified`/`no_restriction`, host-only vs domain
  cookies, expiration/session shaping, `onChanged` change
  planning (explicit/overwrite/expired_overwrite/expired/
  evicted) gated per listener extension, a tab-to-store
  registry, and bounded persistence re-validated on load
  with incognito never persisted. The `chrome.history`
  backing model landed next (2026-12-23,
  `src/extension_history.rs`): per-URL HistoryItems and
  per-navigation VisitItems with all eleven transition
  types, typed counting, referring-visit chains,
  token-AND search with Chrome's 24-hour/100-result
  defaults, getVisits, addUrl, deleteUrl, deleteRange
  (partial ranges decrement counts; emptied items are
  named in onVisitRemoved), deleteAll (`allHistory`
  shaping), onVisited/onVisitRemoved deliveries gated per
  listener extension, incognito visits never recorded,
  seeding from the library history with counts preserved,
  cap eviction/pruning, and bounded persistence
  re-validated whole on load. Namespaces still without
  a backing model (bookmarks, downloads,
  notifications, webNavigation, webRequest,
  management, identity, scripting, tabs/windows inventory,
  with incognito never persisted. Namespaces still without
  a backing model (history, bookmarks, downloads,
  with incognito never persisted. The `chrome.downloads`
  backing model landed above the dispatch core (2026-12-23,
  `src/extension_downloads.rs`): a profile download-history
  registry shared by `downloads`-permission extensions
  (browser-initiated downloads included, initiator recorded
  as `byExtensionId`/`byExtensionName`, incognito items
  session-only), `download` URL/filename/method/header/body
  validation (http/https/data/blob only, credentials and
  traversal refused, segments sanitized), uniquify/
  overwrite/prompt conflict handling with save-as prompts
  parked for the shell, `onDeterminingFilename` suggestion
  arbitration (first valid suggestion wins, server name as
  fallback), pause/resume/cancel lifecycle with all Chrome
  danger types and interrupt reasons, shell progress/
  redirect/response/completion/interruption hooks returning
  `DownloadDelta`-shaped `onChanged` records, two-step
  `acceptDanger`, full `DownloadQuery` search (regexes,
  time windows, byte bounds, multi-key `orderBy`, limit),
  erase (history only, live items skipped), removeFile,
  open/show/showDefaultFolder/getFileIcon/setShelfEnabled
  as shell plans (`downloads.open`/`downloads.ui` gated),
  `onCreated`/`onChanged`/`onDeterminingFilename`/
  `onErased` deliveries gated per listener extension, and
  bounded persistence re-validated on load (incognito
  never persisted; live transfers restore interrupted/
  `USER_SHUTDOWN`). Namespaces still without
  a backing model (history, bookmarks,
  notifications, contextMenus, webNavigation, webRequest,
  management, identity, scripting,
  and the rest of the catalog) refuse by name after gating.
  The `chrome.tabs`/`chrome.windows`/`chrome.tabGroups`
  backing model landed (2026-12-23,
  `src/extension_tabs.rs`): window/tab/group inventory
  with pinned/active/highlighted invariants, incognito
  separation (tabs cannot move across it, incognito is
  hidden from extensions without incognito access and
  never persisted), create/update/move/duplicate/reload/
  discard/highlight/group/ungroup/query (url/title filters
  need the `tabs` permission; sensitive Tab fields shape
  only with `tabs` or granted host access), zoom +
  zoom settings, per-tab back/forward stacks, windows
  get/getCurrent/getLastFocused/getAll/create/update/
  remove with focus/last-focused/bounds tracking, every
  tabs/windows/tabGroups event planned per listener, shell
  seeding/feed methods, print/save-as-PDF/reader-mode as
  shell plans, and bounded persistence re-validated whole
  on load. Still owed there: shell adoption of real
  windows/tabs into the inventory (dispatch/model layer
  only), `tabs.captureVisibleTab` pixels,
  `tabs.detectLanguage`, MV2 `tabs.executeScript`/
  `insertCSS`/`removeCSS` (superseded by scripting), and
  executing extension code.
  The `chrome.notifications` backing model landed
  (2026-12-23, `src/extension_notifications.rs`):
  create/update/clear/getAll/getPermissionLevel over the
  four template types (basic/image/list/progress) with
  Chrome's required-field and template-field rules,
  per-extension isolation, replace-on-create planning
  `onClosed` (`byUser: false`), generated IDs that cannot
  collide with live user IDs, merged-update validation
  with no template-type change, Chrome image-URL rules
  (extension-relative, `data:image`, own
  `chrome-extension://` only; remote/file/javascript/
  escaping refuse), buttons (max two), priority -2..=2,
  permission-level denial clearing live notifications and
  suppressing later creates, owner-only
  onClosed/onClicked/onButtonClicked/
  onPermissionLevelChanged/onShowSettings planning gated
  per listener extension, and bounded persistence
  re-validated whole on load (API host state v4; v1-v3
  still load). Still owed there: OS notification-center
  rendering and click/button/close/permission feeds in
  the running shell (dispatch/model layer only), and
  executing extension code.
  The `chrome.webNavigation` backing model landed
  (2026-12-23, `src/extension_web_navigation.rs`):
  getFrame (by frameId and/or documentId) and getAllFrames
  over a per-tab frame tree (outermost/sub frames,
  documentId/parentDocumentId, errorOccurred), a checked
  navigation lifecycle (beforeNavigate -> committed with
  transition type/qualifiers -> DOMContentLoaded ->
  completed, errorOccurred, history-state and
  reference-fragment same-document updates with the
  fragment-only rule, created-navigation-target source
  validation, tab-replaced tree moves), commit-time
  subframe-subtree pruning, out-of-order/time-regression/
  credential-URL/javascript:/data: feed refusal, Chrome
  `events.UrlFilter` listener filtering (host/path/query/
  url criteria, schemes, ports incl. ranges and scheme
  defaults, urlMatches/originAndPathMatches on our own
  regex engine, invalid patterns refused at registration),
  and incognito frame trees hidden from extensions without
  incognito access. Still owed there: the running shell
  feeding real navigations into the store (dispatch/model
  layer only), prerender/cached document lifecycles and
  fenced frames (only `active` / outermost/sub are modeled
  and claimed), UUID document IDs (generated IDs are
  `doc-<n>`), and executing extension code.
  Still owed there: a runtime that executes extension code
  and injects the JS facade into contexts (dispatch is a
  model; plans for reload/options/permission-prompt/update
  check are returned for the shell), the owed namespaces'
  backing models, live fetch/`document.cookie` sync with
  the cookies store and web `Set-Cookie` onChanged firing
  (the API host owns the store and exposes its jars for the
  shell to adopt; that adoption is not wired yet), live
  navigation recording into the history store and seeding
  it from the library history in the running shell (the
  host exposes the store and a record hook; neither is
  called by the shell yet),
  `i18n.getMessage` locale-catalog loading,
  `runtime.getContexts`, native messaging, shell adoption
  of the downloads plans (real transfer wiring into
  `PartDownload`, save-as/accept-danger prompts, shelf UI,
  file open/show/icon), and
  real-Windows proof.
  The install/consent/management flow model landed beside
  the registry (2026-12-22, `src/extension_install.rs`):
  proposal construction over an inspected package (identity,
  source/vetting, risk-ordered consent inventory, required
  vs optional permissions/host patterns, capability
  inventory, package diagnostics, named policy/channel
  blockers), separate per-item acknowledgements (unsigned/
  unpacked source, version/vetting downgrade, permission/
  host escalation on update via an escalation diff against
  the installed copy, all-urls access, unknown/critical
  permissions, chrome URL overrides, devtools page,
  externally-connectable exposure), consent bound to a
  fingerprint of the exact package (identity, version,
  manifest surface, every entry path/size/SHA-256),
  single-use and expiring, with undeclared optional grants
  and unoffered acknowledgements refused whole,
  silent-update eligibility for no-escalation updates,
  enterprise policy (blocklist with reasons, allowlist,
  force-installed IDs the user cannot disable/uninstall
  with audited acknowledgement waiver, developer-mode and
  unsigned-sideload switches, must-disable listing), gated
  enable/disable/uninstall plans naming data-cleanup steps
  (contexts, shell state, storage areas, package files,
  registry entry), and a bounded audit log plus bounded
  persistence re-validated whole on load (pending consent
  is session-only). Still owed: everything that makes an
  extension run -- a GUI prompt/management page rendering
  these proposals and plans, executing the cleanup steps
  beside the registry removal, the `chrome.*`/`browser.*`
  API surface, options/popup/action UI, and wiring registry
  decisions into the live fetch path. The flow model
  decides and audits; it draws nothing and executes no
  extension code.
- Site permissions (Leap-9) are a stored-decision manager
  only: camera/microphone/location/notifications/clipboard
  have no engine API yet, so no prompt ever fires and no
  decision is consulted at request time; autoplay is not
  consulted either (no media element playback). The store,
  settings page, expiry, secure-context rule and agent
  verbs are real and tested; wiring `verdict()`/`prompt_for()`
  into those APIs is owed with the APIs themselves. No
  per-site expiry editor in the shell yet (expiry is settable
  via the model/agent tightening verb and shown in rows),
  and no "ask every time" one-shot grants.
  `Permissions-Policy` is parsed/evaluated
  (`src/transport_security.rs`, `document.permissionsPolicy`)
  but gates nothing yet for the same reason: no
  powerful-feature API exists to veto.
- Cross-origin isolation (2026-12-22): COOP/COEP/CORP,
  `window.crossOriginIsolated`/`isSecureContext`, and
  `X-Frame-Options` (CSP `frame-ancestors` precedence)
  landed in `src/transport_security.rs`; CORP/COEP block
  cross-origin stylesheet/`@import`/script/image use and
  cross-origin fonts/modules need CORS approval. Still
  owed: COOP opener/popup severing (no multi-window opener
  graph), COEP `credentialless` credential omission
  (same-site cross-origin loads may still carry cookies;
  third-party cookies are already blocked by default),
  COOP/COEP `report-to` reporting (the client model landed
  2026-12-22, `src/reporting.rs`: `Reporting-Endpoints` /
  legacy `Report-To` endpoint groups, NEL policies with
  deterministic sampling, typed redacted report bodies for
  csp-violation/coop/coep/deprecation/intervention/crash/
  network-error, bounded dedupe-coalescing queue, delivery
  planning with priority/weighted endpoint choice and
  `application/reports+json` + legacy
  `application/csp-report` shapes, 410 endpoint removal and
  backoff retry, bounded persistence re-validated on load;
  still owed is the wiring -- enqueueing at each violation
  site in the engine and transmitting planned deliveries
  from the fetch layer, plus a `ReportingObserver` JS
  surface), an iframe model for XFO/`frame-ancestors`
  to refuse in, `crossorigin` attribute modes on element
  loads (all element loads are no-cors today), and
  real-Windows proof of the whole network path (the TLS
  root-store fix is still not real-Windows-proven; this
  bundle is offline-tested policy, not hardware proof).

## Localization / accessibility
- Chrome i18n is partial: 189 keys en/es/fr/de/ar (print,
  start, manager empty states/search hints, settings
  descriptions, reading-list page/menu, site-permissions
  page/menu, Leap-15 editor/filter and Leap-16 drag/save
  labels, Leap-17 selection/tear-off, Leap-18 offline-
  snapshot and Leap-19 retry/snapshot-export/delete
  labels wired);
  engine/error text, page content and long
  dynamic status strings remain English (fallback, labeled
  in the settings language row).
- Mirrored RTL chrome landed in Leap-16 for the tab strip,
  toolbar, bookmarks bar, menu, omnibox and status bar
  (Arabic also sets RTL Tab order); Leap-18 mirrors the
  internal-page bodies (history/bookmarks/reading/
  downloads/settings/permissions titles, search, rows,
  filter chips, toggles, segmented controls), the find
  bar, the reader overlay and the dialogs (script,
  clear-data, chrome editor, picker/autofill buttons)
  through the `src/mirror.rs` planner (`--page
  rtl-internal|rtl-find|rtl-dialog` seeds). Leap-19
  mirrors the remaining bodies: start (hero leading,
  search pill, shortcut tiles flow, Engine/Privacy cards
  swap), about (mark/title centered, version/body
  start-aligned), print (preview leading, settings
  trailing, scale stepper and Save/Cancel mirror; page
  content never mirrored) and autofill (sheet hugs the
  trailing edge, header/rows/chips/notes mirror)
  (`--page rtl-start|rtl-about|rtl-print|rtl-autofill`
  seeds, gallery trio owed). Still owed: Arabic text
  shaping/bidi in the text engine is unproven (mirrored
  layout, unproven glyph shaping).
- Screen-reader bridge owed: semantic labels/roles exist
  (SuiteA11y), but no Orca/UIA/VoiceOver proof yet.

## Platform / release
- Not yet released as a standalone download; suite member
  only. No http/https default-handler claim; manifest
  associations are proposed, unregistered. Desktop file
  declares HTML MIME types but `Exec=` passes no file/URL
  argument yet (`%u` owed with the handler decision).
- Agent catalog wiring owed for Leap-2 facade verbs
  (`health`, `activate_tab`, `toggle_pin_tab`,
  `restore_closed_tab`), Leap-5 reading-list verbs
  (`list_reading_list`, `save_reading_item`,
  `set_reading_item_read`, `remove_reading_item`,
  `clear_read_reading_items`) and Leap-6 verbs
  (`update_reading_item`, `export_reading_list`,
  `import_reading_list`, `forget_history_host`) and the
  Leap-7 `suggestions` read verb and the Leap-8 tab-group
  verbs (`list_tab_groups`, `create_tab_group`,
  `rename_tab_group`, `set_tab_group_color`,
  `toggle_tab_group_collapsed`, `add_tab_to_group`,
  `remove_tab_from_group`, `ungroup_tabs`,
  `group_tabs_by_site`, `close_tab_group`) and the Leap-9
  site-permission verbs (`list_site_permissions`,
  `site_permission`, `set_site_permission`,
  `reset_site_permission`; `set_default_permission` is
  never-delegable by design) and the Leap-19 snapshot
  verbs (`reading_snapshot`, `export_reading_snapshot`,
  `clear_reading_snapshot`) in
  `crates/crabby-agent` (shared lane); facade methods +
  gating/audit are in and tested.
- Tab groups render in the strip (Leap-8: chips, color bars,
  collapse/expand, menu group/group-by-site; `--page
  tabgroups` seed for screenshot QA, Light/Dark/Glass trio
  owed). Rename/recolor editor UI landed in Leap-15 (chip
  edit zone + menu Edit tab group, modal name/color editor
  over `src/editor.rs`; `--page group-edit` seed, trio
  owed). Drag-to-group and narrow-window chip/tab shrinking
  landed in Leap-16 (`src/strip.rs` planner + drag machine,
  ghost/ring/insertion bar, Ctrl+Shift+arrow keyboard move;
  `--page tabdrag` and `--page tabgroups-narrow --width 760`
  seeds, gallery trio owed). Leap-17 closes the strip:
  multi-select (Ctrl/Cmd toggle, Shift visible range,
  pinned excluded) with block drag, whole-group drag by
  its chip (never nests/splits another group, click still
  collapses), and tear-off into a new window by dragging
  below the strip or menu/Ctrl+Shift+N (bounded `--tearoff`
  handoff with stacks/zoom/scroll and whole-group
  name/color/collapsed; source tabs leave only after the
  spawn succeeds; `--page tabselect|groupdrag|tearoff`
  seeds, gallery trio owed). Still owed: real-window proof
  of the spawn/tear-off gesture on Windows/macOS (headless
  model + screenshot seeds only), dragging between two
  existing windows, and multi-window profile saves are
  last-writer-wins (no cross-window profile merge).
- Suggestions dropdown renders in the GUI address bar
  (Leap-7: merged bookmark/reading/history rows, badges,
  search fallback, keyboard cycle, Esc dismissal, ghost-text
  host completion; `--page omnibox` seed for screenshot QA,
  Light/Dark/Glass trio owed). Reading-list shell wiring
  landed in Leap-15: per-item title/tags/note editor (same
  modal; `--page reading-edit` seed, trio owed), sort cycle
  + unread-only + tag filter chips over
  `search_filtered_sorted`, and Netscape HTML import (file
  picker, capped read, merge) / export (atomic save to
  Downloads). Save-for-later metadata landed in Leap-16:
  site/length/article tags and an excerpt note derived from
  the loaded page's reader paragraphs (site tag only when
  unloaded; user-edited tags/notes survive re-saves;
  `--page reading-meta` seed, trio owed). Still owed:
  Leap-18 lands offline snapshots:
  saving a loaded page captures its reader paragraphs
  (capped 40 paras / 24k chars, SHA-256 pinned, profile
  format v2 with v1 load), rows paint a generated
  thumbnail tile (host initial + hue, snapshot dot) and a
  Read offline button reopening the capture in the reader
  with no fetch; snapshot text is searchable. Leap-19
  closes the rest: real favicon pipeline (`src/favicon.rs`
  -- ranked `<link rel=icon>` discovery, engine
  binary-subresource fetch with cookie/third-party rules,
  origin `/favicon.ico` fallback, PNG/JPEG/GIF/WebP/BMP/
  SVG decode plus own ICO container parser (PNG and
  BMP/DIB XOR+AND entries), 48px PNG thumbnail pinned by
  SHA-256, profile format v3 with v1/v2 load; reading
  rows and start tiles paint the real icon, generated
  tile remains the fallback; `--page favicon` seed),
  standalone snapshot archive export (one item from the
  row Export button, or all via the agent verb; escaped,
  script-free deny-all CSP, favicon inlined as data URI;
  Netscape export still deliberately excludes bodies),
  per-item snapshot delete in the shell, and agent verbs
  `reading_snapshot` / `export_reading_snapshot`
  (read-gated, audited counts only) /
  `clear_reading_snapshot` (always confirmed) with
  snapshot/favicon counts in health. Still owed: page-
  image (og:image) thumbnails, favicons in tab strip /
  bookmarks bar / history rows, and suite catalog wiring
  for the Leap-19 verbs (shared lane).
- Download resume: validators (ETag/Last-Modified),
  Range/If-Range resume planning, 206-vs-200 verdicts,
  bounded retry and size/SHA-256 verification are in and
  tested, and Leap-18 adds the streaming writer
  (`PartDownload`): chunked append to a stable `.part`,
  resume at the exact on-disk offset (size mismatch
  reported, symlink parts refused), verdict application
  (206 append / 200 truncate-restart / reject keeps held
  bytes), per-chunk cap, streaming SHA-256 verify before
  no-clobber publish; the GUI download path writes
  through it in 64 KiB chunks. Leap-19 wires the GUI
  pause/resume/retry end to end: Pause records the exact
  held `.part` size and holds the row Paused; Resume
  (Paused) and Retry (Failed) re-plan from on-disk truth
  and issue a real `Range`/`If-Range` request
  (`engine::fetch_range`: service-worker and HTTP-cache
  bypass so no cached/worker body is spliced, Range/
  If-Range stripped on cross-origin redirects), apply
  the verdict (206 append / 200 restart / reject keeps
  held bytes), stream through the writer, and verify
  size + SHA-256 before publish; VerifyOnly publishes
  held bytes with no fetch, Fresh restarts honestly when
  no strong validator or no `.part` exists (`--page
  download-retry` seed). Still owed: the fetch itself is
  whole-body synchronous, so Pause cannot interrupt an
  in-flight body (it holds state + held bytes between
  attempts) and progress does not tick during a resume;
  agent catalog wiring owed for `retry_download` and the
  Leap-19 snapshot verbs (shared lane).
- Live host wiring owed: agent facade is a library over
  in-process models; the running GUI does not yet serve the
  agent bus live (host opt-in), and tab open/navigate record
  the address without fetching (GUI renders).
- Real Windows/macOS proof owed (CI/headless only so far):
  native window behavior, downloads to real profile folders,
  print/PDF on real systems, high-DPI.
- No code signing yet (suite-wide; unsigned artifacts).
