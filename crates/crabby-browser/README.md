# Crabby Browser

A browser on Crabby's own pure-Rust UI engine (own
platform/render/text/theme crates, no frameworks, no webview, no
emojis -- every icon is drawn vector geometry). Windows-familiar
layout (tab strip, toolbar, bookmarks bar, status bar) with
Crabby's navy/crab/paper identity and Light/Dark/Glass themes.
Glass applies to chrome only; menus, find bar, reader, dialogs
and the engine-limits banner are opaque overlays.

## Honest scope (P2 engine slice)

Real today:

- Tabs: open/close/pin/duplicate/move, close-others (pinned
  survive)/close-to-right, tab search model, per-tab back/forward
  stacks + scroll, standard zoom ladder with per-site zoom
  memory, restore-closed (any of the last 25), session format v2
  (stacks, scroll and recently-closed tabs survive relaunch;
  v1 profiles still restore).
- Address bar: URL parsing/normalization (bare domains,
  localhost/IPs, default-port stripping, dot-segment resolution,
  userinfo dropped), search fallback (DuckDuckGo/Google/Bing),
  `crabby://` internal pages, `javascript:` refused, HTTPS-only
  upgrade, and a suggestions dropdown (Leap-7,
  `src/omnibox.rs`): bookmark/reading-list/history rows merged
  and deduped (unread reading items ranked), source badges,
  search-engine fallback row, Down/Up cycling through the
  typed text, Esc dismissal, click/Enter acceptance and
  ghost-text host completion. Local stores only -- no
  autocomplete request ever leaves the device.
- Tab groups (Leap-8): named/colored (Chrome palette)/
  collapsible groups in the strip (chip + color bar, click
  chip to collapse/expand; active tab stays visible), menu
  actions to group/remove the current tab and to group tabs
  by site, new tabs join the active tab's group, pinned tabs
  are never grouped, and groups persist in the session format
  (v3; v1/v2 profiles still restore). Leap-15 adds the
  rename/recolor editor: chip edit zone (dots) or menu Edit
  tab group opens a modal name + palette-color editor
  (`src/editor.rs` state machine, Tab/Enter/Esc, opaque in
  every theme; `--page group-edit` seed). Leap-16 adds
  drag-to-group (`src/strip.rs`): drag a tab onto a group
  chip or the middle of a grouped tab to join it, onto a tab
  edge to reorder (leaving the group's range ungroups),
  onto the new-tab button to move to the end ungrouped;
  Esc cancels, pinned tabs never drag, Ctrl+Shift+Left/Right
  is the keyboard equivalent, and a ghost + chip ring /
  insertion bar show the drop target. The same planner
  shrinks chips (full/compact/count-only) and tabs
  (full/compact/icon-only) in stages so narrow windows keep
  every control on-window (caption drops first;
  `--page tabdrag` / `--page tabgroups-narrow --width 760`
  seeds). Leap-17 completes the strip: Ctrl/Cmd-click
  multi-selects tabs and Shift-click selects the visible
  range from the anchor (pinned tabs excluded, Esc clears,
  selected tabs paint tinted + ringed with a count status);
  the selection drags as one block (onto a chip to group
  them all, onto an edge to reorder, onto the new-tab
  button to ungroup to the end; mixed-group blocks ungroup
  on reorder, a whole group selected tab-by-tab keeps its
  group), the menu gains Group selected / Move to new
  window / Close selected while a selection exists, and
  Ctrl+Shift+Left/Right moves the block. Dragging a group
  chip moves the whole group (click still collapses; a
  group never nests into or splits another group).
  Dragging any payload well below the strip -- or menu /
  Ctrl+Shift+N -- tears it off into a new window: a bounded
  escaped handoff file (`--tearoff <file>`, read once and
  deleted) carries URLs, back/forward stacks, zoom/scroll
  and, for a whole group, its name/color/collapsed state;
  the source tabs leave only after the new window spawns,
  so a failed spawn changes nothing. Seeds:
  `--page tabselect|groupdrag|tearoff`.
- Site permissions (Leap-9, `src/permissions.rs`,
  `crabby://permissions`, menu + Settings link): per-origin
  camera/microphone/location/notifications/clipboard/autoplay
  decisions (Allow/Ask/Block) with per-kind defaults a site
  inherits, optional expiry (400-day cap, lapsed decisions
  fall back to the default), secure-context enforcement
  (powerful kinds cannot hold Allow on insecure http),
  strict-parsed profile persistence (a corrupt or planted
  block is skipped whole), search/reset in the settings UI,
  and agent verbs that are tightening-only (granting Allow
  is user-only). Honest limit: the capture/location/
  notification/clipboard APIs do not exist in the engine
  yet, so nothing prompts today; stored decisions apply
  when those APIs land. `--page permissions` seed for
  screenshot QA. Absolute local
  paths become `file://`; user-typed `data:text/html` /
  `data:text/plain` are allowed, page links to `data:` are not.
- History (dedupe, visit counts, token-AND search, prune,
  top sites, forget-this-host), bookmarks (folders,
  rename/move, star toggle, Netscape HTML import/export with
  folder groups and `ADD_DATE` preserved; hostile files are
  parsed without panics and cannot plant script bookmarks),
  downloads: real transfers end to end
  (`Content-Disposition` incl. RFC 5987 `filename*`, the
  `download` attribute, and unrenderable types save atomically
  to the Downloads folder with collision-safe names, saved-path
  persistence, executable-type warnings and honest failed
  states; top-level images render as an image page; HTTP error
  bodies render with the status labeled). All three
  managers have a live search field; history groups by day
  (Today/Yesterday/Earlier, UTC).
- Find-in-page over the loaded page text (match-case and
  whole-word toggle chips, wrap-around, "n of m").
- **Print / Save as PDF** (`src/print.rs`, Ctrl+P): Edge-style
  preview with paper size (A4/Letter/Legal), orientation,
  margins, scale, headers/footers and page-range selection,
  paginating the reader text extraction; Save-as-PDF writes a
  real PDF 1.4 file (own writer, core Helvetica). Honest limits:
  layout/images are not reproduced, no OS print spooler yet,
  characters outside Latin-1 become `?` (counted in the status).
- Reader preferences: text size, column width and
  Paper/Sepia/Dark paper themes, persisted; reader scrolls.
- **Minimal web engine** (`src/engine.rs`, pure Rust, no new
  dependencies): fetch for `file://` (incl. directory listings),
  `data:` text/html+plain (percent and base64), `http://` (own
  HTTP/1.1, redirects, chunked) and `https://` over the existing
  foundation TLS 1.3 client (system roots, hostname checks, no
  downgrade; `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` env proxies
  honored via CONNECT / absolute-form). Own HTML tokenizer/DOM (entities, void/raw-text,
  implied end tags, malformed-markup recovery), CSS
  (`<style>` + inline + external + `@import`; descendant/child/
  adjacent/general-sibling combinators, attribute operators,
  structural pseudo-classes incl. `:nth-child`,
  `:not`/`:is`/`:where`, and `:has` with relative selectors
  (descendant/`>`/`+`/`~` anchors, complex arguments, selector
  lists, max-argument specificity; nested `:has`, pseudo-elements
  and `:scope` inside `:has` are invalid and drop the selector,
  and one evaluation scans at most 20,000 candidate elements so
  it may under-match on huge subtrees), specificity cascade,
  inherited text
  styles, box model; `@media`/`@supports`/`@layer` evaluated
  against the canvas size and shell theme, `@container`
  approximated against the viewport),
  block + inline-flow layout with word wrap, lists, tables,
  `pre`, headings, hit-testable links with hover URL, scrolling
  (wheel/PageUp/PageDown), zoom. Flex/grid subset: row/column
  (+ reverses), wrap, `justify-content`, `align-items/self`,
  `gap`, `flex` grow/shrink/basis (iterative shrink with
  replaced-element floors), `order`; grid px/%/fr/auto tracks,
  `repeat()`/`minmax()`, column/row spans. Images
  (`<img>`/`<picture>`/`srcset`) are fetched (32 cap, 8 MiB
  each) and decoded with the render crate's PNG/JPEG/GIF/WebP/
  BMP/PPM/SVG decoders, aspect-preserved; failures keep an honest
  alt placeholder. Form widgets (text/password/textarea/select/
  checkbox/radio/range/progress/meter/color/file/buttons) are
  real interactive controls: click to toggle/cycle/focus, type
  into focused fields, GET forms submit with a built query
  string, reset restores defaults.
  2 MiB body cap, 12 s fetch timeout, 20 redirects (fetch-spec cap;
  303 rewrites non-HEAD to GET, 301/302 only POST, 307/308 preserve
  method+body, credentials stripped cross-origin, fragment inherited).
  External stylesheets load as subresources in document order,
  and `gzip`/`deflate` content-encoding is decoded by the own
  DEFLATE inflate (`src/gzip.rs`, checksums verified;
  multi-member gzip streams decode as concatenated members,
  FHCRC verified, trailing garbage refused).
- **JavaScript subset** (`src/js.rs`, own lexer/parser/tree-walking
  interpreter, no new dependencies): inline and external scripts
  in document order with per-script error isolation; variables,
  functions/closures, arrow functions, template literals,
  objects/arrays with common methods, `console`/`Math`/`JSON`,
  DOM query and mutation (`getElementById`, `querySelector`,
  `textContent`/`innerHTML`, `classList`, `style`,
  `createElement`/`appendChild`), `DOMContentLoaded`/`load`,
  timers and a minimal `Promise` drained after load, synchronous
  `fetch()`. The shell retains the JS runtime after load and
  dispatches real input into the page: click/keydown/input/
  change/submit/reset with capture/bubble, inline `on*` and
  property handlers, `once`/`capture`, `removeEventListener`,
  `dispatchEvent`, `preventDefault` (link navigation, form
  submission and control defaults all honour it).
  `location.href = ...` is followed with loop protection
  (5 hops, no repeats); `alert()` queues a real modal dialog.
  `confirm()`/`prompt()` cannot block the synchronous
  interpreter, so they return the cancel answer and are
  counted in the banner (labeled). `localStorage` persists
  per origin under the profile (5 MiB quota, clear-data
  integration, counts-only in settings/agent);
  `sessionStorage` is separate and per page load. Second slice: **classes** (extends/super/statics/
  fields/accessors), **ES modules** (`type=module`, import/
  export, dynamic `import()`, top-level await), a real **regex**
  engine (`src/regex.rs`; literals, `RegExp`, named groups
  with `match.groups`/`$<name>`/`\k<name>`, lookahead and
  lookbehind, string
  match/replace/split/search, ReDoS step cap, group-nesting
  and matcher-frame caps; char/class/literal repeats scan
  iteratively over long text), and
  **async/await** over the synchronous drain. Byte/text web
  APIs (`src/webapi.rs` pure rules + `js.rs` wiring):
  `atob`/`btoa` (WHATWG forgiving base64, Latin-1 checks),
  `TextEncoder`/`encodeInto` and `TextDecoder` (utf-8,
  utf-16le/be and windows-1252 labels, BOM handling,
  `fatal`, streaming decode holding truncated sequences;
  other labels throw `RangeError`), `ArrayBuffer` plus all
  nine numeric typed arrays (shared-buffer views, wrap/
  clamp/float conversion, `set`/`subarray`/`slice`/`fill`/
  sort/map/filter/reduce/iterators, `from`/`of`) and
  `DataView` (both endiannesses, bounds-checked), `Blob`/
  `File` (parts, type normalization, `slice`/`text()`/
  `arrayBuffer()`/`bytes()`; real fetch bodies with the
  blob type as Content-Type; `Response.arrayBuffer()`/
  `blob()`/`bytes()`), `AbortController`/`AbortSignal`
  (`abort`/`timeout`/`any`, listeners, `throwIfAborted`;
  fetch rejects pre-aborted signals with the reason),
  `DOMException` with legacy codes, `structuredClone`
  (cycles, Map/Set, views, Blob), `crypto.getRandomValues`
  (OS randomness, 65,536-byte quota), `crypto.randomUUID`
  and `crypto.subtle.digest` (SHA-256 only),
  `history.pushState`/`replaceState`/`state` (same-origin
  checked, location really updates; back/forward stay
  shell-owned), `getComputedStyle` (inline style plus
  defaults; full cascade not exposed yet), `performance.now`,
  and Event/CustomEvent/Mouse/Keyboard/Pointer/Input/Focus
  constructors honouring their init dicts. Bounded by
  step/depth/size caps. Architecture and limits:
  `JS_ARCHITECTURE.md`.
- **SVG images** decode via the render crate's own rasterizer
  (`crates/render/src/svg.rs`): shapes, paths (incl. arcs),
  transforms, gradients, `<use>`, fill-rule, opacity,
  supersampled; no text/filters/masks/script/external refs.
- **Webfonts**: `@font-face` WOFF/TTF/OTF sources are fetched
  as subresources (16 faces, 2 MiB each; relative sources
  resolve against their stylesheet), WOFF is unwrapped with
  the own zlib inflate, and layout measures + the shell
  rasterizes with the serving face (per-codepoint fallback).
  WOFF2 (needs Brotli) and `local()`-only faces fail honestly
  into the fallback stack with a banner note; see
  `WEBFONTS.md`.
- **Floats and positioning**: `float` left/right with
  line-box shortening, stacking and drop-below when the row
  is full; `clear`; block formatting contexts
  (`overflow: hidden` etc.) contain floats and narrow beside
  them; `position: relative/absolute/fixed/sticky` with
  offsets/`inset`, abspos against the nearest positioned
  ancestor's padding box (deferred until its height is
  final), fixed against the viewport, and `z-index` paint
  order. Legacy `<img align>` floats and `<br clear>` work.
- **Overflow**: `overflow: hidden/clip` clip descendants to the
  padding box (nested clips intersect, clipped links are not
  clickable). `overflow: auto/scroll` are real scroll boxes:
  caller-held offsets translate content under the clip, overlay
  scrollbars (track + proportional thumb, `auto` only on
  overflow, `scroll` always) paint over the padding-box edge,
  and wheel (incl. shift+wheel), thumb drag and track paging
  route to the innermost box that can move. Root propagation
  follows CSS Overflow 3 section 3.3: `html` overflow goes to
  the viewport unless html is `visible` in both axes, when
  body's does; the element propagated from uses `visible`
  itself, viewport `visible` reads as `auto` and `clip` as
  `hidden`, a propagated `hidden` axis locks page scroll
  (no bar, paint clipped at the viewport), `scroll` always
  bars, and wide content scrolls horizontally.
  `display:inline-block` is an atomic inline-level block
  container, so width/height/overflow apply to it in the
  line; a plain non-replaced inline box ignores all three
  per spec and its words flow and wrap. Limits: overlay
  bars take no layout space, negative (left/top) overflow is
  not scrollable, inline-block baseline is approximated by
  the bottom margin edge, `contain` is not parsed (so it
  cannot disable body propagation). JS sees the boxes:
  `el.scrollTop/scrollLeft` read/write, `el.scrollTo/
  scroll/scrollBy`, shell-synced `clientWidth/clientHeight/
  scrollWidth/scrollHeight` (0 until first layout sync; no
  forced layout), and coalesced non-bubbling `scroll`/
  `scrollend` events for programmatic and wheel/drag
  scrolls; smooth behavior applies instantly.
- **Service workers** (Leap-17/18/19, `src/service_worker.rs` +
  `src/js.rs`): wired in secure contexts (https, localhost
  http) -- `navigator.serviceWorker.register/getRegistration(s)/
  ready/controller`, script fetch with interception bypass,
  JS content-type + scope/`Service-Worker-Allowed` validation,
  install/activate lifecycle with `waitUntil`/`skipWaiting`
  (updates wait behind the active worker), a worker realm with
  no DOM (`self`/`registration`/`clients.claim`/`importScripts`/
  `caches`/`fetch`, no `document`/`window`/storage), Cache
  Storage in both realms (`caches.open/has/delete/keys/match`,
  `cache.add/addAll` atomic/`put/match/matchAll/delete/keys`,
  GET-only/no-206/no-`Vary: *`, cross-origin put refused until
  CORS exists, 64 MiB per-origin quota), and fetch interception
  at the engine choke point for controlled navigations,
  subresources and JS `fetch()` (`respondWith` response
  re-enters content-type gating/caps; no respondWith falls
  through to network; a rejected respondWith is a network
  error; worker responses never set cookies or enter the HTTP
  cache). Registrations (incl. script source), caches and
  claims persist under the profile (`service-workers.txt`,
  atomic, owner-only) and clear-data/clear-on-exit remove them.
  `new Response()`/`new Request()` constructors included.
  Leap-18 adds live clients (`clients.matchAll/get/claim`,
  `controllerchange`), `postMessage` both ways (bounded
  mailbox), background-sync tags (persisted, dispatched on
  the next online opportunity), navigation preload
  (persisted; preload response serves when the worker does
  not respondWith), a retained killable worker realm
  (top-level state survives between events), agent-facade
  registration listing behind the history grant plus a
  confirmed unregister verb, and the `--page sw` screenshot
  fixture. Leap-19 adds `MessageChannel`/`MessagePort`
  (entangled ports, `start()`/`close()`, `onmessage`
  implicit start, transfer neutering/validation) in page
  and worker realms, transferred ports in both SW
  `postMessage` directions (`event.ports`), worker
  `statechange` + registration `updatefound` firing over
  identity-cached facades (live `state`/`controller`,
  canonical update pattern, skipWaiting promotion
  dispatching `activate`), container
  `onmessage`/`oncontrollerchange`, and one
  structured-clone core shared by `structuredClone`,
  `BroadcastChannel` (same-origin, page/worker) and
  `window.postMessage` (origin-checked): payloads travel
  as the owned `Send` clone graph in `src/message_clone.rs`
  (cycles/shared identity, `undefined`/`NaN`/`-0`,
  `Map`/`Set`/`Date`/`RegExp` preserved; functions/host
  objects are `DataCloneError`), delivered realm-correctly
  at the synchronous drain/checkpoints. Limits: dispatch
  is synchronous on the calling thread (the clone graph is
  `Send`, the interpreter value model is not yet -- that
  is the remaining worker-thread prerequisite), message
  queues/tasks are bounded, and push/periodic-sync/
  notifications are absent so pages feature-detect. See
  `SERVICE_WORKER.md`.
- Reader fallback from the loaded page's DOM (drops
  script/style/nav/header/footer/aside/form and `display:none`
  subtrees); sample article only when no page is loaded, labeled.
- **Cookies + HTTP cache** (`src/netstate.rs`, pure Rust, no new
  dependencies): real cookie jar (Domain/Path scoping, Secure,
  HttpOnly, SameSite Strict/Lax/None with Lax-by-default,
  schemeful same-site (scheme + registrable domain),
  Lax-Allow-Unsafe 2-minute grace for Lax-by-default cookies
  on cross-site top-level POST navigations, CHIPS partitioned
  cookies under a schemeful top-level-site key,
  `__Secure-`/`__Host-` prefixes, Max-Age/Expires with a 400-day
  cap, per-domain and total caps, third-party blocking enforced
  from the privacy setting (top-level navigations are
  first-party), `document.cookie` on the same jar)
  and a real HTTP cache (Cache-Control max-age/no-store/no-cache/
  must-revalidate incl. repeated header lines and field-name
  forms, Expires, Age/Date corrected-age, Last-Modified heuristic
  freshness capped at 24h, ETag/Last-Modified revalidation with
  304 reuse, cacheable statuses beyond 200 incl. permanent
  redirects followed from cache, multi-variant `Vary`
  secondary keys (per-language/encoding variants selected by
  the effective request headers as sent; `Vary: *` and
  credential-field `Vary` refused fail-closed) with
  synthesized `Age` on hits, RFC 5861
  stale-while-revalidate/stale-if-error, request Cache-Control
  and fetch() cache modes, authorized GETs served/stored only
  under the RFC 9111 section 3.5 exceptions, HEAD cache
  updates, unsafe-method
  invalidation, Set-Cookie never stored or replayed, LRU eviction
  to a 64 MiB cap). Persistence is opt-in: `open_net_state(dir)` stores
  `cookies.txt` plus hash-named cache entries under that
  directory with containment checks. The shell opens it under
  the profile directory on real runs (never for `--render`/
  `--demo`), applies the third-party-cookie privacy setting to
  the jar, and clear-on-exit empties cookies/cache at close.
- **Forms** (`src/forms.rs`): forms and controls collected from
  the DOM in document order (text-like/hidden/checkbox/radio/
  submit/textarea/select/button), `form=` association (controls
  outside the form element, overriding the ancestor form),
  HTML successful-controls rules (disabled, unnamed, unchecked,
  non-submitter buttons excluded; fieldset[disabled] with the
  first-legend exception, in the widget layer too), editable
  values, constraint validation (required incl. radio groups,
  email/url/number/date/time shapes, `pattern`, length,
  `min`/`max`/`step`; `novalidate`/`formnovalidate` bypass),
  submitter overrides (`formaction`/`formmethod`/`formenctype`),
  and real submission through the shell: GET mutates the action
  query, POST encodes urlencoded / text/plain / multipart,
  through the engine fetch with cookies, cache invalidation,
  and redirect method rewriting (303 and 301/302 turn POST into
  GET, 307/308 keep the body). Select widgets submit option
  values, not labels; hidden fields submit. **Pickers**
  (`src/pickers.rs` + shell): select opens a real dropdown
  (every option visible, disabled ones unchoosable, keyboard
  navigation, multiple-select toggles with Done), color opens
  a palette + hex-entry picker normalizing to `#rrggbb`, and
  file opens Crabby's own in-window file dialog (real
  directory listing, `accept` filtering for extensions and
  common media types, hidden files excluded, 16 MiB cap).
  A chosen file submits as a real multipart file part (name,
  content type, bytes); other enctypes send the file name,
  and required-file validation is enforced. One file per pick
  even for `multiple` (labeled in the dialog); image inputs
  remain labeled and unsubmitted.
- **WebSocket protocol model** (`src/websocket.rs`, RFC 6455
  client): WHATWG constructor URL rules (`http`->`ws`,
  `https`->`wss`, fragment/credentials refused, https-page
  `ws://` mixed content blocked except loopback),
  subprotocol validation, opening-handshake build/verify
  (accept value, upgrade tokens, unoffered subprotocol and
  selected extensions refused), frame codec + streaming
  decoder with hostile-header rejection, message reassembly
  with UTF-8/close rules, and the ready-state/
  `bufferedAmount` state machine (automatic pong/close echo,
  1002/1007/1009 failure codes). Protocol layer only: no JS
  `WebSocket` constructor or live socket yet, no
  `permessage-deflate`, handshake redirects not followed
  (see GAPS.md).
- **Reporting API client model** (`src/reporting.rs`):
  endpoint groups from `Reporting-Endpoints` and legacy
  `Report-To` (https-only endpoints, loopback-http
  exception, credentials/fragments refused, `max_age`
  expiry, `include_subdomains` scoping, priority/weighted
  endpoint choice), NEL policies with deterministic
  success/failure sampling, typed report bodies
  (`csp-violation`, `coop`, `coep`, `deprecation`,
  `intervention`, `crash`, `network-error`) redacted at
  construction (cross-origin blocked URIs reduce to their
  origin, credentials/fragments never enter a report), a
  bounded per-origin queue with dedupe coalescing, delivery
  planning (`application/reports+json` batches with
  age/expires, legacy `application/csp-report` for
  `report-uri`), outcome handling (410 removes the
  endpoint, 429/5xx/transport retry with backoff), and
  bounded persistence re-validated on load. Model only:
  nothing is transmitted yet and engine hookup at each
  violation site is owed (see GAPS.md).
- **Extension manifest model** (`src/extensions.rs`):
  MV2/MV3 `manifest.json` parse/validate (strict bounded
  JSON, duplicate keys refused, every diagnostic collected
  with its JSON path), Chrome match-pattern grammar and
  matching (`<all_urls>`, `*.host`, include/exclude globs),
  and an install-consent inventory (permission risk tiers,
  host-access breadth, plain-language warnings).
- **Extension package layer** (`src/extension_package.rs`):
  opens real `.crx`/`.zip` packages -- CRX3 RSA/ECDSA proof
  verification over the signed data with `crx_id` binding
  and extension-ID derivation, legacy CRX2, unsigned zip
  sideload (ID from the manifest `key` when present) -- over
  a bounded zip reader (zip64, stored/deflate, CRC-32,
  encrypted/symlink/traversal/duplicate/case-collision
  refusal, entry/size/ratio caps), cross-checked against
  the manifest (root `manifest.json`, referenced files
  present, declarativeNetRequest rulesets loaded and
  validated from the package, `_locales` `__MSG_`
  resolution), with a contained unpack writer. Inspecting
  or unpacking grants and executes nothing: no extension
  runtime executes code yet (see GAPS.md).
- **Installed-extension registry**
  (`src/extension_registry.rs`): consent-gated
  install/update/uninstall over verified packages,
  enable/disable, optional permission/host grant+revoke,
  static-ruleset enablement, atomic dynamic/session
  declarativeNetRequest rule updates, cross-extension
  request evaluation with per-extension permission and
  host-access enforcement (suppressed rules reported,
  modifyHeaders merged, per-tab allowAllRequests grants),
  permission-gated matched-rule feedback, content-script /
  web-accessible / `chrome-extension://` queries, and
  bounded persistence re-validated on load. Decides only:
  no runtime executes extension code and decisions are not
  yet wired into the live fetch path (see GAPS.md).
- **Extension install/consent/management flow**
  (`src/extension_install.rs`): the decision layer driving
  the registry -- install proposals (identity, source/vetting,
  risk-ordered consent inventory, required vs optional
  permissions/hosts, capability inventory, package
  diagnostics, update escalation diff), separate named
  acknowledgements (unsigned/unpacked source, downgrade,
  vetting downgrade, permission/host escalation, all-urls,
  unknown/critical permissions, URL overrides, devtools,
  externally-connectable), fingerprint-bound single-use
  expiring consent (a swapped package cannot reuse it),
  silent-update eligibility, enterprise policy
  (blocklist/allowlist/force-installed/developer mode/
  unsigned-sideload switch), gated enable/disable/uninstall
  plans with data-cleanup steps, and a bounded audit log
  with re-validated persistence (pending consent never
  persists). Decides only: no GUI prompt is drawn and no
  extension code executes (see GAPS.md).
- **Per-extension storage isolation**
  (`src/extension_storage.rs`): the `chrome.storage` model
  -- local/sync/session/managed areas isolated by
  validated extension ID, Chrome quotas and sync
  write-rate limits, all-or-nothing batches with
  `onChanged`-shaped change records, `get` defaults /
  `getKeys` / `getBytesInUse`, managed read-only policy,
  session memory-only with trusted-context access levels,
  `storage`/`unlimitedStorage` gating, bounded persistence
  re-validated on load. Dispatched through the
  `chrome.*` API core below; sync data stays local (see
  GAPS.md).
- **Extension update-check model**
  (`src/extension_update.rs`): manifest `update_url` check
  planning (single + batched Chrome `x=id...` request URLs;
  https-only, local-http development exception, credential/
  fragment/backslash refusal), a strict bounded `gupdate`
  XML update-manifest parser (DOCTYPE/CDATA/unknown-entity/
  duplicate refusal, invalid appids skipped and counted),
  the offer decision engine (equal/downgrade refusal,
  `codebase`/`hash_sha256`/`size` validation,
  `prodversionmin` deferral, downloaded-package verification
  against the offer), and check scheduling (periodic
  interval with deterministic jitter, exponential failure
  backoff, manual-check throttling, declined-version
  suppression, bounded persistence re-validated on load).
  Decides only: nothing fetches, downloads, or installs an
  offer yet, and there is no store client or
  `chrome.runtime.requestUpdateCheck` surface (see GAPS.md).
- **Content-script injection planner**
  (`src/content_script_injection.rs`): deterministic
  `run_at`-phase / frame-tree / extension ordering of
  manifest + dynamic (`chrome.scripting`) content-script
  injections, `all_frames`, `match_about_blank` /
  `match_origin_as_fallback` inheritance, restricted-scheme
  and file-access refusal, granted-host-access gating with
  named skip reasons, ISOLATED/MAIN worlds, dynamic
  registration lifecycle with bounded persistence, one-off
  `executeScript`/`insertCSS` planning, and navigation
  lifecycle records. Plans and tracks only: no script
  executes until an extension runtime hosts it (see
  GAPS.md).
- **Extension background-host lifecycle**
  (`src/extension_background.rs`): when an installed
  extension's background context (MV3 service worker, MV2
  event page, MV2 persistent page) starts, wakes, idles out,
  crashes, backs off, and restarts -- generation-tagged
  incarnations with stale-completion refusal, install/update
  unconditional wake, synchronous-listener wake rule over a
  permission-gated event catalog (async registration named
  non-waking), bounded queued delivery while starting, 30s
  idle / 5-minute MV3 max-lifetime termination, crash
  backoff + quarantine, named skip reasons, and bounded
  persistence re-validated on load. Lifecycle model only: no
  extension script executes yet (see GAPS.md).
  offer yet, and there is no store client;
  `chrome.runtime.requestUpdateCheck` dispatch returns a
  plan for this model (see GAPS.md).
- **Extension context-menu + command model**
  (`src/extension_menus.rs`): the `chrome.contextMenus` /
  `chrome.commands` backing model -- per-extension menu
  registry (create/update/remove/removeAll, checkbox/radio/
  separator semantics, parent trees, context and
  document/target URL-pattern filtering, `%s` selection
  substitution, MV2 `onclick` vs MV3 `onClicked`),
  deterministic render plan with Chrome's extension-submenu
  grouping, click dispatch with full `OnClickData`, manifest
  commands retained in full, shortcut parsing/validation
  (reserved browser shortcuts, media keys, `_execute_*`
  names), suggested-key assignment with cross-extension
  conflict detection and user remaps, `commands.getAll`
  shaping, and bounded persistence re-validated on load.
  Model only: no native menu is drawn, no key listener is
  installed, and no extension code executes (see GAPS.md).
- **Extension bookmarks model**
  (`src/extension_bookmarks.rs`): the `chrome.bookmarks`
  backing model -- one profile-global tree with the
  permanent folders (root, Bookmarks bar, Other, Mobile),
  stable string IDs, `parentId`/`index` ordering,
  create/update/move/remove/removeTree, get/getChildren/
  getRecent/getSubTree/getTree/search (free-text and exact
  query-object forms), policy-managed unmodifiable nodes,
  import-bracket event suppression, change events
  broadcast through the dispatch core, a bridge to/from
  the flat library bookmarks model, and bounded
  persistence re-validated whole on load. Model only: the
  shell bookmarks page still reads the flat model, no sync
  transport, and no extension code executes (see GAPS.md).
- **Extension API dispatch core**
  (`src/extension_api.rs`): the `chrome.*`/`browser.*`
  surface as a deterministic dispatch model -- a catalog of
  120+ known methods/events gated by permission, manifest
  version, and caller context (background / extension page /
  popup / options / content script / devtools / external web
  page, content scripts restricted to the Chrome subset,
  external pages only to `externally_connectable` targets),
  MV3 promise vs MV2 callback/`lastError` completion
  shaping, and real dispatch into the models that exist:
  `storage.*` (with `storage.onChanged` deliveries),
  `declarativeNetRequest.*` dynamic/session/static-ruleset/
  matched-rules, `permissions.*` contains/getAll/request
  (consent plan the shell resolves)/remove with
  onAdded/onRemoved, `runtime` identity/manifest/`getURL`/
  platform info plus sendMessage/connect port routing with
  sender validation and response completion, `alarms.*`
  scheduling with due-firing/coalescing, `action.*` /
  `browserAction.*` / `pageAction.*` per-tab badge/title/
  popup/enable state with click planning (popup suppresses
  `onClicked`, tab URL only with `tabs`/host access),
  `i18n` predefined messages + UI language,
  `tabs.*`/`windows.*`/`tabGroups.*` into the tabs/windows
  backing model below (sensitive Tab fields only with the
  `tabs` permission or granted host access, incognito
  inventory hidden without incognito access), and
  `cookies.get`/`getAll`/`set`/`remove`/
  `getAllCookieStores` into the cookies backing model below
  (with `cookies.onChanged` deliveries gated per listener
  extension), and `history.search`/`getVisits`/`addUrl`/
  `deleteUrl`/`deleteRange`/`deleteAll` into the history
  backing model below (with `history.onVisited`/
  `onVisitRemoved` deliveries gated per listener
  extension). Namespaces without a backing model (
  bookmarks, downloads, notifications, scripting, tabs
  extension), and `downloads.*` into the downloads backing
  model below (with `onCreated`/`onChanged`/
  `onDeterminingFilename`/`onErased` deliveries and shell
  plans for transfers, prompts and file actions).
  Namespaces without a backing model (history,
  bookmarks, notifications, scripting, tabs
  inventory, ...) are catalogued and refuse by name after
  extension). Namespaces without a backing model (history,
  bookmarks, downloads, notifications, scripting, ...)
  are catalogued and refuse by name after
  gating, never fake success. Alarms + global action state
  persist bounded and re-validated; listeners/ports/pending/
  per-tab state are session-only. Dispatch/planning only: no
  extension script executes and no JS facade is injected yet
  (see GAPS.md).
- **Extension cookies backing model**
  (`src/extension_cookies.rs`): `chrome.cookies` over the
  real cookie jar -- normal + incognito stores the shell
  adopts, host-access gating per granted match pattern (a
  cookie is visible only when a grant covers its own
  domain/path; unfiltered `getAll` scopes to granted
  domains), `get` longest-path/earliest-created,
  `getAll` url/name/domain/path/secure/session/store
  filters, CHIPS `partitionKey` (`{}` = unpartitioned only),
  `sameSite` unspecified/no_restriction/lax/strict shaping,
  host-only vs leading-dot domain cookies, session vs
  expiration shaping, `onChanged` change planning with
  explicit/overwrite/expired_overwrite/expired/evicted
  causes, a tab-to-store registry behind
  `getAllCookieStores`, and bounded persistence re-validated
  on load with incognito and session cookies never written.
  Decision/model layer: live fetch/`document.cookie` sync,
  web `Set-Cookie` onChanged firing, and executing extension
  code remain owed (see GAPS.md).
  `i18n` predefined messages + UI language,
  `tabs.sendMessage`/`connect`/`getCurrent`,
  `contextMenus.*`/`commands.getAll`, and `bookmarks.*`
  into the profile-global bookmark tree (events broadcast
  to every listening extension). Namespaces
  without a backing model (cookies, history,
  downloads, notifications, scripting, tabs inventory, ...)
  are catalogued and refuse by name after gating, never fake
  success. Alarms, global action state, menus/commands,
  and the bookmark tree persist bounded and
  re-validated; listeners/ports/pending/per-tab state are
  session-only. Dispatch/planning only: no extension script
  executes and no JS facade is injected yet (see GAPS.md).
- **Extension history backing model**
  (`src/extension_history.rs`): `chrome.history` over
  per-URL items and per-navigation visits -- all eleven
  transition types with typed counting and referring-visit
  chains, token-AND search (Chrome's 24-hour/100-result
  defaults at dispatch), `getVisits`, `addUrl`,
  `deleteUrl`, `deleteRange` (partial ranges decrement
  counts; emptied items named in `onVisitRemoved`),
  `deleteAll` with `allHistory` shaping, incognito visits
  never recorded, seeding from the library history with
  counts preserved, cap eviction/pruning, and bounded
  persistence re-validated whole on load. Decision/model
  layer: live navigation recording into the store, shell
  seeding/persistence adoption, and executing extension
  code remain owed (see GAPS.md).
- **Extension tabs/windows backing model**
  (`src/extension_tabs.rs`): `chrome.tabs` +
  `chrome.windows` + `chrome.tabGroups` over a
  window/tab/group inventory -- pinned/active/highlighted
  invariants, incognito separation, query filters, zoom
  and per-tab navigation stacks, focus/last-focused/
  bounds tracking, every tabs/windows/tabGroups event
  planned per listener, shell seeding/feed methods,
  print/save-as-PDF/reader-mode shell plans, and bounded
  persistence re-validated on load with incognito never
  written. Decision/model layer: shell adoption of real
  windows, pixel capture, language detection, and
  executing extension code remain owed (see GAPS.md).
- **Extension downloads backing model**
  (`src/extension_downloads.rs`): `chrome.downloads` as a
  profile download-history registry -- `download` with
  URL/filename/method/header/body validation and
  uniquify/overwrite/prompt conflict handling,
  `onDeterminingFilename` suggestion arbitration,
  pause/resume/cancel with Chrome danger types and
  interrupt reasons, shell progress/completion hooks
  returning `DownloadDelta` records, two-step
  `acceptDanger`, full `DownloadQuery` search, erase/
  removeFile, open/show/showDefaultFolder/getFileIcon/
  setShelfEnabled shell plans, and bounded persistence
  re-validated on load (incognito never persisted, live
  transfers restore interrupted). Decision/model layer:
  the shell still owes the real transfer wiring, prompts,
  shelf UI and file actions (see GAPS.md).
- **Extension action/popup/options/side-panel UI model**
  (`src/extension_action.rs`): per-extension toolbar state
  over the manifest -- global vs per-tab overrides for
  title/popup/icon/enabled/badge text and colors (explicit
  popup clearing distinct from never-set), page-action
  per-tab visibility, navigation reset of per-tab state,
  click dispatch in Chrome's order (hidden/disabled,
  `openPanelOnActionClick`, popup, queued `onClicked`),
  one-popup sessions clamped to Chrome's 25x25..800x600
  bounds, options-page embedded vs open-in-tab decisions
  with focus-existing, `sidePanel`-gated default/per-tab
  panel options and per-window panel sessions, and toolbar
  pinning/order with bounded persistence re-validated on
  load (runtime badge/title state is not persisted, as in
  Chrome). The manifest model now retains
  `options_ui.open_in_tab` and `side_panel.default_path`
  (the package layer cross-checks the panel page exists).
  Model only: no shell rendering, no popup/options/panel
  page execution, and no `chrome.*` dispatch yet (see
  GAPS.md).
- **declarativeNetRequest ruleset model**
  (`src/declarative_net.rs`): static-ruleset parse/validate
  (collected diagnostics, invalid rules dropped + reported),
  Chrome `urlFilter` anchors/separator and `regexFilter`
  (RE2-incompatible constructs refused), block/allow/
  allowAllRequests/upgradeScheme/redirect/modifyHeaders
  actions, domain/initiator/method/tab/resource-type
  conditions, priority + action-precedence evaluation with
  redirect resolution, through a compiled rule index
  (`CompiledRuleIndex`: `requestDomains` buckets, an
  Aho-Corasick automaton over required `urlFilter`/
  `regexFilter` literals, always-checked fallback; candidate
  narrowing only, full condition check per candidate,
  fingerprint refresh if a pool mutates behind its index).
  The registry above owns dynamic/session pools and
  cross-extension evaluation; still not wired into the live
  network stack (see GAPS.md).
- **Cross-origin isolation + embedding policies**
  (`src/transport_security.rs`, with HSTS/Referrer-Policy/
  nosniff): COOP/COEP parsed from the document response,
  `window.crossOriginIsolated` (secure context + COOP
  `same-origin` + COEP `require-corp`/`credentialless`) and
  `window.isSecureContext` exposed to script; CORP/COEP
  enforced before a cross-origin stylesheet/`@import`,
  script, image, or webfont is used (fonts and module
  scripts are CORS loads: cross-origin needs
  `Access-Control-Allow-Origin`); `Permissions-Policy`
  allowlists evaluated (header, else known-feature
  defaults) as `document.permissionsPolicy`;
  `X-Frame-Options` evaluated with CSP `frame-ancestors`
  precedence. Honest limits: no opener severing, COEP
  `credentialless` credential omission unmodeled, no
  reporting client, no iframe model to refuse framing in,
  Permissions-Policy gates no API yet (none exists).
- Privacy settings (tracking protection levels, third-party
  cookies -- enforced, Do Not Track, HTTPS-only, clear-on-exit,
  search engine) with config-string roundtrip, and clear-data
  with a counted report that empties the real jar/cache and
  site storage.
- **Accessibility**: the hit registry syncs into `SuiteA11y`
  each frame with localized names/roles for chrome actions and
  page form controls (tab labels carry their group; chip
  labels carry member count, collapsed state and the drag
  hint); Tab/Shift+Tab focus with a visible ring,
  Enter/Space activation, high-contrast palette honoured. No
  real screen-reader verification yet.
- **Localization** (`src/i18n.rs`, `foundation::i18n`): main
  chrome catalogs for en/es/fr/de/ar with English fallback for
  deeper strings (labeled partial), pluralized tab counts,
  Arabic RTL feeding a11y Tab order, (Leap-16) mirroring
  the tab strip, toolbar, bookmarks bar, menu, omnibox and
  status bar (`--page rtl` seed), (Leap-18, `src/mirror.rs`)
  internal-page bodies, the find bar, reader overlay and
  dialogs (`--page rtl-internal|rtl-find|rtl-dialog` seeds)
  and (Leap-19) the start/about bodies and print/autofill
  panels (`--page rtl-start|rtl-about|rtl-print|rtl-autofill`
  seeds; page content is never mirrored), settings language picker
  persisted in the profile, `--lang` / `CRABBY_LANG` /
  `LANG` detection.
- Internal pages: start, history, bookmarks, downloads,
  settings, about; menu, find bar, clear-data dialog, reader.

**Engine limits, labeled in an in-page banner:** JavaScript is a
subset, not a full engine (no generators/proxies/private
fields/import maps; destructuring, spread and rest/default
parameters are in; see `JS_ARCHITECTURE.md`); WOFF2
webfonts need Brotli and `local()` faces are unresolved
(`WEBFONTS.md`); service workers run synchronously with live clients,
postMessage/MessageChannel ports, statechange/updatefound,
background sync and navigation preload but no
push/periodic-sync (`SERVICE_WORKER.md`);
SVG is a static subset (no
text/filters); flex/grid are subsets (no baseline alignment,
named grid lines, flex column wrap, or true min-content
sizing -- shrink-to-fit is estimated); floats/positioning are subsets
(floats as block-container children, sticky without a scroll
offset, fixed boxes scroll with the document, percentage
relative top/bottom against container width, no transforms;
CSS `animation`/`transition` specs and `@keyframes` parse
into computed style with a tested sampler core
(`src/css_anim.rs`), and the Leap-21 paint-loop clock
(`src/anim_clock.rs`) drives them: the shell ticks a
retained runtime before each page layout, sampled values
(width/height/margin/padding/offsets/font-size/opacity/
color/background/border/gap/flex-grow/z-index) reflow and
repaint per frame at a 16ms cadence while anything is
active, transitions trigger on computed-value changes
(including spec reversing), and
`animationstart`/`animationiteration`/`animationend`/
`animationcancel` + `transitionrun`/`transitionstart`/
`transitionend`/`transitioncancel` dispatch into the page
realm with `animationName`/`propertyName`/`elapsedTime`
(`--page cssanim` fixture; pin a frame for screenshot QA
with `CRABBY_BROWSER_ANIM_MS`); the Web Animations API
(Leap-22, `src/web_anim.rs`) runs on the same clock:
`element.animate()` (array and property-indexed keyframes,
offset distribution, composite add/accumulate),
`Animation`/`KeyframeEffect` constructors,
`document.timeline`, `getAnimations()`, play/pause/cancel/
finish/reverse/seek/playback-rate, `commitStyles()`/
`persist()` with replaceable-animation auto-removal, and
finish/cancel events plus `finished`/`ready` promises
dispatch into the page realm, compositing between CSS
animations and CSS transitions (`--page webanim` fixture;
play/pause apply immediately so `pending` is false, CSS
animations are not yet reflected in `getAnimations()`, no
scroll/view timelines or pseudo-element targets);
dynamic pseudo-classes like `:hover` never match a static
render; `::before`/`::after` generate string/`attr()` content
in block and inline flow, counters/`url()` content is not
modeled; `opacity` accumulates onto text/background/border
alpha, images and form controls are not faded;
`text-transform` uppercase/lowercase/capitalize applies);
`#fragment`
links scroll to their anchor; the file picker chooses one
file per pick and hides dotfiles; form
controls are interactive widgets and GET/POST (urlencoded)
forms submit through the backend (cookies/cache apply);
same-site checks use the last two host labels (no Public
Suffix List yet, stricter not looser); fetch and script
execution are synchronous; charsets beyond
UTF-8/windows-1252 decode lossy. Heavy JS sites may render
partially -- use Reader view. This is a growing slice, not a
general-purpose browser engine yet.

**Profile persistence** (`src/profile.rs`): real runs load/save
history, bookmarks, downloads (active restores as paused,
saved paths kept), privacy settings, session tabs, theme and
language in `profile.txt` under
the per-user data dir (`CRABBY_BROWSER_PROFILE` overrides;
`%APPDATA%\CrabbyBrowser`, `~/Library/Application
Support/CrabbyBrowser`, `$XDG_DATA_HOME/crabby-browser`).
Saves are atomic (tmp + fsync + rename, `.bak` kept), throttled
during interaction and immediate on close (clear-on-exit applies
only at close); corrupt lines are skipped and counted. `--render`/`--demo` never touch
the profile, so screenshot QA stays deterministic.

## Run

```sh
cargo run -p crabby-browser -- [--theme light|dark|glass] [URL]
cargo run -p crabby-browser -- --once
# Headless screenshot QA (seeds demo data, 1280x800 PNG;
# --page web/engine/reader render the bundled fixture offline,
# labeled as a demo -- real navigation fetches the typed URL):
cargo run -p crabby-browser -- --render out.png --theme glass --page engine
# --page: start|history|bookmarks|downloads|settings|web|engine|js|js2|layout|posfloat|cssmedia|mediaqueries|cssvars|csscalc|csscolors|overflow|rootoverflow|radius|contain|fetch|promise|mapset|about|menu|find|clear|reader|autofill|print|historysearch|picker-select|picker-color|picker-file|dialog|cssgen|a11y-focus|i18n|reading-edit|group-edit|tabdrag|tabgroups-narrow|rtl|reading-meta
# (--width/--height set the render size, e.g. --width 760 for
# narrow-strip QA; default 1280x800)
# (--page posfloat renders the floats/positioning/webfont fixture)
# (--page layout renders the flex/grid/images/widgets fixture;
#  CRABBY_BROWSER_SCROLL=520 renders it scrolled)
# (--page js renders the JS fixture; its heading/list only exist after the script runs)
# (--page js2 renders classes/modules/regex/async + an SVG image fixture)
# (--page cssmedia renders selectors/@media/destructuring; dark/glass
#  themes flip it via prefers-color-scheme)
```

Keys: Ctrl+T/W/L/F/D/H/J/P, Ctrl+Tab, Ctrl+1..9, Ctrl+Shift+T
restore closed, Ctrl+Shift+Left/Right move tab, Alt+Left/Right,
Ctrl +/-/0 zoom (per-site
memory; click the menu percentage to reset), F5 reload,
Tab/Shift+Tab keyboard focus (Enter/Space activates),
wheel / PageUp / PageDown / Home / End scroll the page.

## Layout

- `src/engine.rs` -- fetch, HTML DOM, CSS, layout, links, reader.
- `src/netstate.rs` -- cookie jar + HTTP cache.
- `src/forms.rs` -- form model, encoding, submission.
- `src/websocket.rs` -- RFC 6455 client protocol model
  (handshake, frame codec, reassembly, state machine).
- `src/extensions.rs` -- MV2/MV3 extension manifest
  parse/validate, match patterns, consent inventory.
- `src/extension_package.rs` -- CRX3/CRX2/zip extension
  package verification, bounded unpack, manifest
  cross-checks.
- `src/extension_registry.rs` -- installed-extension
  registry: consent-gated install/update, grants, DNR
  dynamic/session rules, cross-extension evaluation,
  persistence.
- `src/extension_install.rs` -- extension install/consent/
  management flow: proposals, acknowledgements, escalation
  diffs, enterprise policy, audit, persistence.
- `src/extension_storage.rs` -- per-extension
  `chrome.storage` model: local/sync/session/managed
  isolation, quotas, write-rate limits, persistence.
- `src/extension_api.rs` -- `chrome.*`/`browser.*` API
  dispatch core: gated catalog, storage/DNR/permissions/
  runtime-messaging/alarms/action dispatch, event delivery
  planning, persistence.
- `src/extension_history.rs` -- `chrome.history` backing
  model: items/visits, transitions, search, deletions,
  onVisited/onVisitRemoved planning, persistence.
  runtime-messaging/alarms/action/tabs/windows dispatch,
  event delivery planning, persistence.
- `src/extension_tabs.rs` -- `chrome.tabs`/`windows`/
  `tabGroups` backing model: window/tab/group inventory,
  event change planning, persistence.
- `src/extension_update.rs` -- extension update-check
  model: `update_url` planning, `gupdate` XML parsing,
  offer decisions, check scheduling/backoff, persistence.
- `src/content_script_injection.rs` -- content-script
  injection planner + dynamic registration model.
- `src/extension_background.rs` -- background-host lifecycle:
  service-worker/event-page/persistent-page wake, idle,
  crash backoff/quarantine, persistence.
- `src/extension_action.rs` -- extension action/popup/
  options/side-panel UI state model: global vs per-tab
  overrides, click dispatch, popup bounds, options
  focus-existing, panel options/behavior, toolbar pinning.
- `src/declarative_net.rs` -- declarativeNetRequest static
  ruleset parse/validate, compiled rule index, request
  evaluation model.
- `src/transport_security.rs` -- HSTS, Referrer-Policy,
  nosniff, COOP/COEP/CORP, Permissions-Policy,
  X-Frame-Options.
- `src/web_security.rs` -- CSP, mixed content, CORS, SRI.
- `src/reporting.rs` -- Reporting API client model:
  endpoint groups, NEL, report queue, delivery planning.
- `src/js.rs` -- JavaScript subset interpreter + DOM hooks.
- `src/webapi.rs` -- pure byte/text web-platform rules
  (base64, encoding, typed arrays, Blob, DOMException,
  UUID/random) behind the JS globals.
- `src/regex.rs` -- own backtracking regex engine (step-,
  nesting- and frame-capped; iterative simple repeats).
- `src/webfonts.rs` -- `@font-face` parsing/matching, WOFF
  decode, loaded-face model.
- `WEBFONTS.md` -- webfont design + remaining WOFF2 decision.
- `src/service_worker.rs` -- service worker registry/lifecycle/
  Cache Storage/live clients/mailbox/sync+preload store +
  persistence (wired via `src/js.rs`).
- `SERVICE_WORKER.md` -- service worker design + remaining phases.
- `src/gzip.rs` -- own DEFLATE inflate, multi-member gzip and
  zlib (incl. preset-dictionary) wrappers.
- `src/agent.rs` -- semantic agent facade (see Agent API below).
- `src/downloads.rs` -- render-vs-download decision, filename
  sanitization, atomic save.
- `src/storage.rs` -- per-origin `localStorage` persistence.
- `src/i18n.rs` -- chrome message catalogs.
- `src/url.rs` -- address parsing/normalization, internal pages.
- `src/session.rs` -- tabs and session restore format.
- `src/library.rs` -- history, bookmarks, downloads.
- `src/profile.rs` -- atomic profile persistence (see above).
- `src/tools.rs` -- find-in-page, reader extraction + prefs,
  privacy, clear-data, suggestions ranking.
- `src/permissions.rs` -- site-permissions store (defaults,
  per-origin decisions, expiry, strict format).
- `src/import_export.rs` -- Leap-12 history/bookmarks
  import-export planner: Netscape HTML + JSON (Crabby,
  Chrome, Firefox, generic) format detection, canonical-URL
  dedupe, folder-tree merge, conflict policies, dry-run
  report, gated bookmarklets, bounded counts/depth, nested
  Netscape + JSON export rendering.
- `src/permission_planner.rs` -- Leap-12 per-site permission
  planner above the Leap-9 store: strict origin
  canonicalisation, one-time allow/block, opt-in parent-domain
  inheritance, embedded/gesture restrictions, deny-by-default
  device capabilities (MIDI/USB/serial/Bluetooth), prompt
  plans, expiry sweeps, bounded audit.
- `src/omnibox.rs` -- suggestions dropdown state machine
  (highlight cycle, dismissal, acceptance, inline completion).
- `src/editor.rs` -- Leap-15 modal chrome editor state
  machine (reading item title/tags/note, tab-group
  name/color) behind the shell dialog.
- `src/strip.rs` -- Leap-16 tab-strip planner (narrow-window
  chip/tab shrink stages), drag-to-group state machine +
  drop application, keyboard tab move, RTL mirror geometry;
  Leap-17 multi-select model, block/whole-group drag rules,
  tear-off plan/handoff encode-decode/import.
- `src/mirror.rs` -- Leap-18/19 RTL logical-layout planner
  (leading/trailing/flow/text anchors, row + find-bar +
  dialog-button + start/about/print/autofill layouts)
  behind internal pages, find bar, reader and dialogs.
- `src/favicon.rs` -- Leap-19 favicon pipeline (ranked
  link discovery, engine fetch, own ICO parser, bounded
  PNG thumbnail storage pinned by SHA-256).
- `src/print.rs` -- print settings, pagination, PDF writer.
- PNG encoding for `--render` comes from `crabby-suite-ui`.
- `src/main.rs` -- GUI shell on the engine crates.
- `tests/fixtures/` -- HTML fixtures used by engine tests and
  the offline screenshot demo page.

## Agent API

`src/agent.rs` is a semantic facade for agents/automation,
following the suite pattern: explicit permissions, confirmation
for control actions, and an audit entry for every control attempt
and sensitive read. Browsing history needs its own
`can_read_history` grant (default off, always audited); erasing
history or browsing data always requires explicit confirmation;
privacy settings are read-only (never agent-writable), and
site-permission writes are tightening-only (Block/Ask, or a
reset that cannot expose an Allow default). Opening a tab records the address in the
session (the GUI renders it; the facade does not fetch pages).
`start_download` is real: confirmed, engine fetch (32 MiB
cap), atomic save to the Downloads folder, audited. Library facade only, not a network service
or MCP endpoint, the suite agent bus (`crabby-agent`) is the
transport layer.

## Leap-1 finalization (2026-12-17)

- **Manifest**: `apps/browser/app.toml` carries a hand-written
  long description (honest limits included);
  `apps/browser/generated/` listing/website JSON is generated
  from it (`app_manifest.py check` 19/0/0). Associations stay
  proposed, not registered; no default-handler claim. The
  Linux desktop file declares `MimeType=text/html;
  application/xhtml+xml;` so the app can be chosen for HTML
  files; it does not claim default-handler status.
- **CLI**: `crabby-browser --version` / `-V` prints
  `crabby-browser <crate version>`; `--lang TAG` selects the
  chrome language (also `CRABBY_LANG` / `LANG`).
- **i18n (honest partial)**: 63 chrome keys in en/es/fr/de/ar
  (`src/i18n.rs`) covering tab strip, toolbar, menu, internal
  page titles, find bar, settings rows, theme labels,
  accessibility labels and common status strings. Deeper text
  (dialog bodies, engine/error/status detail, page content)
  falls back to English. Arabic sets RTL tab order and,
  since Leap-16, mirrored chrome bars (see GAPS.md for the
  remaining internal-page scope).
- **Agent verbs** (16, via `crates/crabby-agent`
  `apps_p1.rs` over `src/agent.rs`): `browser.list_tabs`,
  `browser.list_bookmarks`, `browser.list_downloads`,
  `browser.privacy_settings`, `browser.search_history`,
  `browser.top_sites`, `browser.open_tab`,
  `browser.navigate_active`, `browser.close_tab`,
  `browser.add_bookmark`, `browser.remove_bookmark`,
  `browser.cancel_download`, `browser.remove_history_entry`,
  `browser.clear_data`, `browser.start_download`, and
  `browser.set_privacy_settings` (listed, never grantable:
  privacy settings are user-only). Writes are
  confirmation-gated; history reads need their own grant and
  are always audited.
- **Download security**: agent `start_download` is public
  http/https only -- `file:`/`data:` and loopback/private/
  link-local hosts are refused even with confirmation (SSRF
  guard, so an agent call cannot copy a local file into
  Downloads or reach an internal service), with a 32 MiB cap
  and atomic save. User-initiated GUI downloads are
  unaffected and keep executable-type warnings.

## Leap-2 depth bundle (2026-12-17)

- **URL/origin correctness**: IPv6 origins/displays are
  bracketed and re-parse identically (storage origins match);
  WHATWG tab/LF/CR and leading-control stripping closes
  `java\tscript:` smuggling in the address bar, page links and
  link resolution; backslash authority confusion, percent-encoded
  dot segments (`%2e%2e`), invalid hosts (empty/over-long/hyphen-edge
  labels, partial numeric IPs) and port 0 are refused or
  canonicalized; loopback spellings (`127.1`, `*.localhost`,
  expanded `::1`) are local for the http default and HTTPS-only
  exemption; bare `[::1]:8080` and `C:\\path` inputs parse.
- **Privacy/bounds**: history/bookmarks/downloads store only
  normalized http/https/file (bookmarks also internal) URLs --
  credentials, `data:` bodies and `javascript:` payloads never
  persist, including via import, agent calls or a tampered
  profile; titles/folders/URLs and list sizes are capped;
  session restore caps tabs/stacks, drops script tabs to the
  start page, and rejects NaN/inf zoom/scroll; profile load is
  size-bounded with `.bak` fallback and saves owner-only
  (0600, no tmp-symlink follow). Clear-on-exit now actually
  clears history, cookies, cache and site storage and resets
  the session, as the settings row promises (bookmarks, the
  reading list, settings and the downloads list stay).
- **Downloads**: multiple `Content-Disposition` headers cannot
  mask an attachment; executable-warning set widened (hta/lnk/
  reg/cpl/msc/... and double-extension spoofs); the writer
  itself refuses over 32 MiB, on top of fetch caps, atomic
  no-clobber save and traversal/symlink defenses.
- **Agent facade**: counts-only `health()` (history count only
  with the history grant), `activate_tab` / `toggle_pin_tab` /
  `restore_closed_tab` verbs (confirmation-gated, audited;
  suite catalog wiring in `crabby-agent` is the integration
  step), audit details redact query/fragment/userinfo and
  history-search queries, audit ring capped at 1,000 with a
  dropped count, tab/input caps, bookmarks store the resolved
  URL never raw input.
- **i18n**: 189 chrome keys en/es/fr/de/ar, wiring
  print dialog, start page, history/bookmarks/downloads empty
  states and search hints, settings descriptions, common
  status strings, the reading-list page/menu, site
  permissions, the Leap-15 editor/filter labels, and the
  Leap-16 drag/save-metadata, Leap-17 selection/group-
  drag/tear-off, Leap-18 offline-snapshot and Leap-19
  retry/snapshot-export/delete labels.
  Deeper engine/error text still falls back to English
  (labeled). Leap-16 mirrors the chrome bars for RTL
  (strip/toolbar/bookmarks/menu/omnibox/status),
  Leap-18 the internal-page bodies, find bar, reader and
  dialogs, and Leap-19 the start/about bodies and
  print/autofill panels (`src/mirror.rs`).

- **Reading list (Browser Leap-4 model, Leap-5 wiring)**:
  `reading_list` model — save-for-later with normalized-URL
  dedupe/refresh, read state, tags with counts, notes,
  search, clear-read, and a bounded escaped line-format
  serialization that drops hostile lines. Same storage
  discipline as history/bookmarks (http/https/file only,
  credentials/`data:`/`javascript:` refused). Leap-5 wires it
  end to end: `crabby://reading-list` internal page (search,
  unread count, mark read/unread, remove, clear-read; opening
  an item marks it read), menu Save for later + Reading list
  (Ctrl+Shift+L), profile persistence as a `reading-begin`/
  `reading-end` block in profile.txt (old files load with an
  empty list; empty list writes no block), clear-data and
  clear-on-exit keep it like bookmarks, and agent verbs
  `list_reading_list` / `save_reading_item` /
  `set_reading_item_read` / `remove_reading_item` /
  `clear_read_reading_items` (confirmation-gated, audited,
  clear-read always confirmed; counts in `health()`). Suite
  catalog wiring in `crabby-agent` is the integration step.
  Leap-6 depth: editor backend (title/tags/note update),
  token-AND search with tag/unread filters and sort orders,
  host counts, prune-read-before, Netscape HTML
  import/export (tags, `<DD>` notes and read state
  round-trip; Chrome/Firefox bookmark files import as
  unread items, folders become tags, merges never reset
  read state), notes shown on the reading-list page, and
  agent verbs `update_reading_item` / `export_reading_list`
  (audited bulk read) / `import_reading_list` (always
  confirmed) / `forget_history_host` (destructive gate,
  history only). Suggestions now include reading-list
  items, merged with bookmark/history rows for the same
  URL. Catalog wiring for the Leap-6 verbs is owed in
  `crabby-agent`. Leap-15 wires the shell over the backend:
  per-item Edit opens the modal title/tags/note editor
  (empty title refused in-dialog, tags comma-separated and
  normalized by the backend; `--page reading-edit` seed),
  the page gains a sort cycle (Recent/Unread first/Title/
  Site/Oldest), unread-only toggle and tag filter chips
  composing with search in `search_filtered_sorted`, and
  Import (own file picker, `.html/.htm`, 8 MiB cap, merge
  semantics) / Export (atomic Netscape HTML save to
  Downloads, collision-free name) header buttons. Leap-16
  save-for-later metadata: saving derives a site tag
  (registrable label), a length tag (`quick-read` /
  `long-read`) and `article` from the loaded page's reader
  paragraphs, stores the first substantial paragraph as an
  excerpt note, and reports the reading time in the status
  line; an unloaded page saves with the site tag only, and
  auto metadata never overwrites user-edited tags/notes on
  re-save (`--page reading-meta` seed). Leap-18 offline
  snapshots: the same save captures the reader paragraphs
  (capped, cleaned, SHA-256 pinned; profile format v2, v1
  still loads; corrupt snapshots drop alone), rows show a
  generated thumbnail tile (host initial + hue, green dot
  when a snapshot is held) plus a Read offline button that
  reopens the capture in the reader overlay with no fetch,
  and snapshot text joins reading search (`--page
  reading-snapshot` seed). Leap-19 adds the real favicon
  pipeline (`src/favicon.rs`: ranked `<link rel=icon>`
  discovery, engine binary-subresource fetch, origin
  `/favicon.ico` fallback, own ICO container parser,
  48px PNG thumbnail SHA-256-pinned in profile format v3;
  reading rows and start tiles paint it, generated tile
  is the fallback; `--page favicon` seed), standalone
  snapshot archive export (row Export button; escaped,
  script-free, favicon inlined), per-item snapshot
  delete, and agent verbs `reading_snapshot` /
  `export_reading_snapshot` / `clear_reading_snapshot`.
  Leap-18 also adds the streaming
  download writer (`PartDownload` in `src/downloads.rs`):
  chunked `.part` append, exact-offset resume with
  206-append / 200-restart / reject-keeps verdicts,
  streaming SHA-256 verify and no-clobber publish; the GUI
  download path writes through it. Leap-19 wires GUI
  Pause/Resume/Retry through a real ranged request
  (`engine::fetch_range`, cache/service-worker bypass,
  verdict applied before append; `--page download-retry`
  seed; fetch is still whole-body synchronous -- see
  GAPS).
  Leap-8 adds tab-group verbs: `list_tab_groups` (read) and
  `create_tab_group` / `rename_tab_group` /
  `set_tab_group_color` / `toggle_tab_group_collapsed` /
  `add_tab_to_group` / `remove_tab_from_group` /
  `ungroup_tabs` / `group_tabs_by_site` (control) plus
  `close_tab_group` (destructive gate); `TabView` carries
  group id/name and health counts groups. Audit details carry
  ids/counts/colors, never group names. Catalog wiring owed
  in `crabby-agent`.
  Leap-7 adds the agent `suggestions` read verb: bookmarks +
  reading list behind the read grant, history rows and visit
  counts only with the history grant, always audited without
  recording the query or returned URLs. Catalog wiring for
  it (with the Leap-5/6 verbs) is owed in `crabby-agent`.

## Leap-12 planners (2026-12-18)

- **Import/export planner** (`src/import_export.rs`): dry-run
  `plan_import` over Netscape HTML and JSON (Crabby export,
  Chrome `Bookmarks`, Firefox JSON backup, generic arrays)
  with format detection (content beats filename),
  canonical-URL dedupe (credentials stripped and counted,
  query sorted for the key, fragment excluded from the key),
  folder-tree merge by canonical path (case-insensitive,
  existing casing kept; flatten/prefix-root policies),
  skip/update/merge conflict policies, bounded items/folders/
  depth, and a counts-only dry-run report. `javascript:`/
  `data:` and other non-storable schemes are rejected; a
  `javascript:` bookmarklet is planned only as a gated,
  never-applied item under an explicit policy opt-in.
  `apply_import_plan` re-validates every URL through the
  store gate. `plan_export` renders nested Netscape HTML or
  Crabby JSON (round-trips through the importer) with
  folder/date filters, query/fragment stripping, and item/
  byte budgets. The GUI still has to pick files and show the
  dry-run report before applying.
- **Permission planner** (`src/permission_planner.rs`):
  resolution order invalid-origin/unknown-kind block,
  secure-context floor, one-time allow/block (session-scoped,
  expiring, consumed only by `resolve`), stored site
  decision, opt-in parent-domain inheritance (never public
  suffixes/IPs/localhost, never cross-scheme), then the
  per-kind default -- with an explanation chain, prompt
  plans whose default option is block-once, embedded
  (third-party) and user-gesture restrictions, reset/expiry
  sweep planning, batch planning, and a bounded origin-only
  audit ring. Device capabilities (MIDI/USB/serial/
  Bluetooth) plus sensors/persistent storage resolve
  deny-by-default; they have no persistent store until the
  engine exposes those APIs.
- **Agent verbs** (read-gated, counts/outcomes only, audited):
  `plan_bookmark_import`, `plan_history_import` (history
  grant), `plan_library_export`, `plan_site_permission`.
  Applying an import, writing an export and granting a
  permission stay user/GUI acts. Suite catalog wiring in
  `crabby-agent` is the integration step.
