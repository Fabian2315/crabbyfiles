//! Crabby Browser core: shell logic plus the minimal pure-Rust
//! web engine slice in [`engine`].
//!
//! What is real here: tab/session navigation state, address-bar
//! parsing and normalization, history, bookmarks (including
//! Netscape HTML import/export), downloads list state machine,
//! find-in-page, reader-mode extraction, privacy settings and
//! clear-data, tab groups, address suggestions, site permissions, the Leap-15
//! modal chrome editor (reading item title/tags/note and
//! tab-group name/color, [`editor`]), Leap-16 tab-strip drag-to-group /
//! narrow-window chip+tab shrinking / RTL chrome mirroring
//! and Leap-17 multi-select / whole-group drag / tear-off
//! to a new window ([`strip`]), save-for-later metadata (site/length tags
//! + excerpt note), Leap-18/19 RTL internal-page / find-bar /
//! dialog / start / about / print / autofill mirroring
//! ([`mirror`]), offline reading snapshots
//! with thumbnail tiles, and the streaming resumable
//! download writer -- and now fetching plus
//! rendering simple pages: `file://`, `data:text/html|plain`,
//! `http://`, and `https://` over the foundation TLS 1.3 client,
//! with an own HTML tokenizer/DOM, basic CSS cascade and box /
//! inline-flow layout, and hit-testable links.
//!
//! JavaScript runs in the own subset interpreter in [`js`]
//! (inline + external scripts, DOM hooks, timers/promises drained
//! after load, `document.cookie` on the real jar); external
//! stylesheets and images load as subresources (images decoded
//! by the render crate's own decoders) and gzip (including multi-member
//! streams)/deflate bodies decode via the own inflate in
//! [`gzip`]. [`netstate`] is the
//! real cookie jar (Domain/Path/Secure/HttpOnly/SameSite,
//! third-party blocking) plus HTTP cache (freshness, ETag /
//! Last-Modified revalidation, LRU caps, opt-in disk storage with
//! containment); [`forms`] models HTML forms and submits real
//! GET/POST requests through the engine fetch. Layout covers
//! block/inline plus a flex/grid subset, floats with clear and
//! BFC containment, and relative/absolute/fixed/sticky
//! positioning with z-index paint order; form controls are
//! real interactive widgets with caller-held state. Selectors
//! cover combinators (descendant/child/adjacent/general
//! sibling), attribute operators and structural pseudo-classes
//! (`:nth-child`, `:not`/`:is`/`:where`, ...); `@media` /
//! `@supports` / `@layer` / `@import` are evaluated (media
//! against the shell canvas + theme), and `#fragment` links
//! scroll to the anchor. Webfonts
//! (`@font-face` WOFF/TTF/OTF) fetch as subresources, decode
//! (own WOFF unwrap), and measure/rasterize as the serving
//! face. [`profile`]
//! persists history, bookmarks, reading list, downloads,
//! privacy settings, session and theme atomically.
//!
//! Honest limits (labeled in the UI): JS is a subset, not a full
//! engine (see `js` module docs); WOFF2 webfonts need Brotli
//! and `local()` faces are not resolved (`webfonts`,
//! WEBFONTS.md), SVG images decode in the render crate's
//! subset, no transforms, flex/grid/float/positioning are
//! subsets (see `engine` docs), synchronous fetch. Service
//! workers register/run/intercept in secure contexts with
//! Cache Storage, live clients, postMessage (with
//! MessageChannel ports and `statechange`/`updatefound`
//! firing, Leap-19), background sync and navigation preload
//! (`service_worker`, SERVICE_WORKER.md); no
//! push/periodic-sync (absent APIs). Cookies use a curated
//! Public Suffix List subset (`public_suffix`) for same-site /
//! `Domain=` decisions and support CHIPS partitioned cookies
//! (`Partitioned; Secure`, keyed by top-level site). Message payloads travel
//! as the owned `Send` clone graph in [`message_clone`]
//! (structuredClone/BroadcastChannel share it); dispatch
//! itself stays synchronous until the interpreter value
//! model is `Send`.
//! [`transport_security`] adds HSTS (known-host https pinning,
//! persisted beside the cookie jar, cleared with site data),
//! Referrer-Policy/`Referer` (document header+meta, element
//! `referrerpolicy`/`rel="noreferrer"`, fetch() init,
//! `document.referrer`), and `nosniff` MIME blocking for
//! script/stylesheet loads; no HSTS preload list ships.
//! [`websocket`] adds the RFC 6455 client protocol model
//! (handshake, frame codec, message reassembly, connection
//! state machine); the JS `WebSocket` constructor and live
//! socket wiring are still owed (see GAPS.md).
//! [`extensions`] adds the web-extension manifest model
//! (MV2/MV3 `manifest.json` parse/validate, Chrome match
//! patterns, permission-risk/install-consent inventory), and
//! [`extension_package`] the package layer above it: CRX3
//! (RSA/ECDSA proof verification, `crx_id` binding, extension
//! ID derivation), legacy CRX2, and plain-zip sideload
//! packages opened under zip-slip/bomb guards, cross-checked
//! against their manifest (referenced files, declarativeNet-
//! Request rulesets, `_locales` `__MSG_` resolution), with a
//! contained unpack writer. [`extension_storage`] adds the
//! per-extension `chrome.storage` model above the registry
//! (local/sync/session/managed areas isolated by extension
//! ID, Chrome quotas and sync write-rate limits, managed
//! read-only policy, session access levels, bounded
//! persistence re-validated on load). Inspecting/unpacking
//! grants and executes nothing. [`extension_api`] adds the
//! `chrome.*`/`browser.*` dispatch core above those layers:
//! a permission/context/manifest-version-gated API catalog
//! dispatching into the registry and storage models, with
//! runtime messaging/port routing, alarms, action state,
//! and event-listener delivery planning; namespaces without
//! a backing model refuse by name, and there is still no
//! extension runtime executing code (see GAPS.md).
//! [`extension_cookies`] is the `chrome.cookies` backing
//! model above the real [`netstate`] jar (normal + incognito
//! stores, host-access gating per granted match pattern,
//! get/getAll/set/remove/getAllCookieStores, CHIPS
//! `partitionKey`, `onChanged` change planning with Chrome
//! causes, tab-to-store registry, bounded persistence with
//! incognito never persisted); the API host owns the store
//! and exposes its jars for the shell to adopt, while live
//! fetch/`document.cookie` sync remains owed.
//! [`extension_history`] is the `chrome.history` backing
//! model (search/getVisits/addUrl/deleteUrl/deleteRange/
//! deleteAll over per-URL items and per-navigation visits
//! with transition types and referring-visit chains,
//! `onVisited`/`onVisitRemoved` change planning, incognito
//! visits never recorded, seeding from the library history,
//! bounded persistence re-validated whole on load); the API
//! host owns the store and exposes it for the shell to
//! adopt, while live navigation recording into it remains
//! owed.
//! [`extension_notifications`] is the `chrome.notifications`
//! backing model (four template types, per-extension
//! isolation, replace-on-create, merged-update validation,
//! Chrome image-URL rules, permission-level suppression,
//! click/button/close planning, bounded persistence
//! re-validated whole on load); the API host owns it for
//! the shell to render, while OS notification-center
//! wiring remains owed.
//! [`extension_web_navigation`] is the
//! `chrome.webNavigation` backing model (frame tree per tab,
//! checked navigation lifecycle, Chrome `UrlFilter` listener
//! filtering, incognito gating); the API host owns it and
//! exposes shell feeds, while live navigation feeding from
//! the running shell remains owed.
//! [`extension_tabs`] is the `chrome.tabs`/`chrome.windows`/
//! `chrome.tabGroups` backing model (window/tab/group
//! inventory with pinned/active/highlighted invariants,
//! incognito separation, zoom and per-tab navigation stacks,
//! event change planning, bounded persistence with incognito
//! never written); the API host owns it, shapes sensitive Tab
//! fields only with the `tabs` permission or granted host
//! access, and exposes it for the shell to seed/adopt, while
//! live adoption, pixel capture, and language detection
//! remain owed.
//! [`extension_downloads`] is the `chrome.downloads`
//! backing model (download-history registry shared by
//! `downloads`-permission extensions, URL/filename/header
//! validation, uniquify/overwrite/prompt conflict handling,
//! filename-determination arbitration, pause/resume/cancel
//! lifecycle with Chrome danger types and interrupt
//! reasons, full `DownloadQuery` search, erase/removeFile,
//! accept-danger prompting, per-extension shelf visibility,
//! bounded persistence with incognito never persisted and
//! live transfers restoring interrupted); it fetches,
//! writes and opens nothing -- the API host turns calls
//! into shell plans and the shell reports progress back.
//! [`extension_registry`] is
//! the installed-extension registry above those layers
//! (consent-gated install/update/uninstall, permission/host
//! grants, declarativeNetRequest evaluation), and
//! [`extension_update`] the update-check model beside it
//! (manifest `update_url` check planning, strict bounded
//! `gupdate` XML parsing, the offer decision engine, and
//! periodic/manual check scheduling with backoff and
//! declined-version suppression); neither fetches, downloads,
//! or executes extension code.
//! [`extension_install`] adds the install/consent/management
//! flow model driving the registry: proposal construction
//! (consent inventory, per-item acknowledgements, update
//! escalation diff, capability inventory), fingerprint-bound
//! single-use expiring consent, enterprise policy
//! (blocklist/allowlist/force-installed/developer mode),
//! gated enable/disable/uninstall plans with cleanup steps,
//! and a bounded audit log with re-validated persistence. It
//! decides what the shell shows and whether consent is valid;
//! no GUI prompt is drawn and no extension code executes.
//! [`reporting`] adds the Reporting API client model: endpoint
//! groups from `Reporting-Endpoints` / legacy `Report-To`,
//! NEL policies with deterministic sampling, typed report
//! bodies (CSP violation, COOP, COEP, deprecation,
//! intervention, crash, network-error) redacted at
//! construction, a bounded dedupe-coalescing queue, delivery
//! planning (`application/reports+json` batches plus the
//! legacy `application/csp-report` shape) with
//! priority/weighted endpoint choice, outcome handling
//! (410 endpoint removal, backoff retry), and bounded
//! persistence re-validated on load. It decides and plans;
//! the engine/fetch wiring that enqueues at violation sites
//! and transmits plans is still owed (see GAPS.md).
//! [`content_script_injection`] adds the content-script
//! injection planner above the registry query: frame-tree /
//! `run_at`-phase / world ordering, `all_frames` and
//! `match_about_blank` / `match_origin_as_fallback`
//! inheritance, restricted-scheme and file-access refusal,
//! granted-host-access gating, the `chrome.scripting`
//! dynamic-registration model with bounded persistence,
//! one-off `executeScript`/`insertCSS` planning, and
//! navigation lifecycle records. It plans and tracks; no
//! script executes until an extension runtime hosts it.
//! [`extension_action`] is the
//! action/popup/options/side-panel UI state model above the
//! manifest (global vs per-tab overrides, click dispatch
//! order, popup session bounds, options focus-existing,
//! side-panel options/behavior, toolbar pinning with bounded
//! persistence); it renders and executes nothing.
//! [`extension_menus`] is the
//! context-menu + keyboard-command backing model
//! (`chrome.contextMenus` / `chrome.commands`): per-extension
//! menu registry with parent trees, context/URL-pattern
//! filtering, render-plan grouping and `%s` substitution,
//! click dispatch with full `OnClickData`, shortcut
//! parsing/validation, suggested-key assignment with
//! cross-extension conflict detection and user remaps,
//! `commands.getAll` shaping, and bounded persistence; it
//! draws no native menu, installs no key listener, and
//! executes no extension code.
//! [`extension_bookmarks`] is the `chrome.bookmarks`
//! backing model: one profile-global bookmark tree with the
//! permanent folders (root / Bookmarks bar / Other / Mobile),
//! stable string IDs and `parentId`/`index` ordering,
//! create/update/move/remove/removeTree, get/getChildren/
//! getRecent/getSubTree/getTree/search, policy-managed
//! unmodifiable nodes, import-bracket event suppression, a
//! bridge to and from the flat [`library`] bookmarks model,
//! and bounded persistence re-validated whole on load; the
//! dispatch core delivers its `bookmarks.on*` events, and no
//! extension code executes.
//! [`web_anim`] adds the Leap-22 Web Animations API model
//! (effect timing, keyframe normalization, composite
//! sampling, the Animation state machine) that the JS
//! `element.animate` facades and the Leap-21 clock share.
//! [`restore`] adds multi-window session snapshots, crash
//! detection and selective restore planning above the
//! single-window session model. [`memory_saver`] adds the
//! tab-lifecycle layer: idle detection, discard eligibility
//! with protections, per-site exceptions, a memory-budget
//! discard planner, restore ordering and statistics (the GUI
//! still supplies audible/form signals and drops engine state
//! for discarded tabs). [`import_export`] adds the Leap-12
//! history/bookmarks import-export planner (Netscape HTML +
//! JSON format detection, canonical-URL dedupe, folder-tree
//! merge, conflict policies, dry-run report, gated
//! bookmarklets), [`download_queue`] the Leap-13
//! download-queue planner (concurrency/per-host caps,
//! priority aging, bandwidth/disk budgets, retry backoff,
//! stall restart, duplicate/filename de-collision) above
//! the single-download state machine, and
//! [`permission_planner`] the per-site
//! permission planner above the Leap-9 store (strict origin
//! canonicalisation, one-time allow/block, opt-in parent
//! inheritance, embedded/gesture restrictions, deny-by-default
//! device capabilities, bounded audit), and [`site_data`]
//! the Leap-14 site-data planner (per-origin/per-site usage
//! rollups across cookies/storage/cache buckets, three-level
//! quota write planning with eviction, third-party
//! partitioning, expiry/inactivity/clear-on-exit cleanup
//! planning, persistence protection) above the individual
//! stores. See README.md and `engine`
//! module docs. `agent` adds the
//! semantic agent facade (permissions, confirmation, audit;
//! history behind its own grant).

pub mod agent;
pub mod anim_clock;
pub mod autofill;
pub mod content_script_injection;
pub mod css_anim;
pub mod declarative_net;
pub mod download_queue;
pub mod downloads;
pub mod editor;
pub mod engine;
pub mod extension_background;
pub mod extension_bookmarks;
pub mod extension_menus;
pub mod extension_notifications;
pub mod extension_api;
pub mod extension_cookies;
pub mod extension_history;
pub mod extension_downloads;
pub mod extension_action;
pub mod extension_install;
pub mod extension_package;
pub mod extension_registry;
pub mod extension_storage;
pub mod extension_tabs;
pub mod extension_web_navigation;
pub mod extension_update;
pub mod extensions;
pub mod favicon;
pub mod forms;
pub mod gzip;
pub mod i18n;
pub mod import_export;
pub mod js;
pub mod library;
pub mod memory_saver;
pub mod message_clone;
pub mod mirror;
pub mod netstate;
pub mod omnibox;
pub mod permission_planner;
pub mod permissions;
pub mod pickers;
pub mod print;
pub mod profile;
pub mod public_suffix;
pub mod reading_list;
pub mod regex;
pub mod reporting;
pub mod restore;
pub use crabby_suite_ui::png;
pub mod service_worker;
pub mod session;
pub mod site_data;
pub mod storage;
pub mod strip;
pub mod tools;
pub mod transport_security;
pub mod url;
pub mod urlpattern;
pub mod web_anim;
pub mod web_security;
pub mod webapi;
pub mod webfonts;
pub mod websocket;

pub use agent::{
    redact_url_for_audit, ActionInfo as AgentActionInfo, AgentApi, AgentPermissions,
    AuditEntry as AgentAuditEntry, BrowserHealth, DiscardExceptionView, DiscardPlanView,
    ExportPlanView, ImportPlanView, MemorySaverStatusView, PermissionPlanView, ReadingSnapshotView,
    RestoreSummaryView, ServiceWorkerView, SiteDataCleanupView, SiteDataUsageView,
    SiteDataWriteView, SitePermissionView, SnapshotView, TabGroupView, TabView, MAX_AUDIT_ENTRIES,
};
pub use anim_clock::{
    AnimEvent, AnimEventKind, AnimationRuntime, FRAME_MS as ANIM_FRAME_MS, MAX_ACTIVE_ANIMATIONS,
    MAX_ACTIVE_TRANSITIONS, MAX_SNAPSHOT_ELEMENTS,
};
pub use autofill::{
    classify as classify_field, origin_allows_autofill, plan_fill, AutofillProfile, FieldInfo,
    FieldKind, FillDecision, PlannedFill,
};
pub use content_script_injection::{
    ContentScriptEngine, ContentScriptStats, ExtensionScriptSource, FrameKind, FrameNode,
    InjectionOrigin, InjectionPlan, InjectionStep, OneOffInjection, OneOffTarget,
    RegisteredContentScript, RunAt, ScriptWorld, SkipReason as InjectionSkipReason,
    SkippedInjection, MAX_DYNAMIC_CONTENT_SCRIPTS, MAX_DYNAMIC_STATE_BYTES, MAX_FRAMES_PER_TAB,
    MAX_PLAN_STEPS, MAX_REGISTRATION_FILES, MAX_REGISTRATION_ID_CHARS, MAX_REGISTRATION_PATTERNS,
};
pub use css_anim::{
    animation_progress, apply_animation_longhand, apply_transition_longhand, find_keyframes,
    parse_anim_value, parse_animation_shorthand, parse_keyframes, parse_time_ms,
    parse_transition_shorthand, sample_animation, sample_keyframes, transition_for, AnimValue,
    AnimationDirection, AnimationPhase, AnimationSpec, FillMode, JumpTerm, Keyframe, KeyframesRule,
    RunningTransition, TimingFunction, TransitionSpec,
};
pub use download_queue::{
    allocate_bandwidth, canonical_queue_url, de_collide_filename, effective_tier,
    plan_download_queue, queue_host, retry_backoff_secs, HoldReason, PlannedDownload,
    QueueCandidate, QueueDecisionKind, QueuePlan, QueuePolicy, QueuePriority, QueueSummary,
    ResumeKind, WaitReason, DEFAULT_AGING_STEP_SECS, DEFAULT_DISK_RESERVE_BYTES,
    DEFAULT_MAX_CONCURRENT, DEFAULT_MAX_PER_HOST, DEFAULT_MIN_SHARE_BPS, DEFAULT_RETRY_BASE_SECS,
    DEFAULT_RETRY_MAX_SECS, DEFAULT_STALL_AFTER_SECS, DEFAULT_UNKNOWN_SIZE_ALLOWANCE,
    MAX_BANDWIDTH_CAP_BPS, MAX_CONCURRENT, MAX_PER_HOST, MAX_QUEUE_CANDIDATES, MAX_RETRY_SECS,
    MAX_STALL_AFTER_SECS, MIN_CONCURRENT, MIN_PER_HOST,
};
pub use downloads::{
    decide as decide_download, downloads_dir, is_executable_name, parse_content_disposition,
    parse_content_range, part_path_for, range_verdict, save_download, sha256_hex, unique_path,
    validators_from_headers, ContentRange, DownloadReason, NavigationDisposition, PartDownload,
    RangeVerdict, ResumeState, MAX_SAVE_BYTES,
};
pub use editor::{parse_tags, ChromeEditor, EditorField, EditorTarget};
pub use engine::{
    approx_measure, cache_bytes, clear_cache, clear_cookies, computed_style_at,
    computed_style_detached, cookie_count, css_escape, css_supports, decode_entities,
    document_cookie, effective_overflow, element_at_path, fetch, fetch_api, fetch_binary,
    fetch_binary_fetched_with_referrer, fetch_binary_from, fetch_binary_with_referrer,
    fetch_download, fetch_from, fetch_from_with_policy, fetch_range, fetch_request,
    fetch_request_from, fetch_subresource, fetch_subresource_from,
    fetch_subresource_with_referrer, fetch_worker_script, host_address_space, hsts_pinned_count,
    hsts_upgraded_url, image_url_for, is_blocked_link, is_redirect_status, layout_document,
    layout_document_animated,
    layout_document_viewport, layout_document_viewport_with_scroll, layout_document_with_state,
    open_net_state, parse_css, parse_declarations, parse_declarations_full, parse_html,
    parse_media_query_list, parse_tracks, pick_srcset, propagate_root_overflow,
    pseudo_computed_style_at, redirect_refusal, resolve_url, scrollbar_offset_for_thumb,
    scrollbar_thumb, serialize_computed_style, set_block_third_party_cookies, set_document_cookie,
    status_text_for, validate_download_url, AddressSpace, AlignItems, AttrOp, AttrSelector,
    BorderRadius, Clear, ClipRect, Combinator, ComputedStyle, Containment, ControlHit, ControlKind,
    CornerRadii, CredentialsMode, CssColor, CssImport, Declaration, Display, Document, Element,
    FetchError, Fetched, FlexDirection, FloatSide, FormInfo, FormState, HttpRequest,
    InterceptedResponse, Justify, Layout, LinkHit, MediaEnv, MediaQuery, MediaQueryList, Node,
    Offset, Overflow, Paint, Position, PseudoClass, RadiusValue, RedirectMode, RootOverflow,
    RoundedClip, ScrollBox, ScrollState, ScrollbarHit, SelectOptionHit, Selector, SimpleSelector,
    StyleRule, StyleSheet, TrackSize, ViewportOverflowSource, MAX_DOWNLOAD_BYTES, MAX_IMAGE_BYTES,
    MAX_REDIRECTS, MAX_ROUNDED_CLIPS, SCROLLBAR_MIN_THUMB, SCROLLBAR_W,
};
pub use extension_background::{
    event_permission as background_event_permission, BackgroundDelivery, BackgroundHost,
    BackgroundKind, BackgroundListener, BackgroundSnapshot, HostState as BackgroundHostState,
    SkipReason as BackgroundSkipReason, StopNotice as BackgroundStopNotice,
    StopReason as BackgroundStopReason, WakeOutcome as BackgroundWakeOutcome, WakeReason,
    BACKOFF_BASE_MS as BACKGROUND_BACKOFF_BASE_MS, BACKOFF_CAP_MS as BACKGROUND_BACKOFF_CAP_MS,
    FAILURE_WINDOW_MS as BACKGROUND_FAILURE_WINDOW_MS,
    IDLE_TIMEOUT_MS as BACKGROUND_IDLE_TIMEOUT_MS,
    MAX_BACKGROUND_EXTENSIONS, MAX_BACKGROUND_STATE_BYTES, MAX_LIFETIME_MS as BACKGROUND_MAX_LIFETIME_MS,
    MAX_LISTENERS_PER_EXTENSION, MAX_QUEUED_DELIVERIES as MAX_QUEUED_BACKGROUND_DELIVERIES,
    QUARANTINE_FAILURES as BACKGROUND_QUARANTINE_FAILURES,
    START_TIMEOUT_MS as BACKGROUND_START_TIMEOUT_MS,
};
pub use extension_api::{
    api_descriptor, ApiCall, ApiCaller, ApiCompletion, ApiContextKind, ApiDescriptor,
    ApiEventDelivery, ApiOutcome, ApiPlan, ExtensionApiHost, MvSupport, API_CATALOG,
    MAX_ALARMS_PER_EXTENSION, MAX_API_LISTENERS, MAX_API_PORTS, MAX_API_STATE_BYTES,
    MAX_BADGE_TEXT_CHARS, MAX_MESSAGE_BYTES, MAX_PENDING_MESSAGES, MIN_ALARM_PERIOD_MS,
};
pub use extension_tabs::{
    glob_match as tab_glob_match, tab_url_matches, validate_tab_url, CreateTabProps,
    CreateWindowProps, ExtTab, ExtTabGroup, ExtWindow, ExtensionTabs, GroupColor as TabGroupColor, GroupQuery,
    MutedInfo as TabMutedInfo, TabChangeInfo, TabQuery, TabStatus, TabWindowEvent, TabsMutation,
    UpdateTabProps, UpdateWindowProps, WindowState, WindowType, ZoomSettings,
    DEFAULT_ZOOM_FACTOR, MAX_INVENTORY_TABS, MAX_TAB_GROUPS, MAX_TAB_NAV_STACK,
    MAX_TAB_TITLE_CHARS, MAX_TAB_URL_CHARS, MAX_TAB_WINDOWS, MAX_TABS_STATE_BYTES,
    TAB_GROUP_ID_NONE, TAB_ID_NONE, WINDOW_ID_CURRENT, WINDOW_ID_NONE,
};
pub use extension_cookies::{
    ChangeCause as CookieChangeCause, CookieCaller, CookieChange, CookieStoreId, CookieStoreInfo,
    ExtCookie, ExtSameSite, ExtensionCookies, GetAllDetails as CookieGetAllDetails,
    GetDetails as CookieGetDetails, PartitionFilter, PartitionKey as CookiePartitionKey,
    PartitionKeyInput, RemoveDetails as CookieRemoveDetails, RemoveOutcome as CookieRemoveOutcome,
    SetDetails as CookieSetDetails, SetOutcome as CookieSetOutcome, INCOGNITO_STORE_ID,
    MAX_COOKIE_STATE_BYTES, MAX_COOKIE_TABS, NORMAL_STORE_ID,
};
pub use extension_notifications::{
    ExtNotification, ExtensionNotifications, NotificationButton, NotificationCreateOutcome,
    NotificationEvent, NotificationItem, NotificationOptions, NotificationPermissionLevel,
    NotificationTemplate, MAX_NOTIFICATIONS_PER_EXTENSION, MAX_NOTIFICATIONS_TOTAL,
    MAX_NOTIFICATION_BUTTONS, MAX_NOTIFICATION_ID_CHARS, MAX_NOTIFICATION_ITEMS,
    MAX_NOTIFICATION_MESSAGE_CHARS, MAX_NOTIFICATION_STATE_BYTES,
    MAX_NOTIFICATION_TITLE_CHARS, MAX_NOTIFICATION_URL_CHARS,
};
pub use extension_web_navigation::{
    nav_filters_match, ExtensionWebNavigation, NavEvent, NavFrame, NavUrlFilter, NavigationStart,
    TransitionQualifier, MAX_DOCUMENT_ID_CHARS, MAX_FILTER_CRITERION_CHARS, MAX_FILTER_PORTS,
    MAX_FILTER_SCHEMES, MAX_NAV_ERROR_CHARS, MAX_NAV_FRAMES, MAX_NAV_FRAMES_PER_TAB, MAX_NAV_TABS,
    MAX_NAV_URL_BYTES, MAX_URL_FILTERS,
};
pub use extension_history::{
    DeleteRangeOutcome as HistoryDeleteRangeOutcome, ExtensionHistory, HistoryItem,
    HistoryRemoved, HistorySearchQuery, RecordOutcome as HistoryRecordOutcome, TransitionType,
    VisitItem, MAX_HISTORY_ITEMS, MAX_HISTORY_SEARCH_CHARS, MAX_HISTORY_SEARCH_RESULTS,
    MAX_HISTORY_STATE_BYTES, MAX_HISTORY_VISITS,
};
pub use extension_downloads::{
    iso8601_ms as download_iso8601_ms,
    parse_iso8601_ms as parse_download_iso8601_ms, validate_download_filename,
    validate_download_url as validate_extension_download_url,
    DangerType as DownloadDangerType,
    DeltaValue as DownloadDeltaValue, DownloadChange, DownloadDelta, DownloadItem,
    DownloadOptions, DownloadQuery, DownloadState as ExtensionDownloadState,
    ExtensionDownloads,
    FilenameConflictAction, InterruptReason as DownloadInterruptReason,
    MAX_DOWNLOAD_BODY_BYTES, MAX_DOWNLOAD_FILENAME_CHARS, MAX_DOWNLOAD_HEADERS,
    MAX_DOWNLOAD_ITEMS, MAX_DOWNLOAD_STATE_BYTES, MAX_DOWNLOAD_URL_CHARS,
};
pub use extension_action::{
    ActionChange, ActionClickEvent, ActionField, ActionKind, ActionStateView, ActionUiUsage,
    BadgeColor, ClickOutcome, ExtensionActionUi, IconSet, OptionsOutcome, PopupCloseReason,
    PopupSession, SidePanelSession, SidePanelView, DEFAULT_BADGE_BACKGROUND,
    DEFAULT_BADGE_TEXT_COLOR, MAX_ACTION_CHANGE_RECORDS, MAX_ACTION_EXTENSIONS,
    MAX_ACTION_STATE_BYTES, MAX_ACTION_TABS_PER_EXTENSION, MAX_ACTION_TITLE_CHARS,
    MAX_BADGE_TEXT_CHARS as MAX_ACTION_BADGE_TEXT_CHARS, MAX_ICON_SIZES, MAX_ICON_SIZE_PX, MAX_QUEUED_CLICK_EVENTS,
    POPUP_MAX_HEIGHT_PX, POPUP_MAX_WIDTH_PX, POPUP_MIN_PX,
};
pub use extension_bookmarks::{
    BookmarkCreate, BookmarkDestination, BookmarkEvent, BookmarkNode, BookmarkSearch,
    BookmarkTree, BookmarkUnmodifiable, BookmarkUpdate, BOOKMARKS_BAR_ID, MANAGED_BOOKMARKS_ID,
    MAX_BOOKMARK_DEPTH, MAX_BOOKMARK_NODES, MAX_BOOKMARK_RECENT, MAX_BOOKMARK_STATE_BYTES,
    MAX_BOOKMARK_TITLE_CHARS, MAX_MANAGED_BOOKMARKS, MOBILE_BOOKMARKS_ID, OTHER_BOOKMARKS_ID,
    ROOT_ID as BOOKMARK_ROOT_ID,
};
pub use extension_install::{
    AckKind, AuditEntry, AuditEvent, CapabilityInventory, CleanupStep, ConsentItem,
    DecisionOutcome, EscalationDiff, ExtensionInstallFlow, ExtensionPolicy, InstallChannel,
    InstallDecision, InstallProposal, ManagementAction, ManagementPlan, OptionalChoice,
    MAX_INSTALL_AUDIT_ENTRIES, MAX_INSTALL_STATE_BYTES, MAX_INSTALL_TEXT_CHARS,
    MAX_PENDING_PROPOSALS, MAX_POLICY_IDS, PROPOSAL_TTL_MS,
};
pub use extension_menus::{
    parse_shortcut, substitute_title, CommandDispatch, CommandInfo, CommandRegistry,
    CommandRoute, ExtensionMenus, MenuClickDispatch, MenuClickRoute, MenuContext, MenuCreate,
    MenuItem, MenuItemType, MenuRegistry, MenuRenderEntry, MenuUpdate, OnClickData, RightClick,
    Shortcut, ShortcutDiagnostic, ShortcutPlatform, MAX_MENU_DEPTH, MAX_MENU_EXTENSIONS,
    MAX_MENU_ID_CHARS, MAX_MENU_ITEMS_PER_EXTENSION, MAX_MENU_STATE_BYTES, MAX_MENU_TITLE_CHARS,
    MAX_MENU_URL_PATTERNS, MAX_SELECTION_TEXT_CHARS, MAX_SUGGESTED_SHORTCUTS,
};
pub use extension_package::{
    extension_id_from_crx_id, extension_id_from_public_key, inspect_package,
    is_valid_extension_id, unpacked_extension_id, ExtensionPackage, LoadedRuleset,
    PackageEntry, PackageFormat, PackageReport, SignatureStatus, UnpackReport,
    MAX_CRX_HEADER_BYTES, MAX_PACKAGE_BYTES, MAX_PACKAGE_ENTRIES, MAX_PACKAGE_FILE_BYTES,
    MAX_PACKAGE_PATH_CHARS, MAX_PACKAGE_RATIO, MAX_PACKAGE_TOTAL_BYTES,
};
pub use extension_registry::{
    ContentScriptMatch, ExtensionRegistry, ExtensionResource, ExtensionSummary, InstallConsent,
    InstallOutcome, InstallSource, InstalledExtension, InstalledFile, InstalledRuleset,
    MatchedRuleRecord, MatchedRuleRef, RegistryDecision, RuleSource, SuppressedRule,
    MAX_DYNAMIC_RULES, MAX_DYNAMIC_SESSION_REGEX_RULES, MAX_ENABLED_STATIC_RULESETS,
    MAX_ENABLED_STATIC_RULES_TOTAL, MAX_EVALUATION_REFS, MAX_INSTALLED_EXTENSIONS,
    MAX_MATCHED_RULE_HISTORY, MAX_MERGED_HEADER_OPS, MAX_REGISTRY_STATE_BYTES, MAX_SESSION_RULES,
    MAX_STATIC_RULESETS,
};
pub use extension_storage::{
    ExtensionStorage, GetKeys, SessionAccessLevel, StorageArea, StorageChange,
    StorageContext, StorageError, StoragePermissions, StorageUsage, StorageValue,
    LOCAL_QUOTA_BYTES, MANAGED_QUOTA_BYTES, MAX_STORAGE_EXTENSIONS,
    MAX_STORAGE_KEY_BYTES, MAX_STORAGE_STATE_BYTES, MAX_STORAGE_VALUE_DEPTH,
    MAX_STORAGE_VALUE_NODES, SESSION_QUOTA_BYTES, SYNC_MAX_ITEMS,
    SYNC_MAX_WRITES_PER_HOUR, SYNC_MAX_WRITES_PER_MINUTE, SYNC_QUOTA_BYTES,
    SYNC_QUOTA_BYTES_PER_ITEM, UNLIMITED_LOCAL_QUOTA_BYTES,
};
pub use extension_update::{
    compare_extension_versions, evaluate_update, parse_update_manifest, plan_update_check,
    plan_update_checks, AppUpdate, AvailableUpdate, ExtensionUpdateState, InstalledForUpdate,
    ManualCheck, UpdateCheckRequest, UpdateDecision, UpdateManifest, UpdateScheduler,
    UpdateStatus, MAX_UPDATE_APPS, MAX_UPDATE_BATCH_EXTENSIONS, MAX_UPDATE_IDS_PER_REQUEST,
    MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SCHEDULE_ENTRIES, MAX_UPDATE_STATE_BYTES,
    MAX_UPDATE_URL_BYTES, UPDATE_BACKOFF_BASE_MS, UPDATE_BACKOFF_MAX_MS,
    UPDATE_CHECK_INTERVAL_MS, UPDATE_INITIAL_SPREAD_MS, UPDATE_MANUAL_MIN_INTERVAL_MS,
};
pub use extensions::{
    glob_match, parse_extension_version, parse_manifest, parse_manifest_bytes,
    parse_match_pattern, Action as ExtensionAction, Background as ExtensionBackground,
    ContentScript, Diagnostic as ManifestDiagnostic, ExtensionManifest, HostAccess,
    HostPattern, ManifestReport, MatchPattern, Permission as ExtensionPermission,
    Risk as PermissionRisk, SchemePattern, Severity as ManifestSeverity,
    WebAccessibleResource, MAX_CONTENT_SCRIPTS,
    MAX_DIAGNOSTICS as MAX_MANIFEST_DIAGNOSTICS,
    MAX_JSON_DEPTH as MAX_MANIFEST_JSON_DEPTH, MAX_MANIFEST_BYTES, MAX_MATCH_PATTERNS,
    MAX_PERMISSIONS as MAX_EXTENSION_PERMISSIONS,
};
pub use favicon::{
    capture as capture_favicon, decode_ico, discover_candidates as discover_favicon_candidates,
    fallback_url as favicon_fallback_url, fetch_for_document as fetch_favicon_for_document,
    Favicon, MAX_FAVICON_B64_CHARS, MAX_FAVICON_BYTES, MAX_FAVICON_CANDIDATES, MAX_FAVICON_DIM,
};
pub use forms::{
    encode_multipart, encode_text_plain, encode_urlencoded, submit_form, submit_form_from_document,
    ControlKind as FormControlKind, Enctype, Form, FormControl, FormEntry, FormMethod,
    SelectOption, Submission,
};
pub use import_export::{
    apply_import_plan, canonical_folder_path, canonical_import_url, detect_import_format,
    json_escape, plan_export, plan_import, CanonicalUrl, ConflictPolicy, ExportFormat, ExportPlan,
    ExportPolicy, ExportReport, FolderMergePolicy, FormatDetection, ImportAction,
    ImportApplyReport, ImportFormat, ImportPlan, ImportPolicy, ImportReport, ImportTarget,
    IntraDedupe, LibraryItemKind, PlannedImport, UrlReject, MAX_EXPORT_BYTES, MAX_FOLDER_DEPTH,
    MAX_FOLDER_PATH_CHARS, MAX_FOLDER_SEGMENT_CHARS, MAX_IMPORT_FOLDERS, MAX_IMPORT_PLAN_ITEMS,
    MAX_JSON_DEPTH, MAX_JSON_NODES,
};
pub use js::{
    dispatch_page_event, dispatch_page_event_detailed, dispatch_scroll_events,
    drain_page_animations, run_document_scripts, run_document_scripts_with_runtime,
    sw_drop_all_worker_realms, DispatchOutcome, ElementScrollMetrics, EventDetailValue,
    PageRuntime, ScriptReport, ScrollRequest,
};
pub use library::{
    clean_display_text, clean_sha256, clean_validator, filename_from_url, history_day_label,
    human_bytes, sanitize_filename, storable_url, Bookmark, Bookmarks, Download, DownloadState,
    Downloads, History, HistoryEntry, ResumePlan, MAX_BOOKMARKS, MAX_DOWNLOADS,
    MAX_DOWNLOAD_ATTEMPTS, MAX_TITLE_CHARS, MAX_URL_BYTES, MAX_VALIDATOR_CHARS,
};
pub use memory_saver::{
    normalize_exception_pattern, ApplyReport, DiscardPlan, DiscardReason, DiscardTrigger,
    Evaluation, ExceptionKind, KeptTab, LifecycleEvent, LifecycleEventKind, LifecycleState,
    LifecycleStats, MemorySaver, MemorySaverPolicy, MemorySaverSummary, PlannedDiscard,
    PlannedRestore, PolicyLoadReport, ProtectionReason, RestoreBatchPlan, RestoreError,
    RestoreOutcome, RestoreRequest, RestoreSkipReason, RestoreTrigger, SaverMode, SiteException,
    TabHostSignals, TabLifecycle, TabMemorySample, TabSignals, Verdict as DiscardVerdict,
    DEFAULT_IDLE_THRESHOLD_SECS, DEFAULT_RESTORE_GRACE_SECS, DEFAULT_TAB_EST_BYTES,
    MAX_DISCARDS_PER_PASS, MAX_EAGER_RESTORES, MAX_IDLE_THRESHOLD_SECS, MAX_LIFECYCLE_EVENTS,
    MAX_MEMORY_BUDGET_BYTES, MAX_PLAN_INPUTS, MAX_RESTORE_DELAY_MS, MAX_RESTORE_GRACE_SECS,
    MAX_SITE_EXCEPTIONS, MAX_TAB_EST_BYTES, MAX_TRACKED_TABS, MIN_IDLE_THRESHOLD_SECS,
    MIN_MEMORY_BUDGET_BYTES, RESTORE_STAGGER_MS,
};
pub use mirror::{
    about_layout, autofill_layout, autofill_row_layout, dialog_buttons, find_bar_layout,
    flow as mirror_flow, leading as mirror_leading, leading_icon_cx, print_layout,
    print_scale_buttons, row_layout as mirror_row_layout, segment_rect, start_layout, start_tile,
    status_card_layout, text_end, text_start, toggle_knob_cx, trailing as mirror_trailing,
    AboutLayout, AutofillLayout, AutofillRowLayout, DialogButtons, FindBarLayout, MRect,
    PrintLayout, RowLayout, StartLayout, StatusCardLayout, TextAnchor,
};
pub use netstate::{
    schemeful_site, CacheDecision, CacheEntry, CacheLookup, CacheMode, Cookie, CookieContext,
    CookieJar, HttpCache, NetState, RequestCacheDirectives, SameSite, LAX_ALLOW_UNSAFE_SECS,
    MAX_VARIANTS_PER_URL, MAX_VARY_FIELDS, MAX_VARY_VALUE_BYTES,
};
pub use omnibox::{Omnibox, OmniboxRow, MAX_OMNIBOX_QUERY_CHARS, MAX_OMNIBOX_ROWS};
pub use permission_planner::{
    apply_expiry_sweep, canonical_origin, parent_origins, plan_expiry_sweep, plan_reset,
    CanonicalOrigin, Capability, ExpiryRow, ExpirySweepPlan, PermissionAuditEntry,
    PermissionBatchPlan, PermissionOutcome, PermissionPlan, PermissionPlannerPolicy,
    PermissionRequest, PermissionSource, PromptOption, PromptPlan, ResetPlan, ResolutionStep,
    SessionPermissionPlanner, MAX_EXPIRY_ROWS, MAX_ONCE_TTL_SECS, MAX_ONE_TIME_DECISIONS,
    MAX_PERMISSION_AUDIT, MAX_PERMISSION_BATCH,
};
pub use permissions::{
    is_secure_origin, origin_key, Decision, DecisionSource, DefaultRow, EffectiveDecision,
    PermissionEntry, PermissionKind, PermissionPrompt, SitePermissions, SiteRow, Verdict,
    MAX_PERMISSION_ENTRIES, MAX_TTL_SECS,
};
pub use pickers::{
    accept_matches, dropdown_scroll, first_enabled, list_dir, mime_for_ext, next_enabled,
    normalize_hex, picker_start_dir, FileEntry as PickerFileEntry, COLOR_PALETTE, MAX_UPLOAD_BYTES,
};
pub use png::encode_png_argb;
pub use print::{
    paginate, parse_page_range, render_pdf, wrap_text, Margins, Orientation, PageSize, PdfOutput,
    PrintLine, PrintPage, PrintSettings,
};
pub use profile::{profile_dir, Profile, PROFILE_ENV, PROFILE_FILE};
pub use reading_list::{
    derive_save_metadata, snapshot_export_filename, thumbnail_for, ReadingItem, ReadingList,
    ReadingSnapshot, ReadingSort, SaveMetadata, Thumbnail, MAX_SNAPSHOT_CHARS,
    MAX_SNAPSHOT_PARAGRAPHS,
};
pub use reporting::{
    extract_csp_reporting, legacy_csp_report_json, normalize_origin, parse_nel,
    parse_report_to, parse_reporting_endpoints, redact_report_url, resolve_report_uri,
    should_sample, validate_endpoint_url, CrashReason, CspReporting, DeliveryOutcome,
    DeliveryPlan, Disposition as ReportDisposition, DropReason as ReportDropReason,
    EndpointGroup, EnqueueOutcome, IngestReport, NelPhase, NelPolicy, OutcomeReport,
    QueuedReport, ReportBody, ReportInput, ReportType, ReportingClient, ReportingDiagnostic,
    ReportingEndpoint, ReportingStats, DEFAULT_GROUP_MAX_AGE_SECS, DELIVERY_BACKOFF_BASE_MS,
    DELIVERY_BACKOFF_MAX_MS, MAX_DELIVERY_ATTEMPTS, MAX_DELIVERY_BATCH_BYTES,
    MAX_DELIVERY_BATCH_REPORTS, MAX_ENDPOINTS_PER_GROUP, MAX_ENDPOINT_GROUPS_PER_ORIGIN,
    MAX_ENDPOINT_URL_BYTES, MAX_GROUP_MAX_AGE_SECS,
    MAX_GROUP_NAME_CHARS as MAX_REPORTING_GROUP_NAME_CHARS, MAX_POLICY_CHARS,
    MAX_QUEUED_REPORTS_PER_ORIGIN, MAX_QUEUED_REPORTS_TOTAL, MAX_REPORTING_HEADER_BYTES,
    MAX_REPORTING_STATE_BYTES, MAX_REPORT_FIELD_CHARS, MAX_REPORT_SAMPLE_CHARS,
    REPORT_DEDUPE_WINDOW_MS, REPORT_MAX_AGE_MS,
};
pub use restore::{
    apply_restore_plan, capture_snapshot, plan_restore, sanitize_form_fields, validate_restore_url,
    DedupeMode, FormFieldInput, LoadReport as RestoreLoadReport, LoadedStore, PlannedTab,
    PlannedWindow, PruneReport, RestoreOffer, RestorePlan, RestoreSelection, RestoredWindow,
    RetentionPolicy, RunMarker, SafeFormField, SessionSnapshot, SkipReason, SkippedTab,
    SnapshotScheduler, SnapshotStore, SnapshotTrigger, StartupAssessment, StartupKind, TabExtras,
    TabRef, TabSnapshot, WindowCapture, WindowGeometry, WindowSnapshot,
    DEFAULT_SNAPSHOT_INTERVAL_SECS, DEFAULT_STALE_HEARTBEAT_SECS, MAX_FORM_FIELDS,
    MAX_FORM_NAME_CHARS, MAX_FORM_VALUE_CHARS, MAX_SNAPSHOTS, MAX_SNAPSHOT_TABS, MAX_WINDOWS,
    RESTORE_FILE,
};
pub use service_worker::{
    clear_service_workers, clear_service_workers_for_origin, open_service_workers, sw_client_close,
    sw_client_navigate, sw_client_open, sw_counts, sw_live_counts, ClientRecord,
};
pub use session::{
    host_key, sanitize_group_name, GroupColor, LoadState, NavEntry, Session, SiteZoom, StripItem,
    Tab, TabGroup, MAX_GROUPS, MAX_GROUP_NAME_CHARS, MAX_RECENTLY_CLOSED, MAX_TABS, MAX_TAB_STACK,
    ZOOM_LADDER,
};
pub use site_data::{
    normalize_entries, plan_cleanup, plan_write, usage_report, BucketKind, CleanupAction,
    CleanupPlan, CleanupReason, CleanupTrigger, Eviction, NormalizedEntry, OriginUsage,
    RefuseReason, RefusedEntry, SiteDataEntry, SiteDataPolicy, SiteUsage, UsageReport,
    WriteDecision, WriteDenial, WriteRequest, DEFAULT_GLOBAL_BUDGET_BYTES,
    DEFAULT_INACTIVE_PURGE_SECS, DEFAULT_ORIGIN_QUOTA_BYTES, MAX_ENTRY_BYTES, MAX_ENTRY_ITEMS,
    MAX_SITE_DATA_ENTRIES,
};
pub use storage::{
    clear_web_storage, open_web_storage, origin_for_url, storage_counts,
    MAX_STORAGE_BYTES_PER_ORIGIN,
};
pub use strip::{
    apply_drop, import_tear_off, mirror_x, move_block_keyboard, move_tab_keyboard, plan_strip,
    plan_tear_off, remove_torn_tabs, reorder_destination, resolve_drop, ChipMode, DragEffect,
    DropCell, DropTarget, StripCellInput, StripPlan, StripRect, TabDrag, TabMode, TabSelection,
    TearOffPlan, TornGroup, TornTab, CAPTION_W, CELL_GAP, CHIP_COUNT_W, CHIP_MAX_W,
    DRAG_THRESHOLD_PX, LEADING_W, MAX_TEAROFF_BYTES, MAX_TEAROFF_TABS, NEW_TAB_W, PINNED_W,
    TAB_MAX_W, TAB_MIN_W, TEAR_OFF_DY,
};
pub use tools::{
    apply_clear, extract_reader, suggestions, suggestions_with_reading, ClearReport,
    ClearSelection, DataStores, FindInPage, PrivacySettings, ReaderDoc, ReaderPrefs, ReaderTheme,
    Suggestion, TrackingProtection,
};
pub use url::{
    is_local_host, parse_absolute, parse_address, preprocess_url_input, Address, InternalPage,
    ParsedUrl, SearchEngine,
};
pub use web_anim::{
    add_values, computed_timing, normalize_keyframes, Composite, ComputedTiming, EffectTiming,
    IterationComposite, KeyframeEffectModel, PlayState, RawKeyframe, ReplaceState, SharedEffect,
    WebAnimEvent, WebAnimation, MAX_ANIM_ID_CHARS, MAX_WEB_ANIMATIONS,
};
pub use webapi::{
    atob, base64_decode_forgiving, base64_encode, btoa, clamp_u8, complete_prefix_len,
    decode_bytes, decode_windows_1252, dom_exception_code, encode_into, format_uuid_v4,
    normalize_blob_type, random_bytes, slice_range, DataViewKind, Encoding, TypedKind,
    MAX_RANDOM_VALUES_BYTES, MAX_WEBAPI_BYTES,
};

pub use transport_security::{
    content_type_essence, cross_origin_isolated, embedding_block, framing_block, has_nosniff,
    is_secure_context_url, nosniff_block, referrer_header, schemeful_same_site, Coep, Coop, Corp,
    EmbedMode, HstsStore, NosniffKind, PermissionsPolicy, ReferrerPolicy, XFrameOptions,
};
pub use urlpattern::{
    ComponentMatch as UrlPatternComponentMatch, UrlPattern, UrlPatternInit, UrlPatternMatch,
};
pub use web_security::{
    check_actual_response, check_preflight_response, filter_exposed_headers, is_cross_origin,
    mixed_content_verdict, needs_preflight, origin_of, verify_integrity, CspPolicy, CspSet,
    MixedVerdict, ResourceKind,
};
pub use websocket::{
    accept_key as websocket_accept_key, close_payload as websocket_close_payload, encode_frame,
    generate_key as websocket_generate_key, is_valid_subprotocol, is_valid_wire_close_code,
    validate_close_args, validate_subprotocols, validate_url as validate_websocket_url,
    ClientHandshake as WebSocketHandshake, CloseInfo as WebSocketCloseInfo,
    Frame as WebSocketFrame, FrameDecoder as WebSocketFrameDecoder,
    HandshakeOutcome as WebSocketHandshakeOutcome, Message as WebSocketMessage,
    MessageAssembler as WebSocketMessageAssembler, Opcode as WebSocketOpcode,
    ReadyState as WebSocketReadyState, ReceiveOutcome as WebSocketReceiveOutcome,
    Role as WebSocketRole, WsConnection, WsError, WsEvent, MAX_CLOSE_REASON_BYTES,
    MAX_HANDSHAKE_HEAD_BYTES, MAX_MESSAGE_BYTES as MAX_WEBSOCKET_MESSAGE_BYTES, MAX_SUBPROTOCOLS,
    MAX_SUBPROTOCOL_CHARS,
};
