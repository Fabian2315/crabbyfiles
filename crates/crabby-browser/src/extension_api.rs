//! `chrome.*` / `browser.*` extension API dispatch core: the
//! layer that decides which API a given extension context may
//! call, validates its arguments, and dispatches into the
//! models that exist (installed-extension registry,
//! per-extension storage) or into state owned here (alarms,
//! action badge/title/enable state, message/port routing,
//! event-listener registry).
//!
//! This closes the "`chrome.*`/`browser.*` API surface
//! (including dispatching it into the storage model)" item in
//! GAPS.md. Semantics modeled on Chrome's extension APIs:
//! - A catalog of known namespaces/methods/events with the
//!   permission, manifest-version, and caller-context rules
//!   for each. Content scripts get the restricted subset
//!   Chrome exposes to them (`runtime` messaging/identity,
//!   `storage`, `i18n`); external web pages may only
//!   `runtime.sendMessage`/`connect` to an extension whose
//!   `externally_connectable` matches their URL.
//! - Gating order is deterministic: caller extension exists
//!   and is enabled, API is known, manifest version supports
//!   it, context may use it, permission is granted, and only
//!   then arguments are validated and the call dispatched.
//!   Namespaces without a backing model refuse by name after
//!   gating ("not implemented in Crabby yet") instead of
//!   pretending to work.
//! - Completion shaping: MV3 calls complete as promises, MV2
//!   calls as callbacks with `runtime.lastError` set on
//!   failure (and cleared on the next success). An explicit
//!   callback argument forces callback shaping in either.
//! - Real dispatch: `storage.*` into
//!   [`crate::extension_storage`] (with `storage.onChanged`
//!   deliveries), `cookies.*` into
//!   [`crate::extension_cookies`] (normal/incognito stores
//!   over the real jar, host-access gating, `cookies.onChanged`
//!   deliveries gated per listener extension; the host owns
//!   the store and exposes its jars for the shell to adopt),
//!   `declarativeNetRequest.*` into
//!   [`crate::extension_registry`], `permissions.*` over the
//!   registry's optional grants (a request that needs user
//!   consent returns a plan the shell resolves), `runtime`
//!   identity/manifest/`getURL`/message and port routing with
//!   sender validation, `alarms.*` scheduling with due-firing
//!   planning, `action.*` (MV3) / `browserAction.*` /
//!   `pageAction.*` (MV2) per-tab badge/title/popup/enable
//!   state, `contextMenus.create/update/remove/removeAll`
//!   and `commands.getAll` into
//!   [`crate::extension_menus`], `notifications.*` into
//!   [`crate::extension_notifications`] (four template
//!   types, per-extension isolation, permission-level
//!   suppression, owner-only event planning), `bookmarks.*`
//!   into the
//!   profile-global tree in [`crate::extension_bookmarks`]
//!   (with `bookmarks.on*` deliveries broadcast to every
//!   listening extension, since the tree is shared), and
//!   `i18n` predefined messages plus UI language.
//!   [`crate::extension_menus`], `history.search` /
//!   `getVisits` / `addUrl` / `deleteUrl` / `deleteRange` /
//!   `deleteAll` into [`crate::extension_history`] (with
//!   `history.onVisited` / `onVisitRemoved` deliveries gated
//!   per listener extension; the host owns the store and
//!   exposes it for the shell to adopt), and `i18n` predefined
//!   [`crate::extension_menus`], `tabs.*`/`windows.*`/
//!   `tabGroups.*` into [`crate::extension_tabs`] (the
//!   window/tab inventory; sensitive Tab fields are shaped
//!   only with the `tabs` permission or granted host access,
//!   incognito inventory is hidden from extensions without
//!   incognito access, and print/save-as-PDF/reader-mode
//!   return shell plans), and `i18n` predefined
//!   [`crate::extension_menus`], `downloads.*` into
//!   [`crate::extension_downloads`] (download/search/pause/
//!   resume/cancel/erase/removeFile/open/show/
//!   showDefaultFolder/acceptDanger/setShelfEnabled/
//!   getFileIcon, with onCreated/onChanged/
//!   onDeterminingFilename/onErased deliveries gated per
//!   listener extension and shell plans for the transfer,
//!   prompts, file actions and icon), and `i18n` predefined
//!   messages plus UI language.
//!   `webNavigation.getFrame` / `getAllFrames` into
//!   [`crate::extension_web_navigation`] (the frame tree and
//!   checked navigation lifecycle; shell feeds plan all nine
//!   `webNavigation.on*` events, gated per listener extension
//!   on permission, incognito access, and the listener's
//!   Chrome `UrlFilter` list).
//! - Event listeners are registered per context and gated by
//!   the same catalog; deliveries are planned values the
//!   runtime would hand to those contexts. Alarms and global
//!   action state persist in a bounded length-prefixed format
//!   re-validated whole on load; listeners, ports, pending
//!   messages, and per-tab action state are session-only.
//!
//! Honest scope: this is the dispatch/planning model. No
//! extension script executes, no JS facade is injected into
//! any context, and plans (reload, options page, permission
//! prompt, update check) are returned for the shell to act
//! on. Caps below are labeled subset limits where they
//! differ from Chrome.

use std::collections::{BTreeMap, BTreeSet};

use crate::extension_bookmarks::{
    BookmarkCreate, BookmarkDestination, BookmarkEvent, BookmarkNode, BookmarkSearch, BookmarkTree,
    BookmarkUnmodifiable, BookmarkUpdate,
};
use crate::extension_cookies::{
    CookieCaller, CookieChange, ExtCookie, ExtSameSite, ExtensionCookies, GetAllDetails,
    GetDetails, PartitionFilter, PartitionKeyInput, RemoveDetails, SetDetails,
};
use crate::extension_history::{
    ExtensionHistory, HistoryItem, HistoryRemoved, HistorySearchQuery, TransitionType, VisitItem,
use crate::extension_downloads::{
    iso8601_ms, parse_iso8601_ms, DangerType, DeltaValue, DownloadChange, DownloadDelta,
    DownloadItem, DownloadOptions, DownloadQuery, DownloadState, ExtensionDownloads,
    FilenameConflictAction, InterruptReason,
};
use crate::extension_menus::{
    ExtensionMenus, MenuContext, MenuCreate, MenuItemType, MenuUpdate, ShortcutPlatform,
};
use crate::extension_notifications::{
    ExtNotification, ExtensionNotifications, NotificationButton, NotificationEvent,
    NotificationItem, NotificationOptions, NotificationPermissionLevel, NotificationTemplate,
};
use crate::extension_package::is_valid_extension_id;
use crate::extension_registry::ExtensionRegistry;
use crate::extension_storage::{
    ExtensionStorage, GetKeys, SessionAccessLevel, StorageArea, StorageChange, StorageContext,
    StoragePermissions, StorageValue,
};
use crate::extension_tabs::{
    CreateTabProps, CreateWindowProps, ExtTab, ExtTabGroup, ExtWindow, ExtensionTabs, GroupColor,
    GroupQuery, TabChangeInfo, TabQuery, TabStatus, TabWindowEvent, UpdateTabProps,
    UpdateWindowProps, WindowState, WindowType, ZoomSettings, TAB_GROUP_ID_NONE, WINDOW_ID_NONE,
};
use crate::extension_web_navigation::{
    nav_filters_match, ExtensionWebNavigation, NavEvent, NavFrame, NavUrlFilter, NavigationStart,
    TransitionQualifier, MAX_URL_FILTERS,
};
use crate::url::parse_absolute;

/// Listeners kept across all extensions (labeled subset cap).
pub const MAX_API_LISTENERS: usize = 4_096;
/// Open message ports across all extensions (labeled cap).
pub const MAX_API_PORTS: usize = 1_024;
/// Pending one-off messages awaiting a response (labeled cap).
pub const MAX_PENDING_MESSAGES: usize = 1_024;
/// Alarms per extension (labeled subset cap; Chrome has no
/// documented count cap).
pub const MAX_ALARMS_PER_EXTENSION: usize = 500;
/// Canonical-JSON size of one message payload (labeled subset
/// cap; Chrome allows 64 MiB).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Badge text length in characters (labeled subset cap;
/// Chrome truncates the display, we refuse instead).
pub const MAX_BADGE_TEXT_CHARS: usize = 16;
/// Persisted alarm/action state size cap.
pub const MAX_API_STATE_BYTES: usize = 4 * 1024 * 1024;
/// Minimum alarm period/delay: Chrome's 30-second floor.
pub const MIN_ALARM_PERIOD_MS: u64 = 30_000;

// ---------------------------------------------------------------- contexts

/// Which kind of extension (or external) context is calling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApiContextKind {
    Background,
    ExtensionPage,
    Popup,
    Options,
    ContentScript,
    DevTools,
    ExternalWebPage,
}

impl ApiContextKind {
    pub fn label(self) -> &'static str {
        match self {
            ApiContextKind::Background => "background",
            ApiContextKind::ExtensionPage => "extension page",
            ApiContextKind::Popup => "popup",
            ApiContextKind::Options => "options page",
            ApiContextKind::ContentScript => "content script",
            ApiContextKind::DevTools => "devtools page",
            ApiContextKind::ExternalWebPage => "external web page",
        }
    }
    fn bit(self) -> u32 {
        1 << (self as u32)
    }
    /// Trusted contexts may touch session storage by default.
    fn storage_context(self) -> StorageContext {
        match self {
            ApiContextKind::ContentScript | ApiContextKind::ExternalWebPage => {
                StorageContext::Untrusted
            }
            _ => StorageContext::Trusted,
        }
    }
}

const CTX_BACKGROUND: u32 = 1 << 0;
const CTX_PAGE: u32 = 1 << 1;
const CTX_POPUP: u32 = 1 << 2;
const CTX_OPTIONS: u32 = 1 << 3;
const CTX_CONTENT: u32 = 1 << 4;
const CTX_DEVTOOLS: u32 = 1 << 5;
const CTX_EXTERNAL: u32 = 1 << 6;
/// Every extension-owned context.
const CTX_EXTENSION: u32 =
    CTX_BACKGROUND | CTX_PAGE | CTX_POPUP | CTX_OPTIONS | CTX_CONTENT | CTX_DEVTOOLS;
/// Extension contexts other than content scripts.
const CTX_TRUSTED: u32 = CTX_BACKGROUND | CTX_PAGE | CTX_POPUP | CTX_OPTIONS | CTX_DEVTOOLS;
/// Background + extension pages (where most APIs live).
const CTX_MAIN: u32 = CTX_BACKGROUND | CTX_PAGE | CTX_POPUP | CTX_OPTIONS;

/// The calling context. `extension_id` is `None` only for an
/// external web page. `url` is the page URL for content
/// scripts and external pages (sender validation and
/// `externally_connectable` matching consult it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiCaller {
    pub extension_id: Option<String>,
    pub kind: ApiContextKind,
    pub tab_id: Option<i64>,
    pub frame_id: Option<i64>,
    pub url: Option<String>,
}

impl ApiCaller {
    pub fn background(extension_id: &str) -> ApiCaller {
        ApiCaller {
            extension_id: Some(extension_id.to_string()),
            kind: ApiContextKind::Background,
            tab_id: None,
            frame_id: None,
            url: None,
        }
    }
    pub fn page(extension_id: &str, kind: ApiContextKind) -> ApiCaller {
        ApiCaller {
            extension_id: Some(extension_id.to_string()),
            kind,
            tab_id: None,
            frame_id: None,
            url: None,
        }
    }
    pub fn content_script(extension_id: &str, tab_id: i64, frame_id: i64, url: &str) -> ApiCaller {
        ApiCaller {
            extension_id: Some(extension_id.to_string()),
            kind: ApiContextKind::ContentScript,
            tab_id: Some(tab_id),
            frame_id: Some(frame_id),
            url: Some(url.to_string()),
        }
    }
    pub fn external(url: &str) -> ApiCaller {
        ApiCaller {
            extension_id: None,
            kind: ApiContextKind::ExternalWebPage,
            tab_id: None,
            frame_id: None,
            url: Some(url.to_string()),
        }
    }
    fn sender_value(&self) -> StorageValue {
        let mut sender = BTreeMap::new();
        if let Some(id) = &self.extension_id {
            sender.insert("id".into(), StorageValue::Str(id.clone()));
        }
        if let Some(url) = &self.url {
            sender.insert("url".into(), StorageValue::Str(url.clone()));
        }
        if let Some(tab_id) = self.tab_id {
            let mut tab = BTreeMap::new();
            tab.insert("id".into(), StorageValue::Num(tab_id as f64));
            if let Some(url) = &self.url {
                tab.insert("url".into(), StorageValue::Str(url.clone()));
            }
            sender.insert("tab".into(), StorageValue::Obj(tab));
        }
        if let Some(frame_id) = self.frame_id {
            sender.insert("frameId".into(), StorageValue::Num(frame_id as f64));
        }
        StorageValue::Obj(sender)
    }
}

// ---------------------------------------------------------------- catalog

/// Manifest versions an API exists in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MvSupport {
    Both,
    Mv2Only,
    Mv3Only,
}

impl MvSupport {
    fn allows(self, manifest_version: u8) -> bool {
        match self {
            MvSupport::Both => true,
            MvSupport::Mv2Only => manifest_version == 2,
            MvSupport::Mv3Only => manifest_version == 3,
        }
    }
}

/// One catalog entry: a method or event of one namespace.
/// `permission` is the API permission that must be granted
/// (any one of `any_permission` also satisfies it, for
/// `declarativeNetRequestWithHostAccess`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiDescriptor {
    pub namespace: &'static str,
    pub method: &'static str,
    pub permission: Option<&'static str>,
    pub any_permission: Option<&'static str>,
    pub mv: MvSupport,
    pub contexts: u32,
    pub event: bool,
    /// A backing model exists and dispatch really runs it.
    pub implemented: bool,
}

const fn api(
    namespace: &'static str,
    method: &'static str,
    permission: Option<&'static str>,
    mv: MvSupport,
    contexts: u32,
    implemented: bool,
) -> ApiDescriptor {
    ApiDescriptor {
        namespace,
        method,
        permission,
        any_permission: None,
        mv,
        contexts,
        event: false,
        implemented,
    }
}
const fn evt(
    namespace: &'static str,
    method: &'static str,
    permission: Option<&'static str>,
    mv: MvSupport,
    contexts: u32,
    implemented: bool,
) -> ApiDescriptor {
    ApiDescriptor {
        namespace,
        method,
        permission,
        any_permission: None,
        mv,
        contexts,
        event: true,
        implemented,
    }
}
const fn api_any(
    namespace: &'static str,
    method: &'static str,
    permission: &'static str,
    any_permission: &'static str,
    mv: MvSupport,
    contexts: u32,
    implemented: bool,
) -> ApiDescriptor {
    ApiDescriptor {
        namespace,
        method,
        permission: Some(permission),
        any_permission: Some(any_permission),
        mv,
        contexts,
        event: false,
        implemented,
    }
}

use MvSupport::{Both, Mv2Only, Mv3Only};

/// The known API surface. Implemented entries dispatch into a
/// real model; the rest are known-but-owed and refuse by name
/// after permission/context gating, so an extension probing
/// the surface gets Chrome-shaped answers about what exists
/// and what it may use, never a fake success.
pub static API_CATALOG: &[ApiDescriptor] = &[
    // runtime
    api("runtime", "id", None, Both, CTX_EXTENSION, true),
    api("runtime", "lastError", None, Both, CTX_EXTENSION, true),
    api("runtime", "getManifest", None, Both, CTX_TRUSTED, true),
    api("runtime", "getURL", None, Both, CTX_EXTENSION, true),
    api("runtime", "getPlatformInfo", None, Both, CTX_TRUSTED, true),
    api(
        "runtime",
        "sendMessage",
        None,
        Both,
        CTX_EXTENSION | CTX_EXTERNAL,
        true,
    ),
    api(
        "runtime",
        "connect",
        None,
        Both,
        CTX_EXTENSION | CTX_EXTERNAL,
        true,
    ),
    api("runtime", "reload", None, Both, CTX_TRUSTED, true),
    api("runtime", "openOptionsPage", None, Both, CTX_TRUSTED, true),
    api(
        "runtime",
        "requestUpdateCheck",
        None,
        Both,
        CTX_TRUSTED,
        true,
    ),
    api("runtime", "getContexts", None, Mv3Only, CTX_TRUSTED, false),
    api(
        "runtime",
        "connectNative",
        Some("nativeMessaging"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "runtime",
        "sendNativeMessage",
        Some("nativeMessaging"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("runtime", "setUninstallURL", None, Both, CTX_MAIN, false),
    evt("runtime", "onMessage", None, Both, CTX_EXTENSION, true),
    evt(
        "runtime",
        "onMessageExternal",
        None,
        Both,
        CTX_TRUSTED,
        true,
    ),
    evt("runtime", "onConnect", None, Both, CTX_EXTENSION, true),
    evt(
        "runtime",
        "onConnectExternal",
        None,
        Both,
        CTX_TRUSTED,
        true,
    ),
    evt("runtime", "onInstalled", None, Both, CTX_BACKGROUND, true),
    evt("runtime", "onStartup", None, Both, CTX_BACKGROUND, true),
    evt("runtime", "onSuspend", None, Mv2Only, CTX_BACKGROUND, false),
    evt(
        "runtime",
        "onUpdateAvailable",
        None,
        Both,
        CTX_BACKGROUND,
        false,
    ),
    // storage (area methods dispatch as storage.<area>.<method>)
    evt(
        "storage",
        "onChanged",
        Some("storage"),
        Both,
        CTX_EXTENSION,
        true,
    ),
    // permissions
    api("permissions", "contains", None, Both, CTX_TRUSTED, true),
    api("permissions", "getAll", None, Both, CTX_TRUSTED, true),
    api("permissions", "request", None, Both, CTX_TRUSTED, true),
    api("permissions", "remove", None, Both, CTX_TRUSTED, true),
    evt("permissions", "onAdded", None, Both, CTX_TRUSTED, true),
    evt("permissions", "onRemoved", None, Both, CTX_TRUSTED, true),
    // declarativeNetRequest
    api_any(
        "declarativeNetRequest",
        "updateDynamicRules",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "getDynamicRules",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "updateSessionRules",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "getSessionRules",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "updateEnabledRulesets",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "getEnabledRulesets",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "getAvailableStaticRuleCount",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "declarativeNetRequest",
        "getMatchedRules",
        Some("declarativeNetRequestFeedback"),
        Both,
        CTX_MAIN,
        true,
    ),
    api_any(
        "declarativeNetRequest",
        "isRegexSupported",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        false,
    ),
    api_any(
        "declarativeNetRequest",
        "setExtensionActionOptions",
        "declarativeNetRequest",
        "declarativeNetRequestWithHostAccess",
        Both,
        CTX_MAIN,
        false,
    ),
    evt(
        "declarativeNetRequest",
        "onRuleMatchedDebug",
        Some("declarativeNetRequestFeedback"),
        Both,
        CTX_BACKGROUND,
        false,
    ),
    // alarms
    api("alarms", "create", Some("alarms"), Both, CTX_MAIN, true),
    api("alarms", "get", Some("alarms"), Both, CTX_MAIN, true),
    api("alarms", "getAll", Some("alarms"), Both, CTX_MAIN, true),
    api("alarms", "clear", Some("alarms"), Both, CTX_MAIN, true),
    api("alarms", "clearAll", Some("alarms"), Both, CTX_MAIN, true),
    evt("alarms", "onAlarm", Some("alarms"), Both, CTX_MAIN, true),
    // action / browserAction / pageAction (same state model)
    api("action", "setBadgeText", None, Mv3Only, CTX_MAIN, true),
    api("action", "getBadgeText", None, Mv3Only, CTX_MAIN, true),
    api(
        "action",
        "setBadgeBackgroundColor",
        None,
        Mv3Only,
        CTX_MAIN,
        true,
    ),
    api(
        "action",
        "getBadgeBackgroundColor",
        None,
        Mv3Only,
        CTX_MAIN,
        true,
    ),
    api("action", "setTitle", None, Mv3Only, CTX_MAIN, true),
    api("action", "getTitle", None, Mv3Only, CTX_MAIN, true),
    api("action", "setPopup", None, Mv3Only, CTX_MAIN, true),
    api("action", "getPopup", None, Mv3Only, CTX_MAIN, true),
    api("action", "enable", None, Mv3Only, CTX_MAIN, true),
    api("action", "disable", None, Mv3Only, CTX_MAIN, true),
    api("action", "isEnabled", None, Mv3Only, CTX_MAIN, true),
    api("action", "openPopup", None, Mv3Only, CTX_MAIN, false),
    evt("action", "onClicked", None, Mv3Only, CTX_BACKGROUND, true),
    api(
        "browserAction",
        "setBadgeText",
        None,
        Mv2Only,
        CTX_MAIN,
        true,
    ),
    api(
        "browserAction",
        "getBadgeText",
        None,
        Mv2Only,
        CTX_MAIN,
        true,
    ),
    api(
        "browserAction",
        "setBadgeBackgroundColor",
        None,
        Mv2Only,
        CTX_MAIN,
        true,
    ),
    api(
        "browserAction",
        "getBadgeBackgroundColor",
        None,
        Mv2Only,
        CTX_MAIN,
        true,
    ),
    api("browserAction", "setTitle", None, Mv2Only, CTX_MAIN, true),
    api("browserAction", "getTitle", None, Mv2Only, CTX_MAIN, true),
    api("browserAction", "setPopup", None, Mv2Only, CTX_MAIN, true),
    api("browserAction", "getPopup", None, Mv2Only, CTX_MAIN, true),
    api("browserAction", "enable", None, Mv2Only, CTX_MAIN, true),
    api("browserAction", "disable", None, Mv2Only, CTX_MAIN, true),
    api("browserAction", "isEnabled", None, Mv2Only, CTX_MAIN, true),
    evt(
        "browserAction",
        "onClicked",
        None,
        Mv2Only,
        CTX_BACKGROUND,
        true,
    ),
    api("pageAction", "show", None, Mv2Only, CTX_MAIN, true),
    api("pageAction", "hide", None, Mv2Only, CTX_MAIN, true),
    api("pageAction", "setTitle", None, Mv2Only, CTX_MAIN, true),
    api("pageAction", "getTitle", None, Mv2Only, CTX_MAIN, true),
    api("pageAction", "setPopup", None, Mv2Only, CTX_MAIN, true),
    api("pageAction", "getPopup", None, Mv2Only, CTX_MAIN, true),
    evt(
        "pageAction",
        "onClicked",
        None,
        Mv2Only,
        CTX_BACKGROUND,
        true,
    ),
    // i18n
    api("i18n", "getMessage", None, Both, CTX_EXTENSION, true),
    api("i18n", "getUILanguage", None, Both, CTX_EXTENSION, true),
    api("i18n", "getAcceptLanguages", None, Both, CTX_TRUSTED, true),
    api("i18n", "detectLanguage", None, Both, CTX_TRUSTED, false),
    // tabs/windows/tabGroups (backing model in
    // extension_tabs). Chrome needs no permission to call
    // most of these; the "tabs" permission (or granted host
    // access) gates the sensitive Tab fields url/title/
    // favIconUrl/pendingUrl in shaping and url/title query
    // filters. captureVisibleTab (pixels), detectLanguage
    // (language model), and the MV2 injection trio stay
    // honest refusals.
    api("tabs", "sendMessage", None, Both, CTX_MAIN, true),
    api("tabs", "connect", None, Both, CTX_MAIN, true),
    api("tabs", "getCurrent", None, Both, CTX_EXTENSION, true),
    api("tabs", "query", None, Both, CTX_MAIN, true),
    api("tabs", "get", None, Both, CTX_MAIN, true),
    api("tabs", "getAllInWindow", None, Both, CTX_MAIN, true),
    api("tabs", "create", None, Both, CTX_MAIN, true),
    api("tabs", "duplicate", None, Both, CTX_MAIN, true),
    api("tabs", "update", None, Both, CTX_MAIN, true),
    api("tabs", "move", None, Both, CTX_MAIN, true),
    api("tabs", "highlight", None, Both, CTX_MAIN, true),
    api("tabs", "remove", None, Both, CTX_MAIN, true),
    api("tabs", "reload", None, Both, CTX_MAIN, true),
    api("tabs", "discard", None, Both, CTX_MAIN, true),
    api("tabs", "group", None, Both, CTX_MAIN, true),
    api("tabs", "ungroup", None, Both, CTX_MAIN, true),
    api("tabs", "goBack", None, Both, CTX_MAIN, true),
    api("tabs", "goForward", None, Both, CTX_MAIN, true),
    api("tabs", "getZoom", None, Both, CTX_MAIN, true),
    api("tabs", "setZoom", None, Both, CTX_MAIN, true),
    api("tabs", "getZoomSettings", None, Both, CTX_MAIN, true),
    api("tabs", "setZoomSettings", None, Both, CTX_MAIN, true),
    api("tabs", "print", None, Both, CTX_MAIN, true),
    api("tabs", "saveAsPDF", None, Both, CTX_MAIN, true),
    api("tabs", "toggleReaderMode", None, Both, CTX_MAIN, true),
    api(
        "tabs",
        "captureVisibleTab",
        Some("activeTab"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("tabs", "detectLanguage", None, Both, CTX_MAIN, false),
    api("tabs", "executeScript", None, Mv2Only, CTX_MAIN, false),
    api("tabs", "insertCSS", None, Mv2Only, CTX_MAIN, false),
    api("tabs", "removeCSS", None, Mv2Only, CTX_MAIN, false),
    evt("tabs", "onCreated", None, Both, CTX_MAIN, true),
    evt("tabs", "onUpdated", None, Both, CTX_MAIN, true),
    evt("tabs", "onMoved", None, Both, CTX_MAIN, true),
    evt("tabs", "onActivated", None, Both, CTX_MAIN, true),
    evt("tabs", "onHighlighted", None, Both, CTX_MAIN, true),
    evt("tabs", "onDetached", None, Both, CTX_MAIN, true),
    evt("tabs", "onAttached", None, Both, CTX_MAIN, true),
    evt("tabs", "onRemoved", None, Both, CTX_MAIN, true),
    evt("tabs", "onReplaced", None, Both, CTX_MAIN, true),
    evt("tabs", "onZoomChange", None, Both, CTX_MAIN, true),
    api("windows", "get", None, Both, CTX_MAIN, true),
    api("windows", "getCurrent", None, Both, CTX_MAIN, true),
    api("windows", "getLastFocused", None, Both, CTX_MAIN, true),
    api("windows", "getAll", None, Both, CTX_MAIN, true),
    api("windows", "create", None, Both, CTX_MAIN, true),
    api("windows", "update", None, Both, CTX_MAIN, true),
    api("windows", "remove", None, Both, CTX_MAIN, true),
    evt("windows", "onCreated", None, Both, CTX_MAIN, true),
    evt("windows", "onRemoved", None, Both, CTX_MAIN, true),
    evt("windows", "onFocusChanged", None, Both, CTX_MAIN, true),
    evt("windows", "onBoundsChanged", None, Both, CTX_MAIN, true),
    api("tabGroups", "get", Some("tabGroups"), Both, CTX_MAIN, true),
    api(
        "tabGroups",
        "query",
        Some("tabGroups"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "tabGroups",
        "update",
        Some("tabGroups"),
        Both,
        CTX_MAIN,
        true,
    ),
    api("tabGroups", "move", Some("tabGroups"), Both, CTX_MAIN, true),
    evt(
        "tabGroups",
        "onCreated",
        Some("tabGroups"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "tabGroups",
        "onUpdated",
        Some("tabGroups"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "tabGroups",
        "onRemoved",
        Some("tabGroups"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "tabGroups",
        "onMoved",
        Some("tabGroups"),
        Both,
        CTX_MAIN,
        true,
    ),
    // scripting: the injection planner is a separate bundle;
    // dispatch refuses honestly until it lands and is wired.
    api(
        "scripting",
        "executeScript",
        Some("scripting"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    api(
        "scripting",
        "insertCSS",
        Some("scripting"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    api(
        "scripting",
        "removeCSS",
        Some("scripting"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    api(
        "scripting",
        "registerContentScripts",
        Some("scripting"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    api(
        "scripting",
        "getRegisteredContentScripts",
        Some("scripting"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    api(
        "scripting",
        "unregisterContentScripts",
        Some("scripting"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    // cookies (backing model in extension_cookies)
    api("cookies", "get", Some("cookies"), Both, CTX_MAIN, true),
    api("cookies", "getAll", Some("cookies"), Both, CTX_MAIN, true),
    api("cookies", "set", Some("cookies"), Both, CTX_MAIN, true),
    api("cookies", "remove", Some("cookies"), Both, CTX_MAIN, true),
    api(
        "cookies",
        "getAllCookieStores",
        Some("cookies"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "cookies",
        "onChanged",
        Some("cookies"),
        Both,
        CTX_MAIN,
        true,
    ),
    // history (backing model in extension_history)
    api("history", "search", Some("history"), Both, CTX_MAIN, true),
    api(
        "history",
        "getVisits",
        Some("history"),
        Both,
        CTX_MAIN,
        true,
    ),
    api("history", "addUrl", Some("history"), Both, CTX_MAIN, true),
    api(
        "history",
        "deleteUrl",
        Some("history"),
        Both,
        CTX_MAIN,
        true,
    ),
    // bookmarks: backed by the profile-global tree in
    // extension_bookmarks (see dispatch_bookmarks).
    api("bookmarks", "get", Some("bookmarks"), Both, CTX_MAIN, true),
    api(
        "bookmarks",
        "getChildren",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "bookmarks",
        "getRecent",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    // downloads: full family into extension_downloads.
    // open/setShelfEnabled carry their own Chrome
    // permissions (downloads.open / downloads.ui).
    api(
        "history",
        "deleteRange",
        Some("history"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "history",
        "deleteAll",
        Some("history"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "history",
        "onVisited",
        Some("history"),
    api(
        "downloads",
        "pause",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "history",
        "onVisitRemoved",
        Some("history"),
    api(
        "downloads",
        "resume",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    // Known namespaces with no backing model yet. Each entry
    // still gates on its permission and context, then refuses
    // by name; the list is the owed inventory, not a claim.
    api(
        "bookmarks",
        "getTree",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "erase",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "removeFile",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "open",
        Some("downloads.open"),
        Both,
        CTX_MAIN,
        true,
    ),
    api("downloads", "show", Some("downloads"), Both, CTX_MAIN, true),
    api(
        "downloads",
        "showDefaultFolder",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "acceptDanger",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "setShelfEnabled",
        Some("downloads.ui"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "getFileIcon",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "downloads",
        "onCreated",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "downloads",
        "onChanged",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "downloads",
        "onDeterminingFilename",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "downloads",
        "onErased",
        Some("downloads"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "bookmarks",
        "getSubTree",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "bookmarks",
        "search",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "bookmarks",
        "create",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api("bookmarks", "move", Some("bookmarks"), Both, CTX_MAIN, true),
    api(
        "bookmarks",
        "update",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "bookmarks",
        "remove",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "bookmarks",
        "removeTree",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onCreated",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onRemoved",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onChanged",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onMoved",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onChildrenReordered",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onImportBegan",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "bookmarks",
        "onImportEnded",
        Some("bookmarks"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "downloads",
        "download",
        Some("downloads"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "downloads",
        "search",
        Some("downloads"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "downloads",
        "cancel",
        Some("downloads"),
        Both,
        CTX_MAIN,
        false,
    ),
    // notifications (backing model in extension_notifications)
    api(
        "notifications",
        "create",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "notifications",
        "update",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "notifications",
        "clear",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "notifications",
        "getAll",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "notifications",
        "getPermissionLevel",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "notifications",
        "onClosed",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "notifications",
        "onClicked",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "notifications",
        "onButtonClicked",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "notifications",
        "onPermissionLevelChanged",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "notifications",
        "onShowSettings",
        Some("notifications"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "contextMenus",
        "create",
        Some("contextMenus"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "contextMenus",
        "update",
        Some("contextMenus"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "contextMenus",
        "remove",
        Some("contextMenus"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "contextMenus",
        "removeAll",
        Some("contextMenus"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "contextMenus",
        "onClicked",
        Some("contextMenus"),
        Both,
        CTX_BACKGROUND,
        true,
    ),
    // webNavigation (backing model in extension_web_navigation)
    api(
        "webNavigation",
        "getFrame",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    api(
        "webNavigation",
        "getAllFrames",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onBeforeNavigate",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onCommitted",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onDOMContentLoaded",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onCompleted",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onErrorOccurred",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onHistoryStateUpdated",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onReferenceFragmentUpdated",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onCreatedNavigationTarget",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webNavigation",
        "onTabReplaced",
        Some("webNavigation"),
        Both,
        CTX_MAIN,
        true,
    ),
    evt(
        "webRequest",
        "onBeforeRequest",
        Some("webRequest"),
        Both,
        CTX_BACKGROUND,
        false,
    ),
    api(
        "management",
        "getAll",
        Some("management"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "management",
        "setEnabled",
        Some("management"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "identity",
        "getAuthToken",
        Some("identity"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("idle", "queryState", Some("idle"), Both, CTX_MAIN, false),
    evt(
        "idle",
        "onStateChanged",
        Some("idle"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "power",
        "requestKeepAwake",
        Some("power"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "sessions",
        "getRecentlyClosed",
        Some("sessions"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("topSites", "get", Some("topSites"), Both, CTX_MAIN, false),
    api(
        "browsingData",
        "remove",
        Some("browsingData"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "contentSettings",
        "cookies",
        Some("contentSettings"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "debugger",
        "attach",
        Some("debugger"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "desktopCapture",
        "chooseDesktopMedia",
        Some("desktopCapture"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "offscreen",
        "createDocument",
        Some("offscreen"),
        Mv3Only,
        CTX_BACKGROUND,
        false,
    ),
    api("privacy", "network", Some("privacy"), Both, CTX_MAIN, false),
    api("proxy", "settings", Some("proxy"), Both, CTX_MAIN, false),
    api(
        "readingList",
        "query",
        Some("readingList"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("search", "query", Some("search"), Both, CTX_MAIN, false),
    api(
        "sidePanel",
        "open",
        Some("sidePanel"),
        Mv3Only,
        CTX_MAIN,
        false,
    ),
    api(
        "system.cpu",
        "getInfo",
        Some("system.cpu"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "system.memory",
        "getInfo",
        Some("system.memory"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "system.display",
        "getInfo",
        Some("system.display"),
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "system.storage",
        "getInfo",
        Some("system.storage"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("tts", "speak", Some("tts"), Both, CTX_MAIN, false),
    api(
        "wallpaper",
        "setWallpaper",
        Some("wallpaper"),
        Both,
        CTX_MAIN,
        false,
    ),
    api("commands", "getAll", None, Both, CTX_MAIN, true),
    evt("commands", "onCommand", None, Both, CTX_BACKGROUND, true),
    api(
        "omnibox",
        "setDefaultSuggestion",
        None,
        Both,
        CTX_BACKGROUND,
        false,
    ),
    evt(
        "omnibox",
        "onInputEntered",
        None,
        Both,
        CTX_BACKGROUND,
        false,
    ),
    api(
        "extension",
        "isAllowedIncognitoAccess",
        None,
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "extension",
        "isAllowedFileSchemeAccess",
        None,
        Both,
        CTX_MAIN,
        false,
    ),
    api(
        "devtools.inspectedWindow",
        "eval",
        None,
        Both,
        CTX_DEVTOOLS,
        false,
    ),
    api("devtools.panels", "create", None, Both, CTX_DEVTOOLS, false),
];

/// Storage area methods, dispatched as
/// `storage.<area>.<method>` for local/sync/session/managed.
const STORAGE_METHODS: &[&str] = &[
    "get",
    "set",
    "remove",
    "clear",
    "getKeys",
    "getBytesInUse",
    "setAccessLevel",
];

fn descriptor(namespace: &str, method: &str) -> Option<&'static ApiDescriptor> {
    API_CATALOG
        .iter()
        .find(|d| d.namespace == namespace && d.method == method)
}

/// The catalog entry for a dotted path such as
/// `storage.local.get` or `runtime.onMessage`, when known.
pub fn api_descriptor(path: &str) -> Option<ApiDescriptor> {
    if let Some(rest) = path.strip_prefix("storage.") {
        if let Some((area, method)) = rest.split_once('.') {
            if storage_area(area).is_some()
                && (STORAGE_METHODS.contains(&method) || method == "onChanged")
            {
                return Some(ApiDescriptor {
                    namespace: "storage",
                    method: "area",
                    permission: Some("storage"),
                    any_permission: None,
                    mv: Both,
                    contexts: CTX_EXTENSION,
                    event: method == "onChanged",
                    implemented: true,
                });
            }
        }
        if rest == "onChanged" {
            return descriptor("storage", "onChanged").copied();
        }
        return None;
    }
    let (namespace, method) = path.rsplit_once('.')?;
    descriptor(namespace, method).copied()
}

fn storage_area(name: &str) -> Option<StorageArea> {
    match name {
        "local" => Some(StorageArea::Local),
        "sync" => Some(StorageArea::Sync),
        "session" => Some(StorageArea::Session),
        "managed" => Some(StorageArea::Managed),
        _ => None,
    }
}

// ---------------------------------------------------------------- call / outcome

/// One API call as a runtime would hand it over: dotted path
/// (`storage.local.get`), JSON arguments, and whether the
/// caller passed a callback (forces callback shaping).
#[derive(Clone, Debug, PartialEq)]
pub struct ApiCall {
    pub path: String,
    pub args: Vec<StorageValue>,
    pub callback: bool,
}

impl ApiCall {
    pub fn new(path: &str, args: Vec<StorageValue>) -> ApiCall {
        ApiCall {
            path: path.to_string(),
            args,
            callback: false,
        }
    }
    pub fn with_callback(mut self) -> ApiCall {
        self.callback = true;
        self
    }
}

/// How the call completes for the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiCompletion {
    Promise,
    Callback,
}

/// A planned event delivery to one registered listener
/// context. The runtime would invoke the listener with
/// `payload`; nothing is invoked here.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiEventDelivery {
    pub extension_id: String,
    pub context: ApiContextKind,
    pub tab_id: Option<i64>,
    pub event: String,
    pub payload: StorageValue,
}

/// A shell action the dispatch decided but does not perform.
#[derive(Clone, Debug, PartialEq)]
pub enum ApiPlan {
    /// `runtime.reload`: restart this extension.
    ReloadExtension {
        extension_id: String,
    },
    /// `runtime.openOptionsPage`.
    OpenOptionsPage {
        extension_id: String,
        url: String,
    },
    /// `runtime.requestUpdateCheck`: run the update-check
    /// model for this extension.
    RequestUpdateCheck {
        extension_id: String,
    },
    /// `permissions.request` needs a user-consent prompt;
    /// resolve with
    /// [`ExtensionApiHost::resolve_permission_request`].
    RequestPermissions {
        request_id: u64,
        extension_id: String,
        permissions: Vec<String>,
        origins: Vec<String>,
    },
    /// A one-off message was delivered to listeners and
    /// awaits a response via
    /// [`ExtensionApiHost::respond_message`].
    MessageDelivered {
        message_id: u64,
        recipients: usize,
    },
    /// A port was opened; deliveries ride
    /// [`ExtensionApiHost::post_port_message`].
    PortOpened { port_id: u64, name: String },
    /// `tabs.print`: the shell prints this tab.
    PrintTab { tab_id: i64 },
    /// `tabs.saveAsPDF`: the shell saves this tab as PDF.
    SaveTabAsPdf { tab_id: i64 },
    /// `tabs.toggleReaderMode`: the shell toggles reader
    /// mode on this tab.
    ToggleReaderMode { tab_id: i64 },
    PortOpened {
        port_id: u64,
        name: String,
    },
    /// `downloads.download`: run the transfer for this item
    /// (finalize the filename first, resolve any prompt),
    /// reporting progress/completion/interruption back
    /// through the host's `download_*` hooks.
    StartDownload {
        download_id: i64,
        url: String,
        filename: String,
        method: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
        save_as: bool,
    },
    /// `downloads.pause` / `resume` / `cancel` transfer
    /// control for the shell's live transfer.
    PauseDownload {
        download_id: i64,
    },
    ResumeDownload {
        download_id: i64,
    },
    CancelDownload {
        download_id: i64,
    },
    /// A save-as / filename-conflict prompt is owed;
    /// resolve with
    /// [`ExtensionApiHost::download_resolve_filename_prompt`].
    DownloadFilenamePrompt {
        download_id: i64,
        filename: String,
    },
    /// `downloads.open`: open the finished file with the
    /// OS handler (never execute it from here).
    OpenDownload {
        download_id: i64,
        filename: String,
    },
    /// `downloads.show`: reveal the file in its folder.
    ShowDownload {
        download_id: i64,
        filename: String,
    },
    /// `downloads.showDefaultFolder`.
    ShowDefaultDownloadFolder,
    /// `downloads.removeFile`: delete the file; the history
    /// record already flipped `exists` false.
    RemoveDownloadFile {
        download_id: i64,
        filename: String,
    },
    /// `downloads.acceptDanger`: prompt the user; resolve
    /// with [`ExtensionApiHost::download_resolve_accept_danger`].
    AcceptDownloadDanger {
        download_id: i64,
        filename: String,
        danger: String,
    },
    /// `downloads.setShelfEnabled` for one extension.
    SetDownloadShelf {
        extension_id: String,
        enabled: bool,
    },
    /// `downloads.getFileIcon`: supply the icon data URL
    /// for this file at the requested size (16 or 32).
    DownloadFileIcon {
        download_id: i64,
        filename: String,
        size: i64,
    },
}

/// The result of one dispatch. Exactly one of `value` /
/// `error` carries the outcome (a successful `undefined`
/// result is `value: None, error: None`); `events` are the
/// listener deliveries the call caused, `plan` a shell action
/// it decided.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiOutcome {
    pub value: Option<StorageValue>,
    pub error: Option<String>,
    pub completion: ApiCompletion,
    pub events: Vec<ApiEventDelivery>,
    pub plan: Option<ApiPlan>,
}

impl ApiOutcome {
    fn ok(value: Option<StorageValue>) -> ApiOutcome {
        ApiOutcome {
            value,
            error: None,
            completion: ApiCompletion::Promise,
            events: Vec::new(),
            plan: None,
        }
    }
    fn err(message: String) -> ApiOutcome {
        ApiOutcome {
            value: None,
            error: Some(message),
            completion: ApiCompletion::Promise,
            events: Vec::new(),
            plan: None,
        }
    }
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

// ---------------------------------------------------------------- host state

#[derive(Clone, Debug, PartialEq)]
struct Listener {
    extension_id: String,
    kind: ApiContextKind,
    tab_id: Option<i64>,
    frame_id: Option<i64>,
    event: String,
    /// Chrome `UrlFilter` list for webNavigation listeners;
    /// `None` for every other event (and unfiltered
    /// webNavigation listeners).
    url_filters: Option<Vec<NavUrlFilter>>,
}

#[derive(Clone, Debug, PartialEq)]
struct Alarm {
    name: String,
    scheduled_ms: u64,
    period_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct ActionState {
    badge_text: String,
    badge_color: Option<[u8; 4]>,
    title: Option<String>,
    popup: Option<String>,
    enabled: bool,
    /// Per-tab overrides: tab_id -> partial state. Session
    /// only, never persisted.
    tabs: BTreeMap<i64, ActionTabState>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct ActionTabState {
    badge_text: Option<String>,
    badge_color: Option<[u8; 4]>,
    title: Option<String>,
    popup: Option<String>,
    enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
struct Port {
    name: String,
    /// The side that called connect.
    initiator: ApiCaller,
    /// The extension receiving onConnect.
    receiver_id: String,
    /// Content-script tab for tabs.connect, when any.
    receiver_tab: Option<i64>,
    open: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct PendingMessage {
    sender: ApiCaller,
    receiver_id: String,
}

#[derive(Clone, Debug, PartialEq)]
struct PendingPermissionRequest {
    extension_id: String,
    permissions: Vec<String>,
    origins: Vec<String>,
}

/// The dispatch host: alarms, action state, listeners,
/// ports, pending messages/requests, the profile bookmark
/// tree, and per-extension `lastError`. One per browser
/// profile; the registry and
/// storage store are passed to each dispatch so grants and
/// data always come from their owning models.
pub struct ExtensionApiHost {
    ui_locale: String,
    listeners: Vec<Listener>,
    alarms: BTreeMap<(String, String), Alarm>,
    action: BTreeMap<String, ActionState>,
    ports: BTreeMap<u64, Port>,
    pending_messages: BTreeMap<u64, PendingMessage>,
    pending_requests: BTreeMap<u64, PendingPermissionRequest>,
    menus: ExtensionMenus,
    bookmarks: BookmarkTree,
    last_error: BTreeMap<String, String>,
    cookies: ExtensionCookies,
    history: ExtensionHistory,
    tabs: ExtensionTabs,
    notifications: ExtensionNotifications,
    web_navigation: ExtensionWebNavigation,
    downloads: ExtensionDownloads,
    next_port_id: u64,
    next_message_id: u64,
    next_request_id: u64,
    last_now_ms: u64,
}

impl Default for ExtensionApiHost {
    fn default() -> Self {
        ExtensionApiHost::new("en")
    }
}

impl ExtensionApiHost {
    pub fn new(ui_locale: &str) -> ExtensionApiHost {
        ExtensionApiHost {
            ui_locale: if ui_locale.is_empty() {
                "en".into()
            } else {
                ui_locale.to_string()
            },
            listeners: Vec::new(),
            alarms: BTreeMap::new(),
            action: BTreeMap::new(),
            ports: BTreeMap::new(),
            pending_messages: BTreeMap::new(),
            pending_requests: BTreeMap::new(),
            menus: ExtensionMenus::new(ShortcutPlatform::host()),
            bookmarks: BookmarkTree::new(),
            last_error: BTreeMap::new(),
            cookies: ExtensionCookies::new(),
            history: ExtensionHistory::new(),
            tabs: ExtensionTabs::new(),
            notifications: ExtensionNotifications::new(),
            web_navigation: ExtensionWebNavigation::new(),
            downloads: ExtensionDownloads::new(),
            next_port_id: 1,
            next_message_id: 1,
            next_request_id: 1,
            last_now_ms: 0,
        }
    }

    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }
    pub fn port_count(&self) -> usize {
        self.ports.values().filter(|p| p.open).count()
    }
    /// The context-menu/command model dispatch writes into;
    /// the shell renders its plans and feeds clicks/keys.
    pub fn menus_mut(&mut self) -> &mut ExtensionMenus {
        &mut self.menus
    }
    pub fn menus(&self) -> &ExtensionMenus {
        &self.menus
    }
    /// The profile-global bookmark tree dispatch writes
    /// into; the shell renders it and feeds user edits
    /// (reorder, managed policy, library import) through
    /// [`Self::deliver_bookmark_events`].
    pub fn bookmarks_mut(&mut self) -> &mut BookmarkTree {
        &mut self.bookmarks
    }
    pub fn bookmarks(&self) -> &BookmarkTree {
        &self.bookmarks
    }
    /// Listener deliveries for bookmark changes made outside
    /// dispatch (shell edits, policy, import): every
    /// registered `bookmarks.on*` listener hears them, as
    /// the tree is profile-global.
    pub fn deliver_bookmark_events(&self, events: &[BookmarkEvent]) -> Vec<ApiEventDelivery> {
        self.bookmark_deliveries(events)
    }
    pub fn alarm_count(&self, extension_id: &str) -> usize {
        self.alarms
            .keys()
            .filter(|(id, _)| id == extension_id)
            .count()
    }

    /// Drop every trace of an extension (uninstall/disable
    /// cleanup): listeners, alarms, action state, ports,
    /// pending messages/requests, lastError. Returns the
    /// onDisconnect deliveries the other port ends are owed.
    pub fn forget_extension(&mut self, extension_id: &str) -> Vec<ApiEventDelivery> {
        self.listeners.retain(|l| l.extension_id != extension_id);
        self.alarms.retain(|(id, _), _| id != extension_id);
        self.action.remove(extension_id);
        self.menus.forget_extension(extension_id);
        self.notifications.forget_extension(extension_id);
        // The bookmark tree is profile data, not extension
        // state: uninstalling an extension never deletes the
        // user's bookmarks.
        self.downloads.forget_extension(extension_id);
        self.last_error.remove(extension_id);
        self.pending_messages
            .retain(|_, m| m.receiver_id != extension_id);
        self.pending_requests
            .retain(|_, r| r.extension_id != extension_id);
        let mut deliveries = Vec::new();
        let ids: Vec<u64> = self
            .ports
            .iter()
            .filter(|(_, p)| {
                p.open
                    && (p.receiver_id == extension_id
                        || p.initiator.extension_id.as_deref() == Some(extension_id))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(port) = self.ports.get_mut(&id) {
                port.open = false;
                let other = if port.receiver_id == extension_id {
                    port.initiator.extension_id.clone()
                } else {
                    Some(port.receiver_id.clone())
                };
                if let Some(other) = other {
                    if other != extension_id {
                        deliveries.push(ApiEventDelivery {
                            extension_id: other,
                            context: ApiContextKind::Background,
                            tab_id: port.receiver_tab,
                            event: "runtime.onDisconnect".into(),
                            payload: port_payload(id, &port.name),
                        });
                    }
                }
            }
        }
        self.ports.retain(|_, p| p.open);
        deliveries
    }

    /// A tab closed: drop its per-tab action overrides and
    /// content-script listeners, close ports into it.
    pub fn clear_tab(&mut self, tab_id: i64) -> Vec<ApiEventDelivery> {
        self.cookies.unregister_tab(tab_id);
        self.web_navigation.tab_closed(tab_id);
        // Keep the tabs/windows inventory in sync when the
        // shell closes a tab outside dispatch.
        let inventory_events = if self.tabs.get_tab(tab_id).is_some() {
            self.tabs
                .remove_tabs(&[tab_id])
                .map(|mutation| mutation.events)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        for state in self.action.values_mut() {
            state.tabs.remove(&tab_id);
        }
        self.listeners.retain(|l| l.tab_id != Some(tab_id));
        let mut deliveries = Vec::new();
        let ids: Vec<u64> = self
            .ports
            .iter()
            .filter(|(_, p)| p.open && p.receiver_tab == Some(tab_id))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(port) = self.ports.get_mut(&id) {
                port.open = false;
                if let Some(owner) = port.initiator.extension_id.clone() {
                    deliveries.push(ApiEventDelivery {
                        extension_id: owner,
                        context: port.initiator.kind,
                        tab_id: None,
                        event: "runtime.onDisconnect".into(),
                        payload: port_payload(id, &port.name),
                    });
                }
            }
        }
        self.ports.retain(|_, p| p.open);
        // Registry-free delivery planning: listeners were
        // gated at registration; sensitive-field shaping for
        // shell-closed tabs uses the conservative no-tabs-
        // permission shape (see tab_window_deliveries).
        deliveries.extend(self.tab_window_deliveries_no_registry(&inventory_events));
        deliveries
    }

    /// Browser restart: session state (listeners, ports,
    /// pending, per-tab action) dies; alarms and global
    /// action state survive.
    pub fn browser_restart(&mut self) {
        self.cookies.browser_restart();
        self.tabs.browser_restart();
        self.web_navigation.browser_restart();
        self.downloads.browser_restart(self.last_now_ms as i64);
        self.listeners.clear();
        self.ports.clear();
        self.pending_messages.clear();
        self.pending_requests.clear();
        self.last_error.clear();
        for state in self.action.values_mut() {
            state.tabs.clear();
        }
        self.bookmarks.cancel_import();
    }
}

// ---------------------------------------------------------------- value helpers

fn obj(pairs: Vec<(&str, StorageValue)>) -> StorageValue {
    StorageValue::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn s(value: &str) -> StorageValue {
    StorageValue::Str(value.to_string())
}
fn arr(values: Vec<StorageValue>) -> StorageValue {
    StorageValue::Arr(values)
}
fn str_arr(values: &[String]) -> StorageValue {
    arr(values.iter().map(|v| s(v)).collect())
}

fn as_obj<'a>(
    value: &'a StorageValue,
    what: &str,
) -> Result<&'a BTreeMap<String, StorageValue>, String> {
    match value {
        StorageValue::Obj(map) => Ok(map),
        _ => Err(format!("{what} must be an object")),
    }
}
fn as_str<'a>(value: &'a StorageValue, what: &str) -> Result<&'a str, String> {
    match value {
        StorageValue::Str(text) => Ok(text),
        _ => Err(format!("{what} must be a string")),
    }
}
fn as_num(value: &StorageValue, what: &str) -> Result<f64, String> {
    match value {
        StorageValue::Num(n) if n.is_finite() => Ok(*n),
        _ => Err(format!("{what} must be a finite number")),
    }
}
fn as_str_list(value: &StorageValue, what: &str) -> Result<Vec<String>, String> {
    match value {
        StorageValue::Arr(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(as_str(item, what)?.to_string());
            }
            Ok(out)
        }
        _ => Err(format!("{what} must be an array of strings")),
    }
}
fn check_keys(
    map: &BTreeMap<String, StorageValue>,
    allowed: &[&str],
    what: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{what} has unknown key \"{key}\""));
        }
    }
    Ok(())
}
fn arg_count(args: &[StorageValue], min: usize, max: usize, path: &str) -> Result<(), String> {
    if args.len() < min || args.len() > max {
        return Err(format!(
            "{path} takes {min}..={max} arguments, got {}",
            args.len()
        ));
    }
    Ok(())
}
fn check_message_size(value: &StorageValue) -> Result<(), String> {
    if value.to_canonical_json().len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "message exceeds the {MAX_MESSAGE_BYTES}-byte subset cap"
        ));
    }
    Ok(())
}
fn port_payload(port_id: u64, name: &str) -> StorageValue {
    obj(vec![
        ("portId", StorageValue::Num(port_id as f64)),
        ("name", s(name)),
    ])
}

// ---------------------------------------------------------------- dispatch

impl ExtensionApiHost {
    fn check_clock(&mut self, now_ms: u64) -> Result<(), String> {
        if now_ms < self.last_now_ms {
            return Err(format!(
                "clock regression: {now_ms} is before {}",
                self.last_now_ms
            ));
        }
        self.last_now_ms = now_ms;
        Ok(())
    }

    /// Register an event listener for a context. The same
    /// catalog gates registration as dispatch: unknown event,
    /// wrong manifest version, disallowed context, or missing
    /// permission refuse by name. Re-registering the same
    /// listener is a no-op.
    pub fn register_listener(
        &mut self,
        registry: &ExtensionRegistry,
        caller: &ApiCaller,
        event: &str,
    ) -> Result<(), String> {
        self.register_listener_filtered(registry, caller, event, None)
    }

    /// Register a `webNavigation.on*` listener with Chrome's
    /// `addListener(callback, filters)` URL filters: a list
    /// of `events.UrlFilter` objects, OR-matched at delivery.
    /// Filters on any other event, an over-cap list, unknown
    /// filter keys, and invalid patterns refuse by name.
    pub fn register_web_navigation_listener(
        &mut self,
        registry: &ExtensionRegistry,
        caller: &ApiCaller,
        event: &str,
        filters: Option<Vec<StorageValue>>,
    ) -> Result<(), String> {
        if !event.starts_with("webNavigation.") {
            return Err(format!(
                "{event} does not take URL filters; only webNavigation events do"
            ));
        }
        let parsed = match filters {
            None => None,
            Some(list) => {
                if list.len() > MAX_URL_FILTERS {
                    return Err(format!(
                        "url filter list exceeds the {MAX_URL_FILTERS}-entry subset cap"
                    ));
                }
                let mut out = Vec::new();
                for item in &list {
                    out.push(nav_url_filter(as_obj(item, "url filter")?)?);
                }
                Some(out)
            }
        };
        self.register_listener_filtered(registry, caller, event, parsed)
    }

    fn register_listener_filtered(
        &mut self,
        registry: &ExtensionRegistry,
        caller: &ApiCaller,
        event: &str,
        url_filters: Option<Vec<NavUrlFilter>>,
    ) -> Result<(), String> {
        let desc = api_descriptor(event).ok_or_else(|| format!("no such API: {event}"))?;
        if !desc.event && event != "storage.onChanged" {
            return Err(format!("{event} is not an event"));
        }
        let ext = self.caller_extension(registry, caller)?;
        self.gate(&ext, caller, event, &desc)?;
        let listener = Listener {
            extension_id: ext.0.clone(),
            kind: caller.kind,
            tab_id: caller.tab_id,
            frame_id: caller.frame_id,
            event: event.to_string(),
            url_filters,
        };
        if self.listeners.contains(&listener) {
            return Ok(());
        }
        if self.listeners.len() >= MAX_API_LISTENERS {
            return Err(format!("listener cap exceeded ({MAX_API_LISTENERS})"));
        }
        self.listeners.push(listener);
        Ok(())
    }

    pub fn unregister_listener(&mut self, caller: &ApiCaller, event: &str) -> bool {
        let Some(id) = &caller.extension_id else {
            return false;
        };
        let before = self.listeners.len();
        self.listeners.retain(|l| {
            !(l.extension_id == *id
                && l.kind == caller.kind
                && l.tab_id == caller.tab_id
                && l.frame_id == caller.frame_id
                && l.event == event)
        });
        self.listeners.len() != before
    }

    pub fn has_listener(&self, extension_id: &str, event: &str) -> bool {
        self.listeners
            .iter()
            .any(|l| l.extension_id == extension_id && l.event == event)
    }

    fn deliveries(
        &self,
        extension_id: &str,
        event: &str,
        payload: StorageValue,
    ) -> Vec<ApiEventDelivery> {
        self.listeners
            .iter()
            .filter(|l| l.extension_id == extension_id && l.event == event)
            .map(|l| ApiEventDelivery {
                extension_id: extension_id.to_string(),
                context: l.kind,
                tab_id: l.tab_id,
                event: event.to_string(),
                payload: payload.clone(),
            })
            .collect()
    }

    /// (id, manifest_version, granted_permissions) snapshot of
    /// the caller's extension, refusing unknown/disabled.
    fn caller_extension(
        &self,
        registry: &ExtensionRegistry,
        caller: &ApiCaller,
    ) -> Result<(String, u8, BTreeSet<String>), String> {
        let id = caller
            .extension_id
            .as_deref()
            .ok_or_else(|| "external pages have no extension context".to_string())?;
        if !is_valid_extension_id(id) {
            return Err(format!("\"{id}\" is not a valid extension ID"));
        }
        let ext = registry
            .get(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        if !ext.enabled {
            return Err(format!("extension {id} is disabled"));
        }
        Ok((
            id.to_string(),
            ext.manifest.manifest_version,
            ext.granted_permissions.clone(),
        ))
    }

    fn gate(
        &self,
        ext: &(String, u8, BTreeSet<String>),
        caller: &ApiCaller,
        path: &str,
        desc: &ApiDescriptor,
    ) -> Result<(), String> {
        if !desc.mv.allows(ext.1) {
            return Err(format!(
                "{path} is not available in manifest version {}",
                ext.1
            ));
        }
        if desc.contexts & caller.kind.bit() == 0 {
            return Err(format!(
                "{path} is not available in a {} context",
                caller.kind.label()
            ));
        }
        if let Some(permission) = desc.permission {
            let granted = ext.2.contains(permission)
                || desc.any_permission.is_some_and(|alt| ext.2.contains(alt));
            if !granted {
                return Err(format!(
                    "{path} requires the \"{permission}\" permission, which is not granted"
                ));
            }
        }
        Ok(())
    }

    /// Dispatch one call. `now_ms` is the injected monotonic
    /// clock (alarm scheduling, storage sync write-rate).
    pub fn dispatch(
        &mut self,
        registry: &mut ExtensionRegistry,
        storage: &mut ExtensionStorage,
        caller: &ApiCaller,
        call: &ApiCall,
        now_ms: u64,
    ) -> ApiOutcome {
        if let Err(message) = self.check_clock(now_ms) {
            return ApiOutcome::err(message);
        }
        // External pages: only runtime messaging to a target
        // extension that declared them connectable.
        if caller.kind == ApiContextKind::ExternalWebPage {
            return self.dispatch_external(registry, caller, call);
        }
        let ext = match self.caller_extension(registry, caller) {
            Ok(ext) => ext,
            Err(message) => return ApiOutcome::err(message),
        };
        let completion = if call.callback || ext.1 == 2 {
            ApiCompletion::Callback
        } else {
            ApiCompletion::Promise
        };
        let mut outcome = self.dispatch_inner(registry, storage, caller, &ext, call, now_ms);
        outcome.completion = completion;
        match &outcome.error {
            Some(message) => {
                self.last_error.insert(ext.0.clone(), message.clone());
            }
            None => {
                self.last_error.remove(&ext.0);
            }
        }
        outcome
    }

    fn dispatch_inner(
        &mut self,
        registry: &mut ExtensionRegistry,
        storage: &mut ExtensionStorage,
        caller: &ApiCaller,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> ApiOutcome {
        let path = call.path.as_str();
        let Some(desc) = api_descriptor(path) else {
            return ApiOutcome::err(format!("no such API: {path}"));
        };
        if desc.event {
            return ApiOutcome::err(format!(
                "{path} is an event; register a listener instead of calling it"
            ));
        }
        if let Err(message) = self.gate(ext, caller, path, &desc) {
            return ApiOutcome::err(message);
        }
        if !desc.implemented {
            return ApiOutcome::err(format!(
                "{path} is not implemented in Crabby yet (no backing model)"
            ));
        }
        let result = if path.starts_with("storage.") {
            self.dispatch_storage(registry, storage, caller, ext, call, now_ms)
        } else if path.starts_with("runtime.") {
            self.dispatch_runtime(registry, caller, ext, call)
        } else if path.starts_with("permissions.") {
            self.dispatch_permissions(registry, caller, ext, call)
        } else if path.starts_with("declarativeNetRequest.") {
            self.dispatch_dnr(registry, ext, call, now_ms)
        } else if path.starts_with("alarms.") {
            self.dispatch_alarms(ext, call, now_ms)
        } else if path.starts_with("action.")
            || path.starts_with("browserAction.")
            || path.starts_with("pageAction.")
        {
            self.dispatch_action(registry, ext, call)
        } else if path.starts_with("contextMenus.") {
            self.dispatch_context_menus(ext, call)
        } else if path.starts_with("commands.") {
            self.dispatch_commands(registry, ext, call)
        } else if path.starts_with("bookmarks.") {
            self.dispatch_bookmarks(call, now_ms)
        } else if path.starts_with("i18n.") {
            self.dispatch_i18n(ext, call)
        } else if path.starts_with("tabs.")
            || path.starts_with("windows.")
            || path.starts_with("tabGroups.")
        {
            self.dispatch_tabs(registry, caller, ext, call, now_ms)
        } else if path.starts_with("cookies.") {
            self.dispatch_cookies(registry, ext, call, now_ms)
        } else if path.starts_with("notifications.") {
            self.dispatch_notifications(registry, ext, call, now_ms)
        } else if path.starts_with("webNavigation.") {
            self.dispatch_web_navigation(registry, ext, call)
        } else if path.starts_with("history.") {
            self.dispatch_history(registry, call, now_ms)
        } else if path.starts_with("downloads.") {
            self.dispatch_downloads(registry, ext, call, now_ms)
        } else {
            Err(format!("{path} is not implemented in Crabby yet"))
        };
        match result {
            Ok(outcome) => outcome,
            Err(message) => ApiOutcome::err(message),
        }
    }
}

// ---------------------------------------------------------------- storage dispatch

impl ExtensionApiHost {
    fn ensure_storage(
        &self,
        registry: &ExtensionRegistry,
        storage: &mut ExtensionStorage,
        extension_id: &str,
    ) -> Result<(), String> {
        if storage.is_provisioned(extension_id) {
            // Refresh grants so a permission change is honoured.
            let ext = registry
                .get(extension_id)
                .ok_or_else(|| format!("no installed extension with ID {extension_id}"))?;
            storage
                .provision(
                    extension_id,
                    StoragePermissions {
                        storage: ext.has_permission("storage"),
                        unlimited_storage: ext.has_permission("unlimitedStorage"),
                    },
                )
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        let ext = registry
            .get(extension_id)
            .ok_or_else(|| format!("no installed extension with ID {extension_id}"))?;
        storage
            .provision(
                extension_id,
                StoragePermissions {
                    storage: ext.has_permission("storage"),
                    unlimited_storage: ext.has_permission("unlimitedStorage"),
                },
            )
            .map_err(|e| e.to_string())
    }

    fn storage_change_events(
        &self,
        extension_id: &str,
        area: StorageArea,
        changes: &[StorageChange],
    ) -> Vec<ApiEventDelivery> {
        if changes.is_empty() {
            return Vec::new();
        }
        let mut map = BTreeMap::new();
        for change in changes {
            let mut entry = BTreeMap::new();
            if let Some(old) = &change.old_value {
                entry.insert("oldValue".into(), old.clone());
            }
            if let Some(new) = &change.new_value {
                entry.insert("newValue".into(), new.clone());
            }
            map.insert(change.key.clone(), StorageValue::Obj(entry));
        }
        let payload = obj(vec![
            ("changes", StorageValue::Obj(map)),
            ("areaName", s(area.label())),
        ]);
        let mut events = self.deliveries(extension_id, "storage.onChanged", payload.clone());
        events.extend(self.deliveries(
            extension_id,
            &format!("storage.{}.onChanged", area.label()),
            payload,
        ));
        events
    }

    fn dispatch_storage(
        &mut self,
        registry: &mut ExtensionRegistry,
        storage: &mut ExtensionStorage,
        caller: &ApiCaller,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let rest = call.path.strip_prefix("storage.").unwrap_or_default();
        let (area_name, method) = rest
            .split_once('.')
            .ok_or_else(|| format!("no such API: {}", call.path))?;
        let area = storage_area(area_name).ok_or_else(|| format!("no such API: {}", call.path))?;
        self.ensure_storage(registry, storage, &ext.0)?;
        let context = caller.kind.storage_context();
        let id = ext.0.as_str();
        let args = &call.args;
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "get" => {
                arg_count(args, 0, 1, &call.path)?;
                let keys =
                    match args.first() {
                        None | Some(StorageValue::Null) => GetKeys::All,
                        Some(StorageValue::Str(key)) => GetKeys::Keys(vec![key.clone()]),
                        Some(StorageValue::Arr(_)) => GetKeys::Keys(as_str_list(&args[0], "keys")?),
                        Some(StorageValue::Obj(defaults)) => GetKeys::Defaults(defaults.clone()),
                        Some(_) => return Err(
                            "storage get keys must be a string, string array, or defaults object"
                                .into(),
                        ),
                    };
                let items = storage
                    .get(id, area, context, keys)
                    .map_err(|e| e.to_string())?;
                outcome.value = Some(StorageValue::Obj(items));
            }
            "set" => {
                arg_count(args, 1, 1, &call.path)?;
                let items = as_obj(&args[0], "items")?.clone();
                let changes = storage
                    .set(id, area, context, items, now_ms)
                    .map_err(|e| e.to_string())?;
                outcome.events = self.storage_change_events(id, area, &changes);
            }
            "remove" => {
                arg_count(args, 1, 1, &call.path)?;
                let keys = match &args[0] {
                    StorageValue::Str(key) => vec![key.clone()],
                    other => as_str_list(other, "keys")?,
                };
                let changes = storage
                    .remove(id, area, context, &keys, now_ms)
                    .map_err(|e| e.to_string())?;
                outcome.events = self.storage_change_events(id, area, &changes);
            }
            "clear" => {
                arg_count(args, 0, 0, &call.path)?;
                let changes = storage
                    .clear(id, area, context, now_ms)
                    .map_err(|e| e.to_string())?;
                outcome.events = self.storage_change_events(id, area, &changes);
            }
            "getKeys" => {
                arg_count(args, 0, 0, &call.path)?;
                let keys = storage
                    .get_keys(id, area, context)
                    .map_err(|e| e.to_string())?;
                outcome.value = Some(str_arr(&keys));
            }
            "getBytesInUse" => {
                arg_count(args, 0, 1, &call.path)?;
                let keys = match args.first() {
                    None | Some(StorageValue::Null) => None,
                    Some(StorageValue::Str(key)) => Some(vec![key.clone()]),
                    Some(other) => Some(as_str_list(other, "keys")?),
                };
                let bytes = storage
                    .get_bytes_in_use(id, area, context, keys.as_deref())
                    .map_err(|e| e.to_string())?;
                outcome.value = Some(StorageValue::Num(bytes as f64));
            }
            "setAccessLevel" => {
                if area != StorageArea::Session {
                    return Err(format!(
                        "setAccessLevel exists only on storage.session, not storage.{}",
                        area.label()
                    ));
                }
                arg_count(args, 1, 1, &call.path)?;
                let options = as_obj(&args[0], "access level options")?;
                check_keys(options, &["accessLevel"], "access level options")?;
                let level = match options.get("accessLevel") {
                    Some(value) => match as_str(value, "accessLevel")? {
                        "TRUSTED_CONTEXTS" => SessionAccessLevel::TrustedContexts,
                        "TRUSTED_AND_UNTRUSTED_CONTEXTS" => {
                            SessionAccessLevel::TrustedAndUntrustedContexts
                        }
                        other => {
                            return Err(format!("unknown accessLevel \"{other}\""));
                        }
                    },
                    None => return Err("accessLevel is required".into()),
                };
                storage
                    .set_session_access_level(id, context, level)
                    .map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- runtime / messaging

impl ExtensionApiHost {
    fn dispatch_runtime(
        &mut self,
        registry: &mut ExtensionRegistry,
        caller: &ApiCaller,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("runtime.").unwrap_or_default();
        let args = &call.args;
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "id" => {
                arg_count(args, 0, 0, &call.path)?;
                outcome.value = Some(s(&ext.0));
            }
            "lastError" => {
                arg_count(args, 0, 0, &call.path)?;
                outcome.value = Some(match self.last_error.get(&ext.0) {
                    Some(message) => obj(vec![("message", s(message))]),
                    None => StorageValue::Null,
                });
            }
            "getManifest" => {
                arg_count(args, 0, 0, &call.path)?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                let m = &installed.manifest;
                let mut pairs: Vec<(&str, StorageValue)> = vec![
                    (
                        "manifest_version",
                        StorageValue::Num(m.manifest_version as f64),
                    ),
                    ("name", s(installed.display_name())),
                    ("version", s(&m.version)),
                    (
                        "permissions",
                        str_arr(
                            &m.permissions
                                .iter()
                                .map(|p| p.name.clone())
                                .collect::<Vec<_>>(),
                        ),
                    ),
                    (
                        "optional_permissions",
                        str_arr(
                            &m.optional_permissions
                                .iter()
                                .map(|p| p.name.clone())
                                .collect::<Vec<_>>(),
                        ),
                    ),
                    (
                        "host_permissions",
                        str_arr(
                            &m.host_permissions
                                .iter()
                                .map(|p| p.raw.clone())
                                .collect::<Vec<_>>(),
                        ),
                    ),
                ];
                if let Some(description) = &installed.resolved_description {
                    pairs.push(("description", s(description)));
                } else if let Some(description) = &m.description {
                    pairs.push(("description", s(description)));
                }
                if let Some(short) = &installed.resolved_short_name {
                    pairs.push(("short_name", s(short)));
                }
                if let Some(options) = &m.options_page {
                    pairs.push(("options_page", s(options)));
                }
                if let Some(action) = &m.action {
                    let mut action_obj = BTreeMap::new();
                    if let Some(title) = &action.default_title {
                        action_obj.insert("default_title".into(), s(title));
                    }
                    if let Some(popup) = &action.default_popup {
                        action_obj.insert("default_popup".into(), s(popup));
                    }
                    pairs.push((action.kind.as_str(), StorageValue::Obj(action_obj)));
                }
                outcome.value = Some(obj(pairs));
            }
            "getURL" => {
                arg_count(args, 1, 1, &call.path)?;
                let path = as_str(&args[0], "path")?;
                outcome.value = Some(s(&extension_url(&ext.0, path)?));
            }
            "getPlatformInfo" => {
                arg_count(args, 0, 0, &call.path)?;
                let os = if cfg!(target_os = "windows") {
                    "win"
                } else if cfg!(target_os = "macos") {
                    "mac"
                } else if cfg!(target_os = "linux") {
                    "linux"
                } else {
                    "unknown"
                };
                let arch = if cfg!(target_arch = "x86_64") {
                    "x86-64"
                } else if cfg!(target_arch = "aarch64") {
                    "arm64"
                } else if cfg!(target_arch = "x86") {
                    "x86-32"
                } else {
                    "unknown"
                };
                outcome.value = Some(obj(vec![
                    ("os", s(os)),
                    ("arch", s(arch)),
                    ("nacl_arch", s(arch)),
                ]));
            }
            "sendMessage" => {
                return self.send_message(registry, caller, Some(ext), args, false);
            }
            "connect" => {
                return self.connect(registry, caller, Some(ext), args, None);
            }
            "reload" => {
                arg_count(args, 0, 0, &call.path)?;
                outcome.plan = Some(ApiPlan::ReloadExtension {
                    extension_id: ext.0.clone(),
                });
            }
            "openOptionsPage" => {
                arg_count(args, 0, 0, &call.path)?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                let page = installed
                    .manifest
                    .options_page
                    .as_deref()
                    .ok_or_else(|| "extension does not declare an options page".to_string())?;
                outcome.plan = Some(ApiPlan::OpenOptionsPage {
                    extension_id: ext.0.clone(),
                    url: extension_url(&ext.0, page)?,
                });
            }
            "requestUpdateCheck" => {
                arg_count(args, 0, 0, &call.path)?;
                outcome.plan = Some(ApiPlan::RequestUpdateCheck {
                    extension_id: ext.0.clone(),
                });
                outcome.value = Some(obj(vec![("status", s("throttled"))]));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }

    /// Parse sendMessage/connect arguments:
    /// `[extensionId] message [options]` /
    /// `[extensionId] [connectInfo]`.
    fn message_target<'a>(
        &self,
        caller: &ApiCaller,
        args: &'a [StorageValue],
        connect: bool,
    ) -> Result<(Option<String>, Option<&'a StorageValue>), String> {
        let mut index = 0;
        let mut target = None;
        if let Some(StorageValue::Str(first)) = args.first() {
            // A leading string that is a valid extension ID
            // and is not the whole call is the target; a lone
            // string message to oneself stays a message.
            if is_valid_extension_id(first) && args.len() > 1 {
                target = Some(first.clone());
                index = 1;
            }
        }
        let _ = caller;
        let _ = connect;
        Ok((target, args.get(index)))
    }

    fn send_message(
        &mut self,
        registry: &ExtensionRegistry,
        caller: &ApiCaller,
        caller_ext: Option<&(String, u8, BTreeSet<String>)>,
        args: &[StorageValue],
        external: bool,
    ) -> Result<ApiOutcome, String> {
        if args.is_empty() || args.len() > 3 {
            return Err("runtime.sendMessage takes 1..=3 arguments".into());
        }
        let (target, message) = self.message_target(caller, args, false)?;
        let message = message
            .ok_or("runtime.sendMessage requires a message")?
            .clone();
        check_message_size(&message)?;
        let receiver_id = match (target, caller_ext) {
            (Some(id), _) => id,
            (None, Some(ext)) => ext.0.clone(),
            (None, None) => {
                return Err("external sendMessage requires a target extension ID".into())
            }
        };
        let receiver = registry
            .get(&receiver_id)
            .ok_or_else(|| format!("no installed extension with ID {receiver_id}"))?;
        if !receiver.enabled {
            return Err(format!("extension {receiver_id} is disabled"));
        }
        let own = caller_ext.is_some_and(|ext| ext.0 == receiver_id);
        let event = if external || !own {
            if !own || external {
                "runtime.onMessageExternal"
            } else {
                "runtime.onMessage"
            }
        } else {
            "runtime.onMessage"
        };
        // Own-extension messages go to other extension
        // contexts (never content scripts, never the sender
        // context itself); cross-extension/external messages
        // go to onMessageExternal listeners.
        let recipients: Vec<&Listener> = self
            .listeners
            .iter()
            .filter(|l| {
                l.extension_id == receiver_id
                    && l.event == event
                    && l.kind != ApiContextKind::ContentScript
                    && !(own
                        && l.kind == caller.kind
                        && l.tab_id == caller.tab_id
                        && l.frame_id == caller.frame_id)
            })
            .collect();
        if recipients.is_empty() {
            return Err("Could not establish connection. Receiving end does not exist.".into());
        }
        if self.pending_messages.len() >= MAX_PENDING_MESSAGES {
            return Err(format!(
                "pending message cap exceeded ({MAX_PENDING_MESSAGES})"
            ));
        }
        let message_id = self.next_message_id;
        self.next_message_id += 1;
        let payload = obj(vec![
            ("message", message),
            ("sender", caller.sender_value()),
            ("messageId", StorageValue::Num(message_id as f64)),
        ]);
        let events: Vec<ApiEventDelivery> = recipients
            .iter()
            .map(|l| ApiEventDelivery {
                extension_id: receiver_id.clone(),
                context: l.kind,
                tab_id: l.tab_id,
                event: event.to_string(),
                payload: payload.clone(),
            })
            .collect();
        let count = events.len();
        self.pending_messages.insert(
            message_id,
            PendingMessage {
                sender: caller.clone(),
                receiver_id,
            },
        );
        let mut outcome = ApiOutcome::ok(None);
        outcome.events = events;
        outcome.plan = Some(ApiPlan::MessageDelivered {
            message_id,
            recipients: count,
        });
        Ok(outcome)
    }

    /// The receiver answered a one-off message. Returns the
    /// completion the sender's promise/callback is owed.
    pub fn respond_message(
        &mut self,
        message_id: u64,
        response: Option<StorageValue>,
    ) -> Result<ApiOutcome, String> {
        let pending = self
            .pending_messages
            .remove(&message_id)
            .ok_or_else(|| format!("no pending message {message_id}"))?;
        let _ = pending;
        if let Some(value) = &response {
            check_message_size(value)?;
        }
        Ok(ApiOutcome::ok(response))
    }

    fn connect(
        &mut self,
        registry: &ExtensionRegistry,
        caller: &ApiCaller,
        caller_ext: Option<&(String, u8, BTreeSet<String>)>,
        args: &[StorageValue],
        receiver_tab: Option<i64>,
    ) -> Result<ApiOutcome, String> {
        if args.len() > 2 {
            return Err("runtime.connect takes 0..=2 arguments".into());
        }
        let (target, info) = self.message_target(caller, args, true)?;
        let mut name = String::new();
        if let Some(info) = info {
            let map = as_obj(info, "connectInfo")?;
            check_keys(map, &["name", "includeTlsChannelId"], "connectInfo")?;
            if let Some(value) = map.get("name") {
                name = as_str(value, "connectInfo.name")?.to_string();
                if name.len() > 256 {
                    return Err("port name exceeds 256 bytes".into());
                }
            }
        }
        let receiver_id = match (target, caller_ext) {
            (Some(id), _) => id,
            (None, Some(ext)) => ext.0.clone(),
            (None, None) => return Err("external connect requires a target extension ID".into()),
        };
        let receiver = registry
            .get(&receiver_id)
            .ok_or_else(|| format!("no installed extension with ID {receiver_id}"))?;
        if !receiver.enabled {
            return Err(format!("extension {receiver_id} is disabled"));
        }
        let own = caller_ext.is_some_and(|ext| ext.0 == receiver_id);
        let event = if receiver_tab.is_some() {
            "runtime.onConnect"
        } else if own {
            "runtime.onConnect"
        } else {
            "runtime.onConnectExternal"
        };
        let recipients: Vec<&Listener> = self
            .listeners
            .iter()
            .filter(|l| {
                l.extension_id == receiver_id
                    && l.event == event
                    && match receiver_tab {
                        Some(tab) => {
                            l.kind == ApiContextKind::ContentScript && l.tab_id == Some(tab)
                        }
                        None => l.kind != ApiContextKind::ContentScript,
                    }
            })
            .collect();
        if recipients.is_empty() {
            return Err("Could not establish connection. Receiving end does not exist.".into());
        }
        if self.port_count() >= MAX_API_PORTS {
            return Err(format!("port cap exceeded ({MAX_API_PORTS})"));
        }
        let port_id = self.next_port_id;
        self.next_port_id += 1;
        let payload = obj(vec![
            ("portId", StorageValue::Num(port_id as f64)),
            ("name", s(&name)),
            ("sender", caller.sender_value()),
        ]);
        let events: Vec<ApiEventDelivery> = recipients
            .iter()
            .map(|l| ApiEventDelivery {
                extension_id: receiver_id.clone(),
                context: l.kind,
                tab_id: l.tab_id,
                event: event.to_string(),
                payload: payload.clone(),
            })
            .collect();
        self.ports.insert(
            port_id,
            Port {
                name: name.clone(),
                initiator: caller.clone(),
                receiver_id,
                receiver_tab,
                open: true,
            },
        );
        let mut outcome = ApiOutcome::ok(Some(port_payload(port_id, &name)));
        outcome.events = events;
        outcome.plan = Some(ApiPlan::PortOpened { port_id, name });
        Ok(outcome)
    }

    /// Post a message over an open port from either end.
    /// Returns the delivery owed to the other end.
    pub fn post_port_message(
        &mut self,
        caller: &ApiCaller,
        port_id: u64,
        message: StorageValue,
    ) -> Result<ApiEventDelivery, String> {
        check_message_size(&message)?;
        let port = self
            .ports
            .get(&port_id)
            .filter(|p| p.open)
            .ok_or_else(|| format!("port {port_id} is not open"))?
            .clone();
        let from_initiator = caller.extension_id == port.initiator.extension_id
            && caller.kind == port.initiator.kind;
        let from_receiver = caller.extension_id.as_deref() == Some(port.receiver_id.as_str());
        if !from_initiator && !from_receiver {
            return Err(format!("caller is not an end of port {port_id}"));
        }
        let (other_id, other_kind, other_tab) = if from_initiator {
            (
                port.receiver_id.clone(),
                if port.receiver_tab.is_some() {
                    ApiContextKind::ContentScript
                } else {
                    ApiContextKind::Background
                },
                port.receiver_tab,
            )
        } else {
            (
                port.initiator
                    .extension_id
                    .clone()
                    .unwrap_or_else(|| port.receiver_id.clone()),
                port.initiator.kind,
                port.initiator.tab_id,
            )
        };
        Ok(ApiEventDelivery {
            extension_id: other_id,
            context: other_kind,
            tab_id: other_tab,
            event: "runtime.onPortMessage".into(),
            payload: obj(vec![
                ("portId", StorageValue::Num(port_id as f64)),
                ("name", s(&port.name)),
                ("message", message),
            ]),
        })
    }

    /// Disconnect a port from either end; returns the
    /// onDisconnect delivery owed to the other end.
    pub fn disconnect_port(
        &mut self,
        caller: &ApiCaller,
        port_id: u64,
    ) -> Result<ApiEventDelivery, String> {
        let port = self
            .ports
            .get_mut(&port_id)
            .filter(|p| p.open)
            .ok_or_else(|| format!("port {port_id} is not open"))?;
        let from_initiator = caller.extension_id == port.initiator.extension_id
            && caller.kind == port.initiator.kind;
        let from_receiver = caller.extension_id.as_deref() == Some(port.receiver_id.as_str());
        if !from_initiator && !from_receiver {
            return Err(format!("caller is not an end of port {port_id}"));
        }
        port.open = false;
        let port = port.clone();
        self.ports.remove(&port_id);
        let (other_id, other_kind, other_tab) = if from_initiator {
            (
                port.receiver_id.clone(),
                if port.receiver_tab.is_some() {
                    ApiContextKind::ContentScript
                } else {
                    ApiContextKind::Background
                },
                port.receiver_tab,
            )
        } else {
            (
                port.initiator
                    .extension_id
                    .clone()
                    .unwrap_or_else(|| port.receiver_id.clone()),
                port.initiator.kind,
                port.initiator.tab_id,
            )
        };
        Ok(ApiEventDelivery {
            extension_id: other_id,
            context: other_kind,
            tab_id: other_tab,
            event: "runtime.onDisconnect".into(),
            payload: port_payload(port_id, &port.name),
        })
    }

    fn dispatch_external(
        &mut self,
        registry: &mut ExtensionRegistry,
        caller: &ApiCaller,
        call: &ApiCall,
    ) -> ApiOutcome {
        let result = (|| -> Result<ApiOutcome, String> {
            if call.path != "runtime.sendMessage" && call.path != "runtime.connect" {
                return Err(format!(
                    "{} is not available to external web pages",
                    call.path
                ));
            }
            // Target is the leading extension-ID argument.
            let target = match call.args.first() {
                Some(StorageValue::Str(id)) if is_valid_extension_id(id) => id.clone(),
                _ => return Err("external messaging requires a target extension ID".into()),
            };
            let receiver = registry
                .get(&target)
                .ok_or_else(|| format!("no installed extension with ID {target}"))?;
            if !receiver.enabled {
                return Err(format!("extension {target} is disabled"));
            }
            let url = caller.url.as_deref().ok_or("external caller has no URL")?;
            let parsed = parse_absolute(url)
                .ok_or_else(|| format!("external caller URL is invalid: {url}"))?;
            if !receiver
                .manifest
                .externally_connectable_matches
                .iter()
                .any(|p| p.matches(&parsed))
            {
                return Err(format!(
                    "extension {target} is not externally connectable from {url}"
                ));
            }
            if call.path == "runtime.sendMessage" {
                self.send_message(registry, caller, None, &call.args, true)
            } else {
                self.connect(registry, caller, None, &call.args, None)
            }
        })();
        match result {
            Ok(outcome) => outcome,
            Err(message) => ApiOutcome::err(message),
        }
    }
}

fn extension_url(extension_id: &str, path: &str) -> Result<String, String> {
    if path.contains('\\') || path.chars().any(|c| c.is_control()) {
        return Err(format!("extension resource path refused: {path}"));
    }
    let rel = path.trim_start_matches('/');
    if rel.split('/').any(|seg| seg == "..") {
        return Err(format!("extension resource path refused: {path}"));
    }
    Ok(format!("chrome-extension://{extension_id}/{rel}"))
}

// ---------------------------------------------------------------- permissions

impl ExtensionApiHost {
    fn parse_permission_request(
        &self,
        value: &StorageValue,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let map = as_obj(value, "permissions object")?;
        check_keys(map, &["permissions", "origins"], "permissions object")?;
        let permissions = match map.get("permissions") {
            Some(v) => as_str_list(v, "permissions")?,
            None => Vec::new(),
        };
        let origins = match map.get("origins") {
            Some(v) => as_str_list(v, "origins")?,
            None => Vec::new(),
        };
        if permissions.is_empty() && origins.is_empty() {
            return Err("permissions object asks for nothing".into());
        }
        Ok((permissions, origins))
    }

    fn dispatch_permissions(
        &mut self,
        registry: &mut ExtensionRegistry,
        _caller: &ApiCaller,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("permissions.").unwrap_or_default();
        arg_count(
            &call.args,
            if method == "getAll" { 0 } else { 1 },
            if method == "getAll" { 0 } else { 1 },
            &call.path,
        )?;
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "getAll" => {
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                outcome.value = Some(obj(vec![
                    (
                        "permissions",
                        str_arr(
                            &installed
                                .granted_permissions
                                .iter()
                                .cloned()
                                .collect::<Vec<_>>(),
                        ),
                    ),
                    (
                        "origins",
                        str_arr(
                            &installed
                                .granted_host_patterns
                                .iter()
                                .map(|p| p.raw.clone())
                                .collect::<Vec<_>>(),
                        ),
                    ),
                ]));
            }
            "contains" => {
                let (permissions, origins) = self.parse_permission_request(&call.args[0])?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                let held = permissions.iter().all(|p| installed.has_permission(p))
                    && origins
                        .iter()
                        .all(|o| installed.granted_host_patterns.iter().any(|p| &p.raw == o));
                outcome.value = Some(StorageValue::Bool(held));
            }
            "request" => {
                let (permissions, origins) = self.parse_permission_request(&call.args[0])?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                // Only declared-optional access can be asked
                // for at runtime; anything else refuses by name
                // (Chrome errors the same way).
                for permission in &permissions {
                    if !installed
                        .manifest
                        .optional_permissions
                        .iter()
                        .any(|p| &p.name == permission)
                        && !installed.has_permission(permission)
                    {
                        return Err(format!(
                            "permission \"{permission}\" is not declared optional by extension {}",
                            ext.0
                        ));
                    }
                }
                for origin in &origins {
                    if !installed
                        .manifest
                        .optional_host_permissions
                        .iter()
                        .any(|p| &p.raw == origin)
                        && !installed
                            .granted_host_patterns
                            .iter()
                            .any(|p| &p.raw == origin)
                    {
                        return Err(format!(
                            "origin \"{origin}\" is not declared optional by extension {}",
                            ext.0
                        ));
                    }
                }
                let missing_permissions: Vec<String> = permissions
                    .iter()
                    .filter(|p| !installed.has_permission(p))
                    .cloned()
                    .collect();
                let missing_origins: Vec<String> = origins
                    .iter()
                    .filter(|o| !installed.granted_host_patterns.iter().any(|p| &p.raw == *o))
                    .cloned()
                    .collect();
                if missing_permissions.is_empty() && missing_origins.is_empty() {
                    outcome.value = Some(StorageValue::Bool(true));
                } else {
                    let request_id = self.next_request_id;
                    self.next_request_id += 1;
                    self.pending_requests.insert(
                        request_id,
                        PendingPermissionRequest {
                            extension_id: ext.0.clone(),
                            permissions: missing_permissions.clone(),
                            origins: missing_origins.clone(),
                        },
                    );
                    outcome.plan = Some(ApiPlan::RequestPermissions {
                        request_id,
                        extension_id: ext.0.clone(),
                        permissions: missing_permissions,
                        origins: missing_origins,
                    });
                }
            }
            "remove" => {
                let (permissions, origins) = self.parse_permission_request(&call.args[0])?;
                // All-or-nothing: validate removability first.
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                for permission in &permissions {
                    if installed
                        .manifest
                        .permissions
                        .iter()
                        .any(|p| &p.name == permission)
                    {
                        return Err(format!(
                            "permission \"{permission}\" is required and cannot be removed"
                        ));
                    }
                }
                let mut removed_permissions = Vec::new();
                for permission in &permissions {
                    if registry
                        .revoke_optional_permission(&ext.0, permission)
                        .is_ok()
                    {
                        removed_permissions.push(permission.clone());
                    }
                }
                let mut removed_origins = Vec::new();
                for origin in &origins {
                    if registry.revoke_host_pattern(&ext.0, origin).is_ok() {
                        removed_origins.push(origin.clone());
                    }
                }
                let removed_any = !removed_permissions.is_empty() || !removed_origins.is_empty();
                if removed_any {
                    let payload = obj(vec![
                        ("permissions", str_arr(&removed_permissions)),
                        ("origins", str_arr(&removed_origins)),
                    ]);
                    outcome.events = self.deliveries(&ext.0, "permissions.onRemoved", payload);
                }
                outcome.value = Some(StorageValue::Bool(removed_any));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }

    /// Resolve a `permissions.request` consent prompt. On a
    /// grant the optional permissions/origins are applied
    /// through the registry and `permissions.onAdded`
    /// deliveries are returned; on a denial nothing changes.
    pub fn resolve_permission_request(
        &mut self,
        registry: &mut ExtensionRegistry,
        request_id: u64,
        granted: bool,
    ) -> Result<ApiOutcome, String> {
        let request = self
            .pending_requests
            .remove(&request_id)
            .ok_or_else(|| format!("no pending permission request {request_id}"))?;
        let mut outcome = ApiOutcome::ok(Some(StorageValue::Bool(granted)));
        if !granted {
            return Ok(outcome);
        }
        for permission in &request.permissions {
            registry.grant_optional_permission(&request.extension_id, permission)?;
        }
        for origin in &request.origins {
            registry.grant_optional_host_pattern(&request.extension_id, origin)?;
        }
        let payload = obj(vec![
            ("permissions", str_arr(&request.permissions)),
            ("origins", str_arr(&request.origins)),
        ]);
        outcome.events = self.deliveries(&request.extension_id, "permissions.onAdded", payload);
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- declarativeNetRequest

impl ExtensionApiHost {
    fn dispatch_dnr(
        &mut self,
        registry: &mut ExtensionRegistry,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let method = call
            .path
            .strip_prefix("declarativeNetRequest.")
            .unwrap_or_default();
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "updateDynamicRules" | "updateSessionRules" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let options = as_obj(&call.args[0], "rule update options")?;
                check_keys(
                    options,
                    &["addRules", "removeRuleIds"],
                    "rule update options",
                )?;
                let add_json = match options.get("addRules") {
                    Some(value) => value.to_canonical_json(),
                    None => "[]".to_string(),
                };
                let remove_ids: Vec<u32> = match options.get("removeRuleIds") {
                    Some(StorageValue::Arr(items)) => {
                        let mut ids = Vec::new();
                        for item in items {
                            let n = as_num(item, "removeRuleIds entry")?;
                            if n < 1.0 || n > u32::MAX as f64 || n.fract() != 0.0 {
                                return Err(format!("invalid rule ID {n}"));
                            }
                            ids.push(n as u32);
                        }
                        ids
                    }
                    Some(_) => return Err("removeRuleIds must be an array".into()),
                    None => Vec::new(),
                };
                if method == "updateDynamicRules" {
                    registry.update_dynamic_rules(&ext.0, &add_json, &remove_ids)?;
                } else {
                    registry.update_session_rules(&ext.0, &add_json, &remove_ids)?;
                }
            }
            "getDynamicRules" | "getSessionRules" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                let rules = if method == "getDynamicRules" {
                    &installed.dynamic_rules
                } else {
                    &installed.session_rules
                };
                outcome.value = Some(arr(rules
                    .iter()
                    .map(|rule| {
                        obj(vec![
                            ("id", StorageValue::Num(rule.id as f64)),
                            ("priority", StorageValue::Num(rule.priority as f64)),
                        ])
                    })
                    .collect()));
            }
            "updateEnabledRulesets" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let options = as_obj(&call.args[0], "ruleset update options")?;
                check_keys(
                    options,
                    &["enableRulesetIds", "disableRulesetIds"],
                    "ruleset update options",
                )?;
                let enable = match options.get("enableRulesetIds") {
                    Some(v) => as_str_list(v, "enableRulesetIds")?,
                    None => Vec::new(),
                };
                let disable = match options.get("disableRulesetIds") {
                    Some(v) => as_str_list(v, "disableRulesetIds")?,
                    None => Vec::new(),
                };
                let enable_refs: Vec<&str> = enable.iter().map(|s| s.as_str()).collect();
                let disable_refs: Vec<&str> = disable.iter().map(|s| s.as_str()).collect();
                registry.update_enabled_rulesets(&ext.0, &enable_refs, &disable_refs)?;
            }
            "getEnabledRulesets" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                outcome.value = Some(str_arr(
                    &installed
                        .static_rulesets
                        .iter()
                        .filter(|r| r.enabled)
                        .map(|r| r.id.clone())
                        .collect::<Vec<_>>(),
                ));
            }
            "getAvailableStaticRuleCount" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                let used = installed.enabled_static_rule_count();
                let cap = crate::extension_registry::MAX_ENABLED_STATIC_RULES_TOTAL;
                outcome.value = Some(StorageValue::Num(cap.saturating_sub(used) as f64));
            }
            "getMatchedRules" => {
                arg_count(&call.args, 0, 1, &call.path)?;
                let mut tab_id = None;
                let mut since_ms = 0u64;
                if let Some(filter) = call.args.first() {
                    let map = as_obj(filter, "matched-rules filter")?;
                    check_keys(map, &["tabId", "minTimeStamp"], "matched-rules filter")?;
                    if let Some(value) = map.get("tabId") {
                        tab_id = Some(as_num(value, "tabId")? as i64);
                    }
                    if let Some(value) = map.get("minTimeStamp") {
                        let n = as_num(value, "minTimeStamp")?;
                        if n < 0.0 {
                            return Err("minTimeStamp must not be negative".into());
                        }
                        since_ms = n as u64;
                    }
                }
                let _ = now_ms;
                let records = registry.matched_rules(&ext.0, tab_id, since_ms)?;
                outcome.value = Some(obj(vec![(
                    "rulesMatchedInfo",
                    arr(records
                        .iter()
                        .map(|record| {
                            obj(vec![
                                (
                                    "rule",
                                    obj(vec![
                                        ("ruleId", StorageValue::Num(record.rule_id as f64)),
                                        ("rulesetId", s(&record.source.label())),
                                    ]),
                                ),
                                ("timeStamp", StorageValue::Num(record.time_ms as f64)),
                            ])
                        })
                        .collect()),
                )]));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- alarms

impl ExtensionApiHost {
    fn alarm_value(alarm: &Alarm) -> StorageValue {
        let mut pairs = vec![
            ("name", s(&alarm.name)),
            (
                "scheduledTime",
                StorageValue::Num(alarm.scheduled_ms as f64),
            ),
        ];
        if let Some(period) = alarm.period_ms {
            pairs.push((
                "periodInMinutes",
                StorageValue::Num(period as f64 / 60_000.0),
            ));
        }
        obj(pairs)
    }

    fn dispatch_alarms(
        &mut self,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("alarms.").unwrap_or_default();
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "create" => {
                arg_count(&call.args, 1, 2, &call.path)?;
                let (name, info) = match call.args.as_slice() {
                    [StorageValue::Str(name), info] => (name.clone(), info),
                    [info] => (String::new(), info),
                    _ => return Err("alarms.create takes [name] alarmInfo".into()),
                };
                if name.len() > 256 {
                    return Err("alarm name exceeds 256 bytes".into());
                }
                let map = as_obj(info, "alarmInfo")?;
                check_keys(
                    map,
                    &["when", "delayInMinutes", "periodInMinutes"],
                    "alarmInfo",
                )?;
                let period_ms = match map.get("periodInMinutes") {
                    Some(value) => {
                        let minutes = as_num(value, "periodInMinutes")?;
                        if minutes <= 0.0 {
                            return Err("periodInMinutes must be positive".into());
                        }
                        Some(((minutes * 60_000.0) as u64).max(MIN_ALARM_PERIOD_MS))
                    }
                    None => None,
                };
                let scheduled_ms = if let Some(value) = map.get("when") {
                    let when = as_num(value, "when")?;
                    if when < 0.0 {
                        return Err("when must not be negative".into());
                    }
                    (when as u64).max(now_ms)
                } else if let Some(value) = map.get("delayInMinutes") {
                    let minutes = as_num(value, "delayInMinutes")?;
                    if minutes < 0.0 {
                        return Err("delayInMinutes must not be negative".into());
                    }
                    now_ms + ((minutes * 60_000.0) as u64).max(MIN_ALARM_PERIOD_MS)
                } else if let Some(period) = period_ms {
                    now_ms + period
                } else {
                    return Err("alarmInfo needs when, delayInMinutes, or periodInMinutes".into());
                };
                let key = (ext.0.clone(), name.clone());
                if !self.alarms.contains_key(&key)
                    && self.alarm_count(&ext.0) >= MAX_ALARMS_PER_EXTENSION
                {
                    return Err(format!(
                        "alarm cap exceeded ({MAX_ALARMS_PER_EXTENSION} per extension)"
                    ));
                }
                self.alarms.insert(
                    key,
                    Alarm {
                        name,
                        scheduled_ms,
                        period_ms,
                    },
                );
            }
            "get" => {
                arg_count(&call.args, 0, 1, &call.path)?;
                let name = match call.args.first() {
                    Some(value) => as_str(value, "alarm name")?.to_string(),
                    None => String::new(),
                };
                outcome.value = Some(match self.alarms.get(&(ext.0.clone(), name)) {
                    Some(alarm) => Self::alarm_value(alarm),
                    None => StorageValue::Null,
                });
            }
            "getAll" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                outcome.value = Some(arr(self
                    .alarms
                    .iter()
                    .filter(|((id, _), _)| id == &ext.0)
                    .map(|(_, alarm)| Self::alarm_value(alarm))
                    .collect()));
            }
            "clear" => {
                arg_count(&call.args, 0, 1, &call.path)?;
                let name = match call.args.first() {
                    Some(value) => as_str(value, "alarm name")?.to_string(),
                    None => String::new(),
                };
                let cleared = self.alarms.remove(&(ext.0.clone(), name)).is_some();
                outcome.value = Some(StorageValue::Bool(cleared));
            }
            "clearAll" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let before = self.alarm_count(&ext.0);
                self.alarms.retain(|(id, _), _| id != &ext.0);
                outcome.value = Some(StorageValue::Bool(before > 0));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }

    /// Fire every alarm due at `now_ms`: one `alarms.onAlarm`
    /// delivery per listener, periodic alarms rescheduled
    /// past `now_ms` (missed periods coalesce, as in Chrome),
    /// one-shot alarms removed. Deterministic extension-ID /
    /// alarm-name order.
    pub fn tick_alarms(
        &mut self,
        registry: &ExtensionRegistry,
        now_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        self.check_clock(now_ms)?;
        let due: Vec<(String, String)> = self
            .alarms
            .iter()
            .filter(|(_, alarm)| alarm.scheduled_ms <= now_ms)
            .map(|(key, _)| key.clone())
            .collect();
        let mut deliveries = Vec::new();
        for key in due {
            let Some(alarm) = self.alarms.get(&key).cloned() else {
                continue;
            };
            // Disabled/uninstalled extensions do not fire;
            // their alarms are dropped, not queued forever.
            let live = registry.get(&key.0).is_some_and(|e| e.enabled);
            match alarm.period_ms {
                Some(period) if live => {
                    let mut next = alarm.scheduled_ms;
                    while next <= now_ms {
                        next += period;
                    }
                    if let Some(stored) = self.alarms.get_mut(&key) {
                        stored.scheduled_ms = next;
                    }
                }
                _ => {
                    self.alarms.remove(&key);
                }
            }
            if live {
                deliveries.extend(self.deliveries(
                    &key.0,
                    "alarms.onAlarm",
                    Self::alarm_value(&alarm),
                ));
            }
        }
        Ok(deliveries)
    }

    /// The next alarm deadline across all extensions, for the
    /// shell timer. `None` when no alarm is armed.
    pub fn next_alarm_deadline(&self) -> Option<u64> {
        self.alarms.values().map(|a| a.scheduled_ms).min()
    }
}

// ---------------------------------------------------------------- action / i18n / tabs

fn parse_color(value: &StorageValue) -> Result<[u8; 4], String> {
    match value {
        StorageValue::Str(text) => {
            let hex = text
                .strip_prefix('#')
                .ok_or_else(|| format!("badge color \"{text}\" must start with #"))?;
            let nibble = |c: u8| -> Result<u8, String> {
                (c as char)
                    .to_digit(16)
                    .map(|d| d as u8)
                    .ok_or_else(|| format!("badge color \"{text}\" is not hex"))
            };
            let bytes = hex.as_bytes();
            match bytes.len() {
                3 => Ok([
                    nibble(bytes[0])? * 17,
                    nibble(bytes[1])? * 17,
                    nibble(bytes[2])? * 17,
                    255,
                ]),
                6 | 8 => {
                    let pair = |i: usize| -> Result<u8, String> {
                        Ok(nibble(bytes[i])? * 16 + nibble(bytes[i + 1])?)
                    };
                    Ok([
                        pair(0)?,
                        pair(2)?,
                        pair(4)?,
                        if bytes.len() == 8 { pair(6)? } else { 255 },
                    ])
                }
                _ => Err(format!(
                    "badge color \"{text}\" must be #rgb, #rrggbb, or #rrggbbaa"
                )),
            }
        }
        StorageValue::Arr(items) if items.len() == 3 || items.len() == 4 => {
            let mut color = [0u8, 0, 0, 255];
            for (i, item) in items.iter().enumerate() {
                let n = as_num(item, "badge color channel")?;
                if !(0.0..=255.0).contains(&n) || n.fract() != 0.0 {
                    return Err(format!("badge color channel {n} out of range"));
                }
                color[i] = n as u8;
            }
            Ok(color)
        }
        _ => Err("badge color must be a hex string or [r,g,b,a] array".into()),
    }
}

impl ExtensionApiHost {
    fn action_state(&mut self, extension_id: &str) -> &mut ActionState {
        self.action
            .entry(extension_id.to_string())
            .or_insert_with(|| ActionState {
                enabled: true,
                ..ActionState::default()
            })
    }

    fn dispatch_action(
        &mut self,
        registry: &ExtensionRegistry,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
    ) -> Result<ApiOutcome, String> {
        let (namespace, method) = call
            .path
            .rsplit_once('.')
            .ok_or_else(|| format!("no such API: {}", call.path))?;
        let installed = registry
            .get(&ext.0)
            .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
        // The manifest must declare the matching action kind
        // (manifest keys are snake_case, API namespaces are
        // camelCase for the MV2 aliases).
        let manifest_kind = match namespace {
            "browserAction" => "browser_action",
            "pageAction" => "page_action",
            other => other,
        };
        match &installed.manifest.action {
            Some(action) if action.kind == manifest_kind => {}
            Some(action) => {
                return Err(format!(
                    "extension declares \"{}\", not \"{namespace}\"",
                    action.kind
                ))
            }
            None => {
                return Err(format!(
                    "extension does not declare a \"{namespace}\" action"
                ))
            }
        }
        let default_title = installed
            .manifest
            .action
            .as_ref()
            .and_then(|a| a.default_title.clone());
        let default_popup = installed
            .manifest
            .action
            .as_ref()
            .and_then(|a| a.default_popup.clone());
        arg_count(&call.args, 0, 1, &call.path)?;
        let details = match call.args.first() {
            Some(StorageValue::Num(tab)) => {
                let mut map = BTreeMap::new();
                map.insert("tabId".to_string(), StorageValue::Num(*tab));
                map
            }
            Some(value) => as_obj(value, "action details")?.clone(),
            None => BTreeMap::new(),
        };
        let tab_id = match details.get("tabId") {
            Some(value) => Some(as_num(value, "tabId")? as i64),
            None => None,
        };
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "setBadgeText" | "setTitle" | "setPopup" => {
                let key = match method {
                    "setBadgeText" => "text",
                    "setTitle" => "title",
                    _ => "popup",
                };
                check_keys(&details, &[key, "tabId"], "action details")?;
                let value = details
                    .get(key)
                    .ok_or_else(|| format!("{key} is required"))?;
                let text = match value {
                    StorageValue::Null => None,
                    other => Some(as_str(other, key)?.to_string()),
                };
                if method == "setBadgeText" {
                    if let Some(text) = &text {
                        if text.chars().count() > MAX_BADGE_TEXT_CHARS {
                            return Err(format!(
                                "badge text exceeds {MAX_BADGE_TEXT_CHARS} characters"
                            ));
                        }
                    }
                }
                if method == "setPopup" {
                    if let Some(popup) = &text {
                        if !popup.is_empty() {
                            extension_url(&ext.0, popup)?;
                        }
                    }
                }
                let state = self.action_state(&ext.0);
                match (method, tab_id) {
                    ("setBadgeText", None) => state.badge_text = text.unwrap_or_default(),
                    ("setBadgeText", Some(tab)) => {
                        state.tabs.entry(tab).or_default().badge_text = text
                    }
                    ("setTitle", None) => state.title = text,
                    ("setTitle", Some(tab)) => state.tabs.entry(tab).or_default().title = text,
                    ("setPopup", None) => state.popup = text,
                    ("setPopup", Some(tab)) => state.tabs.entry(tab).or_default().popup = text,
                    _ => unreachable!(),
                }
            }
            "getBadgeText" | "getTitle" | "getPopup" => {
                check_keys(&details, &["tabId"], "action details")?;
                let state = self.action.get(&ext.0);
                let tab_state = tab_id.and_then(|tab| state.and_then(|s| s.tabs.get(&tab)));
                let value = match method {
                    "getBadgeText" => tab_state
                        .and_then(|t| t.badge_text.clone())
                        .or_else(|| state.map(|s| s.badge_text.clone()))
                        .unwrap_or_default(),
                    "getTitle" => tab_state
                        .and_then(|t| t.title.clone())
                        .or_else(|| state.and_then(|s| s.title.clone()))
                        .or(default_title)
                        .unwrap_or_default(),
                    _ => tab_state
                        .and_then(|t| t.popup.clone())
                        .or_else(|| state.and_then(|s| s.popup.clone()))
                        .or(default_popup)
                        .unwrap_or_default(),
                };
                outcome.value = Some(s(&value));
            }
            "setBadgeBackgroundColor" => {
                check_keys(&details, &["color", "tabId"], "action details")?;
                let color = details.get("color").ok_or("color is required")?;
                let parsed = parse_color(color)?;
                let state = self.action_state(&ext.0);
                match tab_id {
                    None => state.badge_color = Some(parsed),
                    Some(tab) => state.tabs.entry(tab).or_default().badge_color = Some(parsed),
                }
            }
            "getBadgeBackgroundColor" => {
                check_keys(&details, &["tabId"], "action details")?;
                let state = self.action.get(&ext.0);
                let color = tab_id
                    .and_then(|tab| state.and_then(|s| s.tabs.get(&tab)))
                    .and_then(|t| t.badge_color)
                    .or_else(|| state.and_then(|s| s.badge_color))
                    .unwrap_or([0, 0, 0, 0]);
                outcome.value = Some(arr(color
                    .iter()
                    .map(|c| StorageValue::Num(*c as f64))
                    .collect()));
            }
            "enable" | "disable" | "show" | "hide" => {
                // enable/disable take an optional bare tabId in
                // Chrome; show/hide require one. The details
                // object form is accepted for all.
                let enabled = matches!(method, "enable" | "show");
                if matches!(method, "show" | "hide") && tab_id.is_none() {
                    // Bare-number argument form.
                    return Err(format!("{namespace}.{method} requires a tabId"));
                }
                let state = self.action_state(&ext.0);
                match tab_id {
                    None => state.enabled = enabled,
                    Some(tab) => state.tabs.entry(tab).or_default().enabled = Some(enabled),
                }
            }
            "isEnabled" => {
                check_keys(&details, &["tabId"], "action details")?;
                let state = self.action.get(&ext.0);
                let enabled = tab_id
                    .and_then(|tab| state.and_then(|s| s.tabs.get(&tab)))
                    .and_then(|t| t.enabled)
                    .or_else(|| state.map(|s| s.enabled))
                    .unwrap_or(true);
                outcome.value = Some(StorageValue::Bool(enabled));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }

    /// Plan an action click: `action.onClicked` (or the MV2
    /// alias) deliveries, unless a popup is set for the tab
    /// (Chrome opens the popup instead of firing the event)
    /// or the action is disabled there.
    pub fn action_clicked(
        &self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        tab_id: i64,
        tab_url: Option<&str>,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let installed = registry
            .get(extension_id)
            .ok_or_else(|| format!("no installed extension with ID {extension_id}"))?;
        if !installed.enabled {
            return Err(format!("extension {extension_id} is disabled"));
        }
        let action = installed
            .manifest
            .action
            .as_ref()
            .ok_or_else(|| "extension does not declare an action".to_string())?;
        let state = self.action.get(extension_id);
        let tab_state = state.and_then(|s| s.tabs.get(&tab_id));
        let enabled = tab_state
            .and_then(|t| t.enabled)
            .or_else(|| state.map(|s| s.enabled))
            .unwrap_or(true);
        if !enabled {
            return Ok(Vec::new());
        }
        let popup = tab_state
            .and_then(|t| t.popup.clone())
            .or_else(|| state.and_then(|s| s.popup.clone()))
            .or_else(|| action.default_popup.clone())
            .unwrap_or_default();
        if !popup.is_empty() {
            return Ok(Vec::new());
        }
        let mut tab = BTreeMap::new();
        tab.insert("id".into(), StorageValue::Num(tab_id as f64));
        // Tab URL/title are sensitive: only with the tabs
        // permission or host access to the tab, as in Chrome.
        if let Some(url) = tab_url {
            let visible = installed.has_permission("tabs")
                || parse_absolute(url)
                    .is_some_and(|parsed| installed.has_granted_host_access(&parsed));
            if visible {
                tab.insert("url".into(), s(url));
            }
        }
        let namespace = match action.kind.as_str() {
            "browser_action" => "browserAction",
            "page_action" => "pageAction",
            other => other,
        };
        Ok(self.deliveries(
            extension_id,
            &format!("{namespace}.onClicked"),
            StorageValue::Obj(tab),
        ))
    }

    fn dispatch_i18n(
        &mut self,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("i18n.").unwrap_or_default();
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "getMessage" => {
                arg_count(&call.args, 1, 2, &call.path)?;
                let key = as_str(&call.args[0], "message name")?;
                outcome.value = Some(s(match key {
                    "@@extension_id" => &ext.0,
                    "@@ui_locale" => &self.ui_locale,
                    "@@bidi_dir" => {
                        if self.ui_locale.starts_with("ar")
                            || self.ui_locale.starts_with("he")
                            || self.ui_locale.starts_with("fa")
                            || self.ui_locale.starts_with("ur")
                        {
                            "rtl"
                        } else {
                            "ltr"
                        }
                    }
                    _ => {
                        return Err(format!(
                            "i18n.getMessage(\"{key}\") needs the extension locale catalog, which is not loaded yet"
                        ))
                    }
                }));
            }
            "getUILanguage" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                outcome.value = Some(s(&self.ui_locale));
            }
            "getAcceptLanguages" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                outcome.value = Some(arr(vec![s(&self.ui_locale)]));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }

    /// The tabs/windows inventory this host owns. The shell
    /// seeds/adopts real windows through it
    /// ([`ExtensionTabs::seed`]) and feeds navigation back
    /// through its shell-feed methods, planning deliveries
    /// with [`ExtensionApiHost::tab_window_events`].
    pub fn tabs(&self) -> &ExtensionTabs {
        &self.tabs
    }
    pub fn tabs_mut(&mut self) -> &mut ExtensionTabs {
        &mut self.tabs
    }

    /// Plan deliveries for inventory events the shell caused
    /// outside dispatch (real navigation, focus, bounds):
    /// gated per listener extension on incognito access and
    /// sensitive-field visibility, exactly as dispatch does.
    pub fn tab_window_events(
        &self,
        registry: &ExtensionRegistry,
        events: &[TabWindowEvent],
    ) -> Vec<ApiEventDelivery> {
        let snapshot = IncognitoSnapshot::capture(&self.tabs);
        self.tab_window_deliveries(Some(registry), events, &snapshot)
    }

    fn tab_window_deliveries_no_registry(
        &self,
        events: &[TabWindowEvent],
    ) -> Vec<ApiEventDelivery> {
        // The tab is already gone from the inventory, so
        // incognito-ness of bare-ID removals is unknown here;
        // payloads carry no sensitive fields and listeners
        // were gated at registration. Shells that need exact
        // incognito gating use tab_window_events with the
        // registry before removal.
        let snapshot = IncognitoSnapshot::capture(&self.tabs);
        self.tab_window_deliveries(None, events, &snapshot)
    }

    fn tab_window_deliveries(
        &self,
        registry: Option<&ExtensionRegistry>,
        events: &[TabWindowEvent],
        snapshot: &IncognitoSnapshot,
    ) -> Vec<ApiEventDelivery> {
        let mut deliveries = Vec::new();
        for event in events {
            let incognito = snapshot.event_incognito(&self.tabs, event);
            for listener in self.listeners.iter().filter(|l| l.event == event.label()) {
                let (incognito_allowed, tabs_permission) = match registry {
                    Some(registry) => {
                        let Some(ext) = registry.get(&listener.extension_id) else {
                            continue;
                        };
                        if !ext.enabled {
                            continue;
                        }
                        (
                            ext.manifest.incognito.as_deref() != Some("not_allowed"),
                            ext.has_permission("tabs"),
                        )
                    }
                    None => (true, false),
                };
                if incognito && !incognito_allowed {
                    continue;
                }
                // tabGroups events additionally need the
                // tabGroups permission (also gated at
                // registration; re-checked for shell events).
                if event.label().starts_with("tabGroups.") {
                    if let Some(registry) = registry {
                        let allowed = registry
                            .get(&listener.extension_id)
                            .is_some_and(|ext| ext.has_permission("tabGroups"));
                        if !allowed {
                            continue;
                        }
                    }
                }
                let sensitive = |tab: &ExtTab| -> bool {
                    tabs_permission
                        || registry.is_some_and(|registry| {
                            registry.get(&listener.extension_id).is_some_and(|ext| {
                                parse_absolute(&tab.url)
                                    .is_some_and(|parsed| ext.has_granted_host_access(&parsed))
                            })
                        })
                };
                deliveries.push(ApiEventDelivery {
                    extension_id: listener.extension_id.clone(),
                    context: listener.kind,
                    tab_id: listener.tab_id,
                    event: event.label().to_string(),
                    payload: tab_window_event_payload(event, &sensitive),
                });
            }
        }
        deliveries
    }

    fn dispatch_tabs(
        &mut self,
        registry: &mut ExtensionRegistry,
        caller: &ApiCaller,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let snapshot = IncognitoSnapshot::capture(&self.tabs);
        let incognito_allowed = registry.get(&ext.0).is_some_and(|installed| {
            installed.manifest.incognito.as_deref() != Some("not_allowed")
        });
        let tabs_permission = ext.2.contains("tabs");
        let sensitive = |host: &ExtensionApiHost, tab: &ExtTab| -> bool {
            let _ = host;
            tabs_permission
                || registry.get(&ext.0).is_some_and(|installed| {
                    parse_absolute(&tab.url)
                        .is_some_and(|parsed| installed.has_granted_host_access(&parsed))
                })
        };
        let current_window_id = caller
            .tab_id
            .and_then(|tab_id| self.tabs.get_tab(tab_id).map(|tab| tab.window_id))
            .or_else(|| self.tabs.focused_window_id())
            .or_else(|| self.tabs.last_focused_window_id());
        let args = &call.args;
        let mut outcome = ApiOutcome::ok(None);

        // Visibility helpers as plain checks (incognito
        // inventory is indistinguishable from absent for an
        // extension without incognito access).
        macro_rules! visible_tab {
            ($tab_id:expr) => {{
                let tab_id = $tab_id;
                match self.tabs.get_tab(tab_id) {
                    Some(tab) if incognito_allowed || !tab.incognito => tab.clone(),
                    _ => return Err(format!("No tab with id: {tab_id}.")),
                }
            }};
        }
        macro_rules! visible_window {
            ($window_id:expr) => {{
                let window_id = $window_id;
                match self.tabs.get_window(window_id) {
                    Some(window) if incognito_allowed || !window.incognito => window.clone(),
                    _ => return Err(format!("No window with id: {window_id}.")),
                }
            }};
        }
        macro_rules! finish {
            ($mutation:expr) => {{
                let mutation = $mutation;
                outcome.events =
                    self.tab_window_deliveries(Some(registry), &mutation.events, &snapshot);
                mutation.value
            }};
        }

        let (namespace, method) = call
            .path
            .rsplit_once('.')
            .ok_or_else(|| format!("no such API: {}", call.path))?;

        if namespace == "windows" {
            match method {
                "get" | "getCurrent" | "getLastFocused" | "getAll" => {
                    let (window_id, info) = match method {
                        "get" => {
                            arg_count(args, 1, 2, &call.path)?;
                            (Some(int_value(&args[0], "windowId")?), args.get(1))
                        }
                        "getAll" => {
                            arg_count(args, 0, 1, &call.path)?;
                            (None, args.first())
                        }
                        _ => {
                            arg_count(args, 0, 1, &call.path)?;
                            (None, args.first())
                        }
                    };
                    let (populate, window_types) = parse_get_info(info)?;
                    let shape = |host: &ExtensionApiHost, window: &ExtWindow| {
                        let tabs = populate.then(|| {
                            host.tabs
                                .tabs_in_window(window.id)
                                .iter()
                                .map(|tab| tab_value(tab, sensitive(host, tab)))
                                .collect()
                        });
                        window_value(window, tabs)
                    };
                    outcome.value = Some(match method {
                        "getAll" => arr(self
                            .tabs
                            .windows()
                            .iter()
                            .filter(|w| incognito_allowed || !w.incognito)
                            .filter(|w| {
                                window_types.is_empty() || window_types.contains(&w.window_type)
                            })
                            .map(|w| shape(self, w))
                            .collect()),
                        "get" => {
                            let window = visible_window!(window_id.expect("get"));
                            shape(self, &window)
                        }
                        "getCurrent" => {
                            let id = current_window_id
                                .ok_or_else(|| "No current window.".to_string())?;
                            let window = visible_window!(id);
                            shape(self, &window)
                        }
                        _ => {
                            let id = self
                                .tabs
                                .last_focused_window_id()
                                .ok_or_else(|| "No last focused window.".to_string())?;
                            let window = visible_window!(id);
                            shape(self, &window)
                        }
                    });
                }
                "create" => {
                    arg_count(args, 0, 1, &call.path)?;
                    let empty = BTreeMap::new();
                    let map = match args.first() {
                        None => &empty,
                        Some(value) => as_obj(value, "create data")?,
                    };
                    check_keys(
                        map,
                        &[
                            "url",
                            "tabId",
                            "incognito",
                            "type",
                            "focused",
                            "top",
                            "left",
                            "width",
                            "height",
                            "state",
                            "setSelfAsOpener",
                        ],
                        "create data",
                    )?;
                    let urls = match map.get("url") {
                        None => Vec::new(),
                        Some(StorageValue::Str(url)) => vec![url.clone()],
                        Some(value) => as_str_list(value, "url")?,
                    };
                    let props = CreateWindowProps {
                        urls,
                        tab_id: opt_int(map, "tabId")?,
                        incognito: opt_bool(map, "incognito")?.unwrap_or(false),
                        window_type: match opt_str(map, "type")? {
                            None => None,
                            Some(label) => Some(
                                WindowType::parse(label)
                                    .ok_or_else(|| format!("unknown window type \"{label}\""))?,
                            ),
                        },
                        focused: opt_bool(map, "focused")?,
                        top: opt_int(map, "top")?,
                        left: opt_int(map, "left")?,
                        width: opt_int(map, "width")?,
                        height: opt_int(map, "height")?,
                        state: match opt_str(map, "state")? {
                            None => None,
                            Some(label) => Some(
                                WindowState::parse(label)
                                    .ok_or_else(|| format!("unknown window state \"{label}\""))?,
                            ),
                        },
                        set_self_as_opener: opt_bool(map, "setSelfAsOpener")?.unwrap_or(false),
                    };
                    if props.incognito && !incognito_allowed {
                        return Err(
                            "windows.create incognito requires incognito access, which this extension does not have"
                                .into(),
                        );
                    }
                    if let Some(tab_id) = props.tab_id {
                        visible_tab!(tab_id);
                    }
                    let window = finish!(self.tabs.create_window(&props, now_ms)?);
                    let tabs = self
                        .tabs
                        .tabs_in_window(window.id)
                        .iter()
                        .map(|tab| tab_value(tab, sensitive(self, tab)))
                        .collect();
                    outcome.value = Some(window_value(&window, Some(tabs)));
                }
                "update" => {
                    arg_count(args, 2, 2, &call.path)?;
                    let window_id = int_value(&args[0], "windowId")?;
                    visible_window!(window_id);
                    let map = as_obj(&args[1], "update info")?;
                    check_keys(
                        map,
                        &[
                            "focused",
                            "drawAttention",
                            "state",
                            "top",
                            "left",
                            "width",
                            "height",
                        ],
                        "update info",
                    )?;
                    let props = UpdateWindowProps {
                        focused: opt_bool(map, "focused")?,
                        draw_attention: opt_bool(map, "drawAttention")?,
                        state: match opt_str(map, "state")? {
                            None => None,
                            Some(label) => Some(
                                WindowState::parse(label)
                                    .ok_or_else(|| format!("unknown window state \"{label}\""))?,
                            ),
                        },
                        top: opt_int(map, "top")?,
                        left: opt_int(map, "left")?,
                        width: opt_int(map, "width")?,
                        height: opt_int(map, "height")?,
                    };
                    let window = finish!(self.tabs.update_window(window_id, &props)?);
                    outcome.value = Some(window_value(&window, None));
                }
                "remove" => {
                    arg_count(args, 1, 1, &call.path)?;
                    let window_id = int_value(&args[0], "windowId")?;
                    visible_window!(window_id);
                    finish!(self.tabs.remove_window(window_id)?);
                }
                _ => return Err(format!("no such API: {}", call.path)),
            }
            return Ok(outcome);
        }

        if namespace == "tabGroups" {
            macro_rules! visible_group {
                ($group_id:expr) => {{
                    let group_id = $group_id;
                    match self.tabs.get_group(group_id) {
                        Some(group)
                            if incognito_allowed
                                || !self
                                    .tabs
                                    .get_window(group.window_id)
                                    .is_some_and(|w| w.incognito) =>
                        {
                            group.clone()
                        }
                        _ => return Err(format!("No group with id: {group_id}.")),
                    }
                }};
            }
            match method {
                "get" => {
                    arg_count(args, 1, 1, &call.path)?;
                    let group = visible_group!(int_value(&args[0], "groupId")?);
                    outcome.value = Some(group_value(&group));
                }
                "query" => {
                    arg_count(args, 0, 1, &call.path)?;
                    let empty = BTreeMap::new();
                    let map = match args.first() {
                        None => &empty,
                        Some(value) => as_obj(value, "query info")?,
                    };
                    check_keys(
                        map,
                        &["windowId", "title", "color", "collapsed"],
                        "query info",
                    )?;
                    let query = GroupQuery {
                        window_id: opt_int(map, "windowId")?,
                        title: opt_str(map, "title")?.map(str::to_string),
                        color: match opt_str(map, "color")? {
                            None => None,
                            Some(label) => Some(
                                GroupColor::parse(label)
                                    .ok_or_else(|| format!("unknown group color \"{label}\""))?,
                            ),
                        },
                        collapsed: opt_bool(map, "collapsed")?,
                    };
                    outcome.value = Some(arr(self
                        .tabs
                        .query_groups(&query)
                        .iter()
                        .filter(|group| {
                            incognito_allowed
                                || !self
                                    .tabs
                                    .get_window(group.window_id)
                                    .is_some_and(|w| w.incognito)
                        })
                        .map(group_value)
                        .collect()));
                }
                "update" => {
                    arg_count(args, 2, 2, &call.path)?;
                    let group_id = int_value(&args[0], "groupId")?;
                    visible_group!(group_id);
                    let map = as_obj(&args[1], "update properties")?;
                    check_keys(map, &["title", "color", "collapsed"], "update properties")?;
                    let color = match opt_str(map, "color")? {
                        None => None,
                        Some(label) => Some(
                            GroupColor::parse(label)
                                .ok_or_else(|| format!("unknown group color \"{label}\""))?,
                        ),
                    };
                    let group = finish!(self.tabs.update_group(
                        group_id,
                        opt_str(map, "title")?,
                        color,
                        opt_bool(map, "collapsed")?,
                    )?);
                    outcome.value = Some(group_value(&group));
                }
                "move" => {
                    arg_count(args, 2, 2, &call.path)?;
                    let group_id = int_value(&args[0], "groupId")?;
                    visible_group!(group_id);
                    let map = as_obj(&args[1], "move properties")?;
                    check_keys(map, &["windowId", "index"], "move properties")?;
                    let window_id = opt_int(map, "windowId")?;
                    if let Some(id) = window_id {
                        visible_window!(id);
                    }
                    let index = opt_int(map, "index")?
                        .ok_or_else(|| "move properties index is required".to_string())?;
                    let group = finish!(self.tabs.move_group(group_id, window_id, index)?);
                    outcome.value = Some(group_value(&group));
                }
                _ => return Err(format!("no such API: {}", call.path)),
            }
            return Ok(outcome);
        }

        // tabs.*
        match method {
            "getCurrent" => {
                arg_count(args, 0, 0, &call.path)?;
                outcome.value = Some(match caller.tab_id {
                    Some(tab_id) => match self.tabs.get_tab(tab_id) {
                        Some(tab) if incognito_allowed || !tab.incognito => {
                            tab_value(tab, sensitive(self, tab))
                        }
                        _ => obj(vec![("id", StorageValue::Num(tab_id as f64))]),
                    },
                    None => StorageValue::Null,
                });
            }
            "sendMessage" => {
                arg_count(args, 2, 3, &call.path)?;
                let tab_id = as_num(&args[0], "tabId")? as i64;
                let message = args[1].clone();
                check_message_size(&message)?;
                let mut frame_id = None;
                if let Some(options) = args.get(2) {
                    let map = as_obj(options, "sendMessage options")?;
                    check_keys(map, &["frameId", "documentId"], "sendMessage options")?;
                    if let Some(value) = map.get("frameId") {
                        frame_id = Some(as_num(value, "frameId")? as i64);
                    }
                }
                let recipients: Vec<&Listener> = self
                    .listeners
                    .iter()
                    .filter(|l| {
                        l.extension_id == ext.0
                            && l.event == "runtime.onMessage"
                            && l.kind == ApiContextKind::ContentScript
                            && l.tab_id == Some(tab_id)
                            && frame_id.is_none_or(|f| l.frame_id == Some(f))
                    })
                    .collect();
                if recipients.is_empty() {
                    return Err(
                        "Could not establish connection. Receiving end does not exist.".into(),
                    );
                }
                if self.pending_messages.len() >= MAX_PENDING_MESSAGES {
                    return Err(format!(
                        "pending message cap exceeded ({MAX_PENDING_MESSAGES})"
                    ));
                }
                let message_id = self.next_message_id;
                self.next_message_id += 1;
                let payload = obj(vec![
                    ("message", message),
                    ("sender", caller.sender_value()),
                    ("messageId", StorageValue::Num(message_id as f64)),
                ]);
                let events: Vec<ApiEventDelivery> = recipients
                    .iter()
                    .map(|l| ApiEventDelivery {
                        extension_id: ext.0.clone(),
                        context: l.kind,
                        tab_id: l.tab_id,
                        event: "runtime.onMessage".into(),
                        payload: payload.clone(),
                    })
                    .collect();
                let count = events.len();
                self.pending_messages.insert(
                    message_id,
                    PendingMessage {
                        sender: caller.clone(),
                        receiver_id: ext.0.clone(),
                    },
                );
                outcome.events = events;
                outcome.plan = Some(ApiPlan::MessageDelivered {
                    message_id,
                    recipients: count,
                });
            }
            "connect" => {
                arg_count(args, 1, 2, &call.path)?;
                let tab_id = as_num(&args[0], "tabId")? as i64;
                let rest: Vec<StorageValue> = args[1..].to_vec();
                return self.connect(registry, caller, Some(ext), &rest, Some(tab_id));
            }
            "get" => {
                arg_count(args, 1, 1, &call.path)?;
                let tab = visible_tab!(int_value(&args[0], "tabId")?);
                outcome.value = Some(tab_value(&tab, sensitive(self, &tab)));
            }
            "getAllInWindow" => {
                arg_count(args, 0, 1, &call.path)?;
                let window_id = match args.first() {
                    None | Some(StorageValue::Null) => {
                        current_window_id.ok_or_else(|| "No current window.".to_string())?
                    }
                    Some(value) => {
                        let id = int_value(value, "windowId")?;
                        self.tabs
                            .resolve_window_id(id, current_window_id)
                            .ok_or_else(|| format!("No window with id: {id}."))?
                    }
                };
                visible_window!(window_id);
                outcome.value = Some(arr(self
                    .tabs
                    .tabs_in_window(window_id)
                    .iter()
                    .map(|tab| tab_value(tab, sensitive(self, tab)))
                    .collect()));
            }
            "query" => {
                arg_count(args, 0, 1, &call.path)?;
                let empty = BTreeMap::new();
                let map = match args.first() {
                    None => &empty,
                    Some(value) => as_obj(value, "query info")?,
                };
                check_keys(
                    map,
                    &[
                        "active",
                        "pinned",
                        "highlighted",
                        "discarded",
                        "autoDiscardable",
                        "muted",
                        "audible",
                        "status",
                        "title",
                        "url",
                        "windowId",
                        "windowType",
                        "index",
                        "groupId",
                        "currentWindow",
                        "lastFocusedWindow",
                    ],
                    "query info",
                )?;
                let urls = match map.get("url") {
                    None => Vec::new(),
                    Some(StorageValue::Str(url)) => vec![url.clone()],
                    Some(value) => as_str_list(value, "url")?,
                };
                if (!urls.is_empty() || map.contains_key("title")) && !tabs_permission {
                    return Err(
                        "tabs.query url/title filters require the \"tabs\" permission".into(),
                    );
                }
                let query = TabQuery {
                    active: opt_bool(map, "active")?,
                    pinned: opt_bool(map, "pinned")?,
                    highlighted: opt_bool(map, "highlighted")?,
                    discarded: opt_bool(map, "discarded")?,
                    auto_discardable: opt_bool(map, "autoDiscardable")?,
                    muted: opt_bool(map, "muted")?,
                    audible: opt_bool(map, "audible")?,
                    status: match opt_str(map, "status")? {
                        None => None,
                        Some(label) => Some(
                            TabStatus::parse(label)
                                .ok_or_else(|| format!("unknown tab status \"{label}\""))?,
                        ),
                    },
                    title: opt_str(map, "title")?.map(str::to_string),
                    urls,
                    window_id: opt_int(map, "windowId")?,
                    window_type: match opt_str(map, "windowType")? {
                        None => None,
                        Some(label) => Some(
                            WindowType::parse(label)
                                .ok_or_else(|| format!("unknown window type \"{label}\""))?,
                        ),
                    },
                    index: opt_int(map, "index")?,
                    group_id: opt_int(map, "groupId")?,
                    current_window: opt_bool(map, "currentWindow")?.unwrap_or(false),
                    last_focused_window: opt_bool(map, "lastFocusedWindow")?.unwrap_or(false),
                };
                outcome.value = Some(arr(self
                    .tabs
                    .query_tabs(&query, current_window_id)
                    .iter()
                    .filter(|tab| incognito_allowed || !tab.incognito)
                    .map(|tab| tab_value(tab, sensitive(self, tab)))
                    .collect()));
            }
            "create" => {
                arg_count(args, 0, 1, &call.path)?;
                let empty = BTreeMap::new();
                let map = match args.first() {
                    None => &empty,
                    Some(value) => as_obj(value, "create properties")?,
                };
                check_keys(
                    map,
                    &[
                        "windowId",
                        "index",
                        "url",
                        "active",
                        "pinned",
                        "openerTabId",
                    ],
                    "create properties",
                )?;
                let props = CreateTabProps {
                    window_id: opt_int(map, "windowId")?,
                    index: opt_int(map, "index")?,
                    url: opt_str(map, "url")?.map(str::to_string),
                    active: opt_bool(map, "active")?,
                    pinned: opt_bool(map, "pinned")?.unwrap_or(false),
                    opener_tab_id: opt_int(map, "openerTabId")?,
                };
                if let Some(window_id) = props.window_id {
                    visible_window!(window_id);
                }
                if let Some(opener) = props.opener_tab_id {
                    visible_tab!(opener);
                }
                let tab = finish!(self.tabs.create_tab(&props, now_ms)?);
                outcome.value = Some(tab_value(&tab, sensitive(self, &tab)));
            }
            "duplicate" => {
                arg_count(args, 0, 1, &call.path)?;
                let tab_id = match args.first() {
                    None | Some(StorageValue::Null) => self
                        .tabs
                        .query_tabs(
                            &TabQuery {
                                active: Some(true),
                                current_window: true,
                                ..TabQuery::default()
                            },
                            current_window_id,
                        )
                        .first()
                        .map(|tab| tab.id)
                        .ok_or_else(|| "No active tab to duplicate.".to_string())?,
                    Some(value) => int_value(value, "tabId")?,
                };
                visible_tab!(tab_id);
                let tab = finish!(self.tabs.duplicate_tab(tab_id, now_ms)?);
                outcome.value = Some(tab_value(&tab, sensitive(self, &tab)));
            }
            "update" => {
                arg_count(args, 1, 2, &call.path)?;
                let (tab_id, map) = match args.len() {
                    1 => {
                        let tab_id = caller
                            .tab_id
                            .filter(|id| self.tabs.get_tab(*id).is_some())
                            .or_else(|| {
                                self.tabs
                                    .query_tabs(
                                        &TabQuery {
                                            active: Some(true),
                                            current_window: true,
                                            ..TabQuery::default()
                                        },
                                        current_window_id,
                                    )
                                    .first()
                                    .map(|tab| tab.id)
                            })
                            .ok_or_else(|| "No tab to update.".to_string())?;
                        (tab_id, as_obj(&args[0], "update properties")?)
                    }
                    _ => (
                        int_value(&args[0], "tabId")?,
                        as_obj(&args[1], "update properties")?,
                    ),
                };
                visible_tab!(tab_id);
                check_keys(
                    map,
                    &[
                        "url",
                        "active",
                        "highlighted",
                        "pinned",
                        "muted",
                        "openerTabId",
                        "autoDiscardable",
                    ],
                    "update properties",
                )?;
                let props = UpdateTabProps {
                    url: opt_str(map, "url")?.map(str::to_string),
                    active: opt_bool(map, "active")?,
                    highlighted: opt_bool(map, "highlighted")?,
                    pinned: opt_bool(map, "pinned")?,
                    muted: opt_bool(map, "muted")?,
                    opener_tab_id: match map.get("openerTabId") {
                        None => None,
                        Some(StorageValue::Null) => Some(None),
                        Some(value) => Some(Some(int_value(value, "openerTabId")?)),
                    },
                    auto_discardable: opt_bool(map, "autoDiscardable")?,
                };
                if let Some(Some(opener)) = props.opener_tab_id {
                    visible_tab!(opener);
                }
                let tab = finish!(self.tabs.update_tab(tab_id, &props, now_ms)?);
                outcome.value = Some(tab_value(&tab, sensitive(self, &tab)));
            }
            "move" => {
                arg_count(args, 2, 2, &call.path)?;
                let tab_ids = id_list(&args[0], "tabId")?;
                for tab_id in &tab_ids {
                    visible_tab!(*tab_id);
                }
                let map = as_obj(&args[1], "move properties")?;
                check_keys(map, &["windowId", "index"], "move properties")?;
                let window_id = opt_int(map, "windowId")?;
                if let Some(id) = window_id {
                    visible_window!(id);
                }
                let index = opt_int(map, "index")?
                    .ok_or_else(|| "move properties index is required".to_string())?;
                let moved = finish!(self.tabs.move_tabs(&tab_ids, window_id, index)?);
                outcome.value = Some(
                    if moved.len() == 1 && matches!(args[0], StorageValue::Num(_)) {
                        tab_value(&moved[0], sensitive(self, &moved[0]))
                    } else {
                        arr(moved
                            .iter()
                            .map(|tab| tab_value(tab, sensitive(self, tab)))
                            .collect())
                    },
                );
            }
            "highlight" => {
                arg_count(args, 1, 1, &call.path)?;
                let map = as_obj(&args[0], "highlight info")?;
                check_keys(map, &["windowId", "tabs"], "highlight info")?;
                let window_id = match opt_int(map, "windowId")? {
                    Some(id) => id,
                    None => current_window_id.ok_or_else(|| "No current window.".to_string())?,
                };
                visible_window!(window_id);
                let tabs_value = map
                    .get("tabs")
                    .ok_or_else(|| "highlight info tabs is required".to_string())?;
                let tab_ids = id_list(tabs_value, "tabs")?;
                for tab_id in &tab_ids {
                    visible_tab!(*tab_id);
                }
                let window = finish!(self.tabs.highlight_tabs(window_id, &tab_ids)?);
                let tabs = self
                    .tabs
                    .tabs_in_window(window.id)
                    .iter()
                    .map(|tab| tab_value(tab, sensitive(self, tab)))
                    .collect();
                outcome.value = Some(window_value(&window, Some(tabs)));
            }
            "remove" => {
                arg_count(args, 1, 1, &call.path)?;
                let tab_ids = id_list(&args[0], "tabId")?;
                for tab_id in &tab_ids {
                    visible_tab!(*tab_id);
                }
                finish!(self.tabs.remove_tabs(&tab_ids)?);
            }
            "reload" => {
                arg_count(args, 0, 2, &call.path)?;
                let mut tab_id = None;
                let mut bypass_cache = false;
                for arg in args {
                    match arg {
                        StorageValue::Num(_) => tab_id = Some(int_value(arg, "tabId")?),
                        StorageValue::Obj(map) => {
                            check_keys(map, &["bypassCache"], "reload properties")?;
                            bypass_cache = opt_bool(map, "bypassCache")?.unwrap_or(false);
                        }
                        _ => return Err("tabs.reload takes a tabId and/or properties".into()),
                    }
                }
                let tab_id = match tab_id.or(caller.tab_id) {
                    Some(id) => id,
                    None => self
                        .tabs
                        .query_tabs(
                            &TabQuery {
                                active: Some(true),
                                current_window: true,
                                ..TabQuery::default()
                            },
                            current_window_id,
                        )
                        .first()
                        .map(|tab| tab.id)
                        .ok_or_else(|| "No tab to reload.".to_string())?,
                };
                visible_tab!(tab_id);
                finish!(self.tabs.reload_tab(tab_id, bypass_cache)?);
            }
            "discard" => {
                arg_count(args, 0, 1, &call.path)?;
                let tab_id = match args.first() {
                    None | Some(StorageValue::Null) => None,
                    Some(value) => Some(int_value(value, "tabId")?),
                };
                if let Some(id) = tab_id {
                    visible_tab!(id);
                }
                let discarded = finish!(self.tabs.discard_tab(tab_id)?);
                outcome.value = Some(match discarded {
                    Some(tab) if incognito_allowed || !tab.incognito => {
                        tab_value(&tab, sensitive(self, &tab))
                    }
                    _ => StorageValue::Null,
                });
            }
            "group" => {
                arg_count(args, 1, 1, &call.path)?;
                let map = as_obj(&args[0], "group options")?;
                check_keys(
                    map,
                    &["tabIds", "groupId", "createProperties"],
                    "group options",
                )?;
                let tab_ids = id_list(
                    map.get("tabIds")
                        .ok_or_else(|| "group options tabIds is required".to_string())?,
                    "tabIds",
                )?;
                for tab_id in &tab_ids {
                    visible_tab!(*tab_id);
                }
                let group_id = opt_int(map, "groupId")?;
                let create_window_id = match map.get("createProperties") {
                    None => None,
                    Some(value) => {
                        let create = as_obj(value, "createProperties")?;
                        check_keys(create, &["windowId"], "createProperties")?;
                        opt_int(create, "windowId")?
                    }
                };
                if let Some(id) = create_window_id {
                    visible_window!(id);
                }
                let group = finish!(self.tabs.group_tabs(&tab_ids, group_id, create_window_id)?);
                outcome.value = Some(StorageValue::Num(group.id as f64));
            }
            "ungroup" => {
                arg_count(args, 1, 1, &call.path)?;
                let tab_ids = id_list(&args[0], "tabId")?;
                for tab_id in &tab_ids {
                    visible_tab!(*tab_id);
                }
                finish!(self.tabs.ungroup_tabs(&tab_ids)?);
            }
            "goBack" | "goForward" => {
                arg_count(args, 0, 1, &call.path)?;
                let tab_id = match args.first() {
                    None | Some(StorageValue::Null) => caller
                        .tab_id
                        .filter(|id| self.tabs.get_tab(*id).is_some())
                        .ok_or_else(|| format!("tabs.{method} needs a tabId"))?,
                    Some(value) => int_value(value, "tabId")?,
                };
                visible_tab!(tab_id);
                if method == "goBack" {
                    finish!(self.tabs.go_back(tab_id)?);
                } else {
                    finish!(self.tabs.go_forward(tab_id)?);
                }
            }
            "getZoom" => {
                arg_count(args, 0, 1, &call.path)?;
                let tab_id = zoom_tab_id(self, caller, args)?;
                visible_tab!(tab_id);
                outcome.value = Some(StorageValue::Num(self.tabs.get_zoom(tab_id)?));
            }
            "setZoom" => {
                arg_count(args, 1, 2, &call.path)?;
                let (tab_id, factor) = match args.len() {
                    1 => (
                        zoom_tab_id(self, caller, &[])?,
                        as_num(&args[0], "zoomFactor")?,
                    ),
                    _ => (
                        int_value(&args[0], "tabId")?,
                        as_num(&args[1], "zoomFactor")?,
                    ),
                };
                visible_tab!(tab_id);
                finish!(self.tabs.set_zoom(tab_id, factor)?);
            }
            "getZoomSettings" => {
                arg_count(args, 0, 1, &call.path)?;
                let tab_id = zoom_tab_id(self, caller, args)?;
                visible_tab!(tab_id);
                outcome.value = Some(zoom_settings_value(&self.tabs.get_zoom_settings(tab_id)?));
            }
            "setZoomSettings" => {
                arg_count(args, 1, 2, &call.path)?;
                let (tab_id, map) = match args.len() {
                    1 => (
                        zoom_tab_id(self, caller, &[])?,
                        as_obj(&args[0], "zoom settings")?,
                    ),
                    _ => (
                        int_value(&args[0], "tabId")?,
                        as_obj(&args[1], "zoom settings")?,
                    ),
                };
                visible_tab!(tab_id);
                check_keys(
                    map,
                    &["mode", "scope", "defaultZoomFactor"],
                    "zoom settings",
                )?;
                let current = self.tabs.get_zoom_settings(tab_id)?;
                let settings = ZoomSettings {
                    mode: opt_str(map, "mode")?
                        .map(str::to_string)
                        .unwrap_or(current.mode),
                    scope: opt_str(map, "scope")?
                        .map(str::to_string)
                        .unwrap_or(current.scope),
                    default_zoom_factor: match map.get("defaultZoomFactor") {
                        None => current.default_zoom_factor,
                        Some(value) => as_num(value, "defaultZoomFactor")?,
                    },
                };
                finish!(self.tabs.set_zoom_settings(tab_id, settings)?);
            }
            "print" | "saveAsPDF" | "toggleReaderMode" => {
                arg_count(args, 0, 2, &call.path)?;
                let mut tab_id = caller.tab_id.filter(|id| self.tabs.get_tab(*id).is_some());
                for arg in args {
                    match arg {
                        StorageValue::Num(_) => tab_id = Some(int_value(arg, "tabId")?),
                        StorageValue::Obj(map) => {
                            check_keys(
                                map,
                                &[
                                    "pageSize",
                                    "landscape",
                                    "scale",
                                    "margins",
                                    "headerFooterEnabled",
                                    "shouldPrintBackgrounds",
                                    "shouldPrintSelectionOnly",
                                ],
                                "print options",
                            )?;
                        }
                        _ => return Err(format!("tabs.{method} takes an optional tabId")),
                    }
                }
                let tab_id = tab_id.ok_or_else(|| format!("tabs.{method} needs a tabId"))?;
                visible_tab!(tab_id);
                outcome.plan = Some(match method {
                    "print" => ApiPlan::PrintTab { tab_id },
                    "saveAsPDF" => ApiPlan::SaveTabAsPdf { tab_id },
                    _ => ApiPlan::ToggleReaderMode { tab_id },
                });
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        let _ = TAB_GROUP_ID_NONE;
        let _ = WINDOW_ID_NONE;
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- tabs shaping

/// Pre-mutation incognito membership, so bare-ID removal/
/// focus events can be gated after the record is gone.
struct IncognitoSnapshot {
    tabs: BTreeSet<i64>,
    windows: BTreeSet<i64>,
}

impl IncognitoSnapshot {
    fn capture(tabs: &ExtensionTabs) -> IncognitoSnapshot {
        IncognitoSnapshot {
            tabs: tabs
                .tabs()
                .iter()
                .filter(|tab| tab.incognito)
                .map(|tab| tab.id)
                .collect(),
            windows: tabs
                .windows()
                .iter()
                .filter(|window| window.incognito)
                .map(|window| window.id)
                .collect(),
        }
    }

    fn event_incognito(&self, tabs: &ExtensionTabs, event: &TabWindowEvent) -> bool {
        let tab_incognito = |tab_id: i64| {
            self.tabs.contains(&tab_id) || tabs.get_tab(tab_id).is_some_and(|tab| tab.incognito)
        };
        let window_incognito = |window_id: i64| {
            self.windows.contains(&window_id)
                || tabs
                    .get_window(window_id)
                    .is_some_and(|window| window.incognito)
        };
        match event {
            TabWindowEvent::TabCreated(tab) => tab.incognito,
            TabWindowEvent::TabUpdated { tab, .. } => tab.incognito,
            TabWindowEvent::TabMoved { tab_id, .. }
            | TabWindowEvent::TabActivated { tab_id, .. }
            | TabWindowEvent::TabDetached { tab_id, .. }
            | TabWindowEvent::TabAttached { tab_id, .. }
            | TabWindowEvent::TabRemoved { tab_id, .. }
            | TabWindowEvent::TabZoomChange { tab_id, .. } => tab_incognito(*tab_id),
            TabWindowEvent::TabHighlighted { window_id, .. } => window_incognito(*window_id),
            TabWindowEvent::TabReplaced { removed_tab_id, .. } => tab_incognito(*removed_tab_id),
            TabWindowEvent::WindowCreated(window) | TabWindowEvent::WindowBoundsChanged(window) => {
                window.incognito
            }
            TabWindowEvent::WindowRemoved { window_id }
            | TabWindowEvent::WindowFocusChanged { window_id } => {
                *window_id != WINDOW_ID_NONE && window_incognito(*window_id)
            }
            TabWindowEvent::GroupCreated(group)
            | TabWindowEvent::GroupUpdated(group)
            | TabWindowEvent::GroupRemoved(group)
            | TabWindowEvent::GroupMoved(group) => window_incognito(group.window_id),
        }
    }
}

fn int_value(value: &StorageValue, what: &str) -> Result<i64, String> {
    let number = as_num(value, what)?;
    if number.fract() != 0.0 || number.abs() > 9_007_199_254_740_992.0 {
        return Err(format!("{what} must be an integer"));
    }
    Ok(number as i64)
}

fn opt_int(map: &BTreeMap<String, StorageValue>, key: &str) -> Result<Option<i64>, String> {
    match map.get(key) {
        None | Some(StorageValue::Null) => Ok(None),
        Some(value) => Ok(Some(int_value(value, key)?)),
    }
}

fn id_list(value: &StorageValue, what: &str) -> Result<Vec<i64>, String> {
    match value {
        StorageValue::Num(_) => Ok(vec![int_value(value, what)?]),
        StorageValue::Arr(items) => {
            if items.is_empty() {
                return Err(format!("{what} must not be empty"));
            }
            items.iter().map(|item| int_value(item, what)).collect()
        }
        _ => Err(format!("{what} must be a number or array of numbers")),
    }
}

fn zoom_tab_id(
    host: &ExtensionApiHost,
    caller: &ApiCaller,
    args: &[StorageValue],
) -> Result<i64, String> {
    match args.first() {
        Some(value) => int_value(value, "tabId"),
        None => caller
            .tab_id
            .filter(|id| host.tabs.get_tab(*id).is_some())
            .ok_or_else(|| "zoom calls need a tabId outside a tab context".to_string()),
    }
}

fn parse_get_info(info: Option<&StorageValue>) -> Result<(bool, Vec<WindowType>), String> {
    let Some(info) = info else {
        return Ok((false, Vec::new()));
    };
    let map = as_obj(info, "get info")?;
    check_keys(map, &["populate", "windowTypes"], "get info")?;
    let populate = opt_bool(map, "populate")?.unwrap_or(false);
    let mut window_types = Vec::new();
    if let Some(value) = map.get("windowTypes") {
        for label in as_str_list(value, "windowTypes")? {
            window_types.push(
                WindowType::parse(&label)
                    .ok_or_else(|| format!("unknown window type \"{label}\""))?,
            );
        }
    }
    Ok((populate, window_types))
}

fn muted_value(muted: &crate::extension_tabs::MutedInfo) -> StorageValue {
    let mut pairs = vec![("muted", StorageValue::Bool(muted.muted))];
    if let Some(reason) = &muted.reason {
        pairs.push(("reason", s(reason)));
    }
    if let Some(extension_id) = &muted.extension_id {
        pairs.push(("extensionId", s(extension_id)));
    }
    obj(pairs)
}

fn zoom_settings_value(settings: &ZoomSettings) -> StorageValue {
    obj(vec![
        ("mode", s(&settings.mode)),
        ("scope", s(&settings.scope)),
        (
            "defaultZoomFactor",
            StorageValue::Num(settings.default_zoom_factor),
        ),
    ])
}

/// Shape a `chrome.tabs.Tab`; sensitive fields (url,
/// pendingUrl, title, favIconUrl) appear only when
/// `sensitive` (tabs permission or granted host access).
fn tab_value(tab: &ExtTab, sensitive: bool) -> StorageValue {
    let mut pairs: Vec<(&str, StorageValue)> = vec![
        ("id", StorageValue::Num(tab.id as f64)),
        ("windowId", StorageValue::Num(tab.window_id as f64)),
        ("index", StorageValue::Num(tab.index as f64)),
        ("status", s(tab.status.label())),
        ("active", StorageValue::Bool(tab.active)),
        ("highlighted", StorageValue::Bool(tab.highlighted)),
        ("pinned", StorageValue::Bool(tab.pinned)),
        ("audible", StorageValue::Bool(tab.audible)),
        ("mutedInfo", muted_value(&tab.muted_info)),
        ("discarded", StorageValue::Bool(tab.discarded)),
        ("autoDiscardable", StorageValue::Bool(tab.auto_discardable)),
        ("groupId", StorageValue::Num(tab.group_id as f64)),
        ("incognito", StorageValue::Bool(tab.incognito)),
        ("width", StorageValue::Num(tab.width as f64)),
        ("height", StorageValue::Num(tab.height as f64)),
        (
            "lastAccessed",
            StorageValue::Num(tab.last_accessed_ms as f64),
        ),
    ];
    if let Some(opener) = tab.opener_tab_id {
        pairs.push(("openerTabId", StorageValue::Num(opener as f64)));
    }
    if sensitive {
        pairs.push(("url", s(&tab.url)));
        if let Some(pending) = &tab.pending_url {
            pairs.push(("pendingUrl", s(pending)));
        }
        pairs.push(("title", s(&tab.title)));
        if let Some(favicon) = &tab.fav_icon_url {
            pairs.push(("favIconUrl", s(favicon)));
        }
    }
    obj(pairs)
}

fn window_value(window: &ExtWindow, tabs: Option<Vec<StorageValue>>) -> StorageValue {
    let mut pairs: Vec<(&str, StorageValue)> = vec![
        ("id", StorageValue::Num(window.id as f64)),
        ("focused", StorageValue::Bool(window.focused)),
        ("top", StorageValue::Num(window.top as f64)),
        ("left", StorageValue::Num(window.left as f64)),
        ("width", StorageValue::Num(window.width as f64)),
        ("height", StorageValue::Num(window.height as f64)),
        ("incognito", StorageValue::Bool(window.incognito)),
        ("type", s(window.window_type.label())),
        ("state", s(window.state.label())),
        ("alwaysOnTop", StorageValue::Bool(window.always_on_top)),
    ];
    if let Some(tabs) = tabs {
        pairs.push(("tabs", arr(tabs)));
    }
    obj(pairs)
}

fn group_value(group: &ExtTabGroup) -> StorageValue {
    obj(vec![
        ("id", StorageValue::Num(group.id as f64)),
        ("windowId", StorageValue::Num(group.window_id as f64)),
        ("title", s(&group.title)),
        ("color", s(group.color.label())),
        ("collapsed", StorageValue::Bool(group.collapsed)),
    ])
}

fn change_value(change: &TabChangeInfo, sensitive: bool) -> StorageValue {
    let mut pairs: Vec<(&str, StorageValue)> = Vec::new();
    if let Some(status) = change.status {
        pairs.push(("status", s(status.label())));
    }
    if sensitive {
        if let Some(url) = &change.url {
            pairs.push(("url", s(url)));
        }
        if let Some(title) = &change.title {
            pairs.push(("title", s(title)));
        }
        if let Some(favicon) = &change.fav_icon_url {
            pairs.push(("favIconUrl", s(favicon)));
        }
    }
    if let Some(pinned) = change.pinned {
        pairs.push(("pinned", StorageValue::Bool(pinned)));
    }
    if let Some(audible) = change.audible {
        pairs.push(("audible", StorageValue::Bool(audible)));
    }
    if let Some(muted) = &change.muted_info {
        pairs.push(("mutedInfo", muted_value(muted)));
    }
    if let Some(discarded) = change.discarded {
        pairs.push(("discarded", StorageValue::Bool(discarded)));
    }
    if let Some(auto) = change.auto_discardable {
        pairs.push(("autoDiscardable", StorageValue::Bool(auto)));
    }
    if let Some(group_id) = change.group_id {
        pairs.push(("groupId", StorageValue::Num(group_id as f64)));
    }
    obj(pairs)
}

fn tab_window_event_payload(
    event: &TabWindowEvent,
    sensitive: &dyn Fn(&ExtTab) -> bool,
) -> StorageValue {
    match event {
        TabWindowEvent::TabCreated(tab) => tab_value(tab, sensitive(tab)),
        TabWindowEvent::TabUpdated {
            tab_id,
            change,
            tab,
        } => obj(vec![
            ("tabId", StorageValue::Num(*tab_id as f64)),
            ("changeInfo", change_value(change, sensitive(tab))),
            ("tab", tab_value(tab, sensitive(tab))),
        ]),
        TabWindowEvent::TabMoved {
            tab_id,
            window_id,
            from_index,
            to_index,
        } => obj(vec![
            ("tabId", StorageValue::Num(*tab_id as f64)),
            (
                "moveInfo",
                obj(vec![
                    ("windowId", StorageValue::Num(*window_id as f64)),
                    ("fromIndex", StorageValue::Num(*from_index as f64)),
                    ("toIndex", StorageValue::Num(*to_index as f64)),
                ]),
            ),
        ]),
        TabWindowEvent::TabActivated { tab_id, window_id } => obj(vec![(
            "activeInfo",
            obj(vec![
                ("tabId", StorageValue::Num(*tab_id as f64)),
                ("windowId", StorageValue::Num(*window_id as f64)),
            ]),
        )]),
        TabWindowEvent::TabHighlighted { window_id, tab_ids } => obj(vec![(
            "highlightInfo",
            obj(vec![
                ("windowId", StorageValue::Num(*window_id as f64)),
                (
                    "tabIds",
                    arr(tab_ids
                        .iter()
                        .map(|id| StorageValue::Num(*id as f64))
                        .collect()),
                ),
            ]),
        )]),
        TabWindowEvent::TabDetached {
            tab_id,
            old_window_id,
            old_position,
        } => obj(vec![
            ("tabId", StorageValue::Num(*tab_id as f64)),
            (
                "detachInfo",
                obj(vec![
                    ("oldWindowId", StorageValue::Num(*old_window_id as f64)),
                    ("oldPosition", StorageValue::Num(*old_position as f64)),
                ]),
            ),
        ]),
        TabWindowEvent::TabAttached {
            tab_id,
            new_window_id,
            new_position,
        } => obj(vec![
            ("tabId", StorageValue::Num(*tab_id as f64)),
            (
                "attachInfo",
                obj(vec![
                    ("newWindowId", StorageValue::Num(*new_window_id as f64)),
                    ("newPosition", StorageValue::Num(*new_position as f64)),
                ]),
            ),
        ]),
        TabWindowEvent::TabRemoved {
            tab_id,
            window_id,
            is_window_closing,
        } => obj(vec![
            ("tabId", StorageValue::Num(*tab_id as f64)),
            (
                "removeInfo",
                obj(vec![
                    ("windowId", StorageValue::Num(*window_id as f64)),
                    ("isWindowClosing", StorageValue::Bool(*is_window_closing)),
                ]),
            ),
        ]),
        TabWindowEvent::TabReplaced {
            added_tab_id,
            removed_tab_id,
        } => obj(vec![
            ("addedTabId", StorageValue::Num(*added_tab_id as f64)),
            ("removedTabId", StorageValue::Num(*removed_tab_id as f64)),
        ]),
        TabWindowEvent::TabZoomChange {
            tab_id,
            old_zoom_factor,
            new_zoom_factor,
            zoom_settings,
        } => obj(vec![(
            "zoomChangeInfo",
            obj(vec![
                ("tabId", StorageValue::Num(*tab_id as f64)),
                ("oldZoomFactor", StorageValue::Num(*old_zoom_factor)),
                ("newZoomFactor", StorageValue::Num(*new_zoom_factor)),
                ("zoomSettings", zoom_settings_value(zoom_settings)),
            ]),
        )]),
        TabWindowEvent::WindowCreated(window) | TabWindowEvent::WindowBoundsChanged(window) => {
            window_value(window, None)
        }
        TabWindowEvent::WindowRemoved { window_id }
        | TabWindowEvent::WindowFocusChanged { window_id } => {
            obj(vec![("windowId", StorageValue::Num(*window_id as f64))])
        }
        TabWindowEvent::GroupCreated(group)
        | TabWindowEvent::GroupUpdated(group)
        | TabWindowEvent::GroupRemoved(group)
        | TabWindowEvent::GroupMoved(group) => group_value(group),
    }
}

// ---------------------------------------------------------------- context menus / commands dispatch

fn menu_bool(map: &BTreeMap<String, StorageValue>, key: &str) -> Result<Option<bool>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(StorageValue::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn menu_str_list(
    map: &BTreeMap<String, StorageValue>,
    key: &str,
) -> Result<Option<Vec<String>>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(value) => Ok(Some(as_str_list(value, key)?)),
    }
}

fn menu_contexts(map: &BTreeMap<String, StorageValue>) -> Result<Option<Vec<MenuContext>>, String> {
    match menu_str_list(map, "contexts")? {
        None => Ok(None),
        Some(labels) => {
            let mut contexts = Vec::new();
            for label in &labels {
                contexts.push(
                    MenuContext::parse(label)
                        .ok_or_else(|| format!("unknown menu context \"{label}\""))?,
                );
            }
            Ok(Some(contexts))
        }
    }
}

/// `onclick` cannot ride in JSON arguments; the runtime
/// marks a supplied handler as `true`. Anything else is a
/// caller bug and refuses by name.
fn menu_onclick(map: &BTreeMap<String, StorageValue>) -> Result<Option<bool>, String> {
    match map.get("onclick") {
        None => Ok(None),
        Some(StorageValue::Bool(true)) => Ok(Some(true)),
        Some(_) => Err("onclick must be a function (marked true by the runtime)".into()),
    }
}

const MENU_CREATE_KEYS: &[&str] = &[
    "id",
    "title",
    "type",
    "contexts",
    "parentId",
    "documentUrlPatterns",
    "targetUrlPatterns",
    "visible",
    "enabled",
    "checked",
    "onclick",
];

impl ExtensionApiHost {
    fn dispatch_context_menus(
        &mut self,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("contextMenus.").unwrap_or_default();
        let args = &call.args;
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "create" => {
                arg_count(args, 1, 1, &call.path)?;
                let map = as_obj(&args[0], "create properties")?;
                check_keys(map, MENU_CREATE_KEYS, "create properties")?;
                let create = MenuCreate {
                    id: match map.get("id") {
                        None => None,
                        Some(value) => Some(as_str(value, "id")?.to_string()),
                    },
                    title: match map.get("title") {
                        None => None,
                        Some(value) => Some(as_str(value, "title")?.to_string()),
                    },
                    item_type: match map.get("type") {
                        None => MenuItemType::Normal,
                        Some(value) => {
                            let label = as_str(value, "type")?;
                            MenuItemType::parse(label)
                                .ok_or_else(|| format!("unknown menu item type \"{label}\""))?
                        }
                    },
                    contexts: menu_contexts(map)?,
                    parent_id: match map.get("parentId") {
                        None => None,
                        Some(value) => Some(as_str(value, "parentId")?.to_string()),
                    },
                    document_url_patterns: menu_str_list(map, "documentUrlPatterns")?
                        .unwrap_or_default(),
                    target_url_patterns: menu_str_list(map, "targetUrlPatterns")?
                        .unwrap_or_default(),
                    visible: menu_bool(map, "visible")?,
                    enabled: menu_bool(map, "enabled")?,
                    checked: menu_bool(map, "checked")?,
                    has_onclick: menu_onclick(map)?.unwrap_or(false),
                };
                let id = self.menus.menus.create(&ext.0, ext.1, &create)?;
                outcome.value = Some(s(&id));
            }
            "update" => {
                arg_count(args, 2, 2, &call.path)?;
                let id = as_str(&args[0], "id")?.to_string();
                let map = as_obj(&args[1], "update properties")?;
                check_keys(map, MENU_CREATE_KEYS, "update properties")?;
                if map.contains_key("id") {
                    return Err("update properties must not carry id".into());
                }
                let update = MenuUpdate {
                    title: match map.get("title") {
                        None => None,
                        Some(value) => Some(as_str(value, "title")?.to_string()),
                    },
                    item_type: match map.get("type") {
                        None => None,
                        Some(value) => {
                            let label = as_str(value, "type")?;
                            Some(
                                MenuItemType::parse(label)
                                    .ok_or_else(|| format!("unknown menu item type \"{label}\""))?,
                            )
                        }
                    },
                    contexts: menu_contexts(map)?,
                    parent_id: match map.get("parentId") {
                        None => None,
                        Some(StorageValue::Null) => Some(None),
                        Some(value) => Some(Some(as_str(value, "parentId")?.to_string())),
                    },
                    document_url_patterns: menu_str_list(map, "documentUrlPatterns")?,
                    target_url_patterns: menu_str_list(map, "targetUrlPatterns")?,
                    visible: menu_bool(map, "visible")?,
                    enabled: menu_bool(map, "enabled")?,
                    checked: menu_bool(map, "checked")?,
                    has_onclick: menu_onclick(map)?,
                };
                self.menus.menus.update(&ext.0, ext.1, &id, &update)?;
            }
            "remove" => {
                arg_count(args, 1, 1, &call.path)?;
                let id = as_str(&args[0], "id")?;
                self.menus.menus.remove(&ext.0, id)?;
            }
            "removeAll" => {
                arg_count(args, 0, 0, &call.path)?;
                self.menus.menus.remove_all(&ext.0);
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }

    fn dispatch_commands(
        &mut self,
        registry: &ExtensionRegistry,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("commands.").unwrap_or_default();
        match method {
            "getAll" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                if !self.menus.commands.is_registered(&ext.0) {
                    let installed = registry
                        .get(&ext.0)
                        .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                    let definitions = installed.manifest.command_definitions.clone();
                    self.menus
                        .commands
                        .register_extension(&ext.0, &definitions)?;
                }
                let commands = self
                    .menus
                    .commands
                    .get_all(&ext.0)
                    .into_iter()
                    .map(|command| {
                        let mut pairs: Vec<(&str, StorageValue)> = vec![("name", s(&command.name))];
                        if let Some(description) = &command.description {
                            pairs.push(("description", s(description)));
                        }
                        pairs.push((
                            "shortcut",
                            command.shortcut.as_deref().map(s).unwrap_or_else(|| s("")),
                        ));
                        obj(pairs)
                    })
                    .collect();
                let mut outcome = ApiOutcome::ok(None);
                outcome.value = Some(arr(commands));
                Ok(outcome)
            }
            _ => Err(format!("no such API: {}", call.path)),
        }
    }
}

// ---------------------------------------------------------------- cookies dispatch

fn opt_str<'a>(
    map: &'a BTreeMap<String, StorageValue>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match map.get(key) {
        None | Some(StorageValue::Null) => Ok(None),
        Some(value) => Ok(Some(as_str(value, key)?)),
    }
}
fn opt_bool(map: &BTreeMap<String, StorageValue>, key: &str) -> Result<Option<bool>, String> {
    match map.get(key) {
        None | Some(StorageValue::Null) => Ok(None),
        Some(StorageValue::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("{key} must be a boolean")),
// ---------------------------------------------------------------- downloads dispatch

fn download_item_value(item: &DownloadItem) -> StorageValue {
    let mut pairs = vec![
        ("id", StorageValue::Num(item.id as f64)),
        ("url", s(&item.url)),
        ("finalUrl", s(&item.final_url)),
        ("referrer", s(&item.referrer)),
        ("filename", s(&item.filename)),
        ("incognito", StorageValue::Bool(item.incognito)),
        ("danger", s(item.danger.label())),
        ("mime", s(&item.mime)),
        ("startTime", s(&iso8601_ms(item.start_time_ms))),
        ("state", s(item.state.label())),
        ("paused", StorageValue::Bool(item.paused)),
        ("canResume", StorageValue::Bool(item.can_resume)),
        (
            "bytesReceived",
            StorageValue::Num(item.bytes_received as f64),
        ),
        ("totalBytes", StorageValue::Num(item.total_bytes as f64)),
        ("fileSize", StorageValue::Num(item.file_size as f64)),
        ("exists", StorageValue::Bool(item.exists)),
    ];
    if let Some(end) = item.end_time_ms {
        pairs.push(("endTime", s(&iso8601_ms(end))));
    }
    if let Some(estimated) = item.estimated_end_time_ms {
        pairs.push(("estimatedEndTime", s(&iso8601_ms(estimated))));
    }
    if let Some(error) = item.error {
        pairs.push(("error", s(error.label())));
    }
    if let Some(id) = &item.by_extension_id {
        pairs.push(("byExtensionId", s(id)));
    }
    if let Some(name) = &item.by_extension_name {
        pairs.push(("byExtensionName", s(name)));
    }
    obj(pairs)
}

fn delta_value(value: &DeltaValue) -> StorageValue {
    match value {
        DeltaValue::Str(text) => s(text),
        DeltaValue::Num(number) => StorageValue::Num(*number),
        DeltaValue::Bool(flag) => StorageValue::Bool(*flag),
        DeltaValue::Null => StorageValue::Null,
    }
}

fn download_delta_value(delta: &DownloadDelta) -> StorageValue {
    let mut pairs = vec![("id", StorageValue::Num(delta.id as f64))];
    for (name, previous, current) in &delta.fields {
        pairs.push((
            name.as_str(),
            obj(vec![
                ("previous", delta_value(previous)),
                ("current", delta_value(current)),
            ]),
        ));
    }
    obj(pairs)
}

fn download_id_arg(args: &[StorageValue], path: &str) -> Result<i64, String> {
    arg_count(args, 1, 1, path)?;
    let number = as_num(&args[0], "downloadId")?;
    if number.fract() != 0.0 || number < 1.0 || number > i64::MAX as f64 {
        return Err("downloadId must be a positive integer".into());
    }
    Ok(number as i64)
}

fn opt_i64(map: &BTreeMap<String, StorageValue>, key: &str) -> Result<Option<i64>, String> {
    match map.get(key) {
        None | Some(StorageValue::Null) => Ok(None),
        Some(value) => {
            let number = as_num(value, key)?;
            if number.fract() != 0.0 || number.abs() > 9.0e15 {
                return Err(format!("{key} must be an integer"));
            }
            Ok(Some(number as i64))
        }
    }
}

fn opt_time_ms(map: &BTreeMap<String, StorageValue>, key: &str) -> Result<Option<i64>, String> {
    match opt_str(map, key)? {
        None => Ok(None),
        Some(raw) => Ok(Some(parse_iso8601_ms(raw)?)),
    }
}

fn parse_download_query(map: &BTreeMap<String, StorageValue>) -> Result<DownloadQuery, String> {
    check_keys(
        map,
        &[
            "id",
            "query",
            "startedBefore",
            "startedAfter",
            "endedBefore",
            "endedAfter",
            "totalBytesGreater",
            "totalBytesLess",
            "filenameRegex",
            "urlRegex",
            "mime",
            "fileSize",
            "exists",
            "danger",
            "state",
            "paused",
            "error",
            "orderBy",
            "limit",
        ],
        "downloads query",
    )?;
    let limit = match opt_i64(map, "limit")? {
        None => None,
        Some(value) if value >= 0 => Some(value as usize),
        Some(_) => return Err("limit must not be negative".into()),
    };
    Ok(DownloadQuery {
        id: opt_i64(map, "id")?,
        query: match map.get("query") {
            None | Some(StorageValue::Null) => None,
            Some(value) => Some(as_str_list(value, "query")?),
        },
        started_before_ms: opt_time_ms(map, "startedBefore")?,
        started_after_ms: opt_time_ms(map, "startedAfter")?,
        ended_before_ms: opt_time_ms(map, "endedBefore")?,
        ended_after_ms: opt_time_ms(map, "endedAfter")?,
        total_bytes_greater: opt_i64(map, "totalBytesGreater")?,
        total_bytes_less: opt_i64(map, "totalBytesLess")?,
        filename_regex: opt_str(map, "filenameRegex")?.map(str::to_string),
        url_regex: opt_str(map, "urlRegex")?.map(str::to_string),
        mime: opt_str(map, "mime")?.map(|raw| raw.to_ascii_lowercase()),
        file_size: opt_i64(map, "fileSize")?,
        exists: opt_bool(map, "exists")?,
        danger: match opt_str(map, "danger")? {
            None => None,
            Some(raw) => Some(DangerType::parse(raw)?),
        },
        state: match opt_str(map, "state")? {
            None => None,
            Some(raw) => Some(DownloadState::parse(raw)?),
        },
        paused: opt_bool(map, "paused")?,
        error: match opt_str(map, "error")? {
            None => None,
            Some(raw) => Some(InterruptReason::parse(raw)?),
        },
        order_by: match map.get("orderBy") {
            None | Some(StorageValue::Null) => Vec::new(),
            Some(value) => as_str_list(value, "orderBy")?,
        },
        limit,
    })
}

impl ExtensionApiHost {
    /// The download-history model dispatch writes into; the
    /// shell runs transfers and prompts from the plans and
    /// reports back through the `download_*` hooks below.
    pub fn downloads(&self) -> &ExtensionDownloads {
        &self.downloads
    }
    pub fn downloads_mut(&mut self) -> &mut ExtensionDownloads {
        &mut self.downloads
    }

    /// Plan download event deliveries for change records:
    /// gated per listener extension on the `downloads`
    /// permission (incognito items only reach incognito-
    /// allowed extensions).
    pub fn download_change_events(
        &self,
        registry: &ExtensionRegistry,
        changes: &[DownloadChange],
    ) -> Vec<ApiEventDelivery> {
        let mut events = Vec::new();
        for change in changes {
            let (event, payload, incognito) = match change {
                DownloadChange::Created(item) => (
                    "downloads.onCreated",
                    download_item_value(item),
                    item.incognito,
                ),
                DownloadChange::DeterminingFilename(item) => (
                    "downloads.onDeterminingFilename",
                    download_item_value(item),
                    item.incognito,
                ),
                DownloadChange::Changed(delta) => (
                    "downloads.onChanged",
                    download_delta_value(delta),
                    self.downloads
                        .get(delta.id)
                        .is_some_and(|item| item.incognito),
                ),
                DownloadChange::Erased(id) => {
                    ("downloads.onErased", StorageValue::Num(*id as f64), false)
                }
            };
            for listener in self.listeners.iter().filter(|l| l.event == event) {
                let Some(ext) = registry.get(&listener.extension_id) else {
                    continue;
                };
                if !ext.enabled || !ext.has_permission("downloads") {
                    continue;
                }
                if incognito && ext.manifest.incognito.as_deref() == Some("not_allowed") {
                    continue;
                }
                events.push(ApiEventDelivery {
                    extension_id: listener.extension_id.clone(),
                    context: listener.kind,
                    tab_id: listener.tab_id,
                    event: event.to_string(),
                    payload: payload.clone(),
                });
            }
        }
        events
    }

    /// Shell hook: a browser-initiated download (link,
    /// attachment) enters the same history; returns the
    /// item and the event deliveries it caused.
    pub fn download_register_shell(
        &mut self,
        registry: &ExtensionRegistry,
        options: &DownloadOptions,
        now_ms: u64,
    ) -> Result<(DownloadItem, Vec<ApiEventDelivery>), String> {
        self.check_clock(now_ms)?;
        let (item, changes) = self.downloads.create(options, now_ms as i64)?;
        let events = self.download_change_events(registry, &changes);
        Ok((item, events))
    }

    /// Shell hook: an `onDeterminingFilename` listener
    /// suggested a name. Gated on the suggesting extension
    /// holding `downloads`.
    pub fn download_suggest_filename(
        &mut self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        download_id: i64,
        filename: &str,
        conflict_action: FilenameConflictAction,
    ) -> Result<(), String> {
        let ext = registry
            .get(extension_id)
            .ok_or_else(|| format!("no installed extension with ID {extension_id}"))?;
        if !ext.enabled || !ext.has_permission("downloads") {
            return Err(format!(
                "extension {extension_id} may not suggest download filenames"
            ));
        }
        self.downloads
            .suggest_filename(download_id, extension_id, filename, conflict_action)
    }

    /// Shell hook: close filename arbitration before writing
    /// bytes; returns the final item and event deliveries.
    pub fn download_finalize_filename(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        server_suggested: Option<&str>,
    ) -> Result<(DownloadItem, Vec<ApiEventDelivery>), String> {
        let (item, changes) = self
            .downloads
            .finalize_filename(download_id, server_suggested)?;
        let events = self.download_change_events(registry, &changes);
        Ok((item, events))
    }

    /// Shell hook: resolve a save-as / conflict prompt
    /// (`None` = user cancelled).
    pub fn download_resolve_filename_prompt(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        chosen: Option<&str>,
        now_ms: u64,
    ) -> Result<(DownloadItem, Vec<ApiEventDelivery>), String> {
        self.check_clock(now_ms)?;
        let (item, changes) =
            self.downloads
                .resolve_filename_prompt(download_id, chosen, now_ms as i64)?;
        let events = self.download_change_events(registry, &changes);
        Ok((item, events))
    }

    /// Shell hook: resolve an accept-danger prompt.
    pub fn download_resolve_accept_danger(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        accepted: bool,
        now_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        self.check_clock(now_ms)?;
        let changes = self
            .downloads
            .resolve_accept_danger(download_id, accepted, now_ms as i64)?;
        Ok(self.download_change_events(registry, &changes))
    }

    /// Shell hook: transfer progress.
    pub fn download_progress(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        bytes_received: i64,
        total_bytes: i64,
        estimated_end_time_ms: Option<i64>,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let changes = self.downloads.record_progress(
            download_id,
            bytes_received,
            total_bytes,
            estimated_end_time_ms,
        )?;
        Ok(self.download_change_events(registry, &changes))
    }

    /// Shell hook: redirect / response metadata / danger
    /// verdict, whichever the shell learned.
    pub fn download_record_response(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        final_url: Option<&str>,
        mime: Option<&str>,
        total_bytes: Option<i64>,
        danger: Option<DangerType>,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let mut changes = Vec::new();
        if let Some(url) = final_url {
            changes.extend(self.downloads.record_redirect(download_id, url)?);
        }
        if mime.is_some() || total_bytes.is_some() {
            let current = self
                .downloads
                .get(download_id)
                .ok_or_else(|| format!("no download with ID {download_id}"))?;
            let mime = mime.unwrap_or(&current.mime).to_string();
            let total = total_bytes.unwrap_or(current.total_bytes);
            changes.extend(self.downloads.record_response(download_id, &mime, total)?);
        }
        if let Some(danger) = danger {
            changes.extend(self.downloads.set_danger(download_id, danger)?);
        }
        Ok(self.download_change_events(registry, &changes))
    }

    /// Shell hook: the transfer completed.
    pub fn download_complete(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        file_size: Option<i64>,
        mime: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        self.check_clock(now_ms)?;
        let changes = self
            .downloads
            .complete(download_id, file_size, mime, now_ms as i64)?;
        Ok(self.download_change_events(registry, &changes))
    }

    /// Shell hook: the transfer interrupted.
    pub fn download_interrupt(
        &mut self,
        registry: &ExtensionRegistry,
        download_id: i64,
        reason: InterruptReason,
        can_resume: bool,
        now_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        self.check_clock(now_ms)?;
        let changes = self
            .downloads
            .interrupt(download_id, reason, can_resume, now_ms as i64)?;
        Ok(self.download_change_events(registry, &changes))
    }

    fn dispatch_downloads(
        &mut self,
        registry: &mut ExtensionRegistry,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("downloads.").unwrap_or_default();
        let now = now_ms as i64;
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "download" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "downloads.download options")?;
                check_keys(
                    map,
                    &[
                        "url",
                        "filename",
                        "conflictAction",
                        "saveAs",
                        "method",
                        "headers",
                        "body",
                    ],
                    "downloads.download options",
                )?;
                let headers = match map.get("headers") {
                    None | Some(StorageValue::Null) => Vec::new(),
                    Some(value) => {
                        let StorageValue::Arr(items) = value else {
                            return Err("headers must be an array".into());
                        };
                        let mut headers = Vec::new();
                        for item in items {
                            let header = as_obj(item, "download header")?;
                            check_keys(header, &["name", "value"], "download header")?;
                            headers.push((
                                req_str(header, "name")?.to_string(),
                                req_str(header, "value")?.to_string(),
                            ));
                        }
                        headers
                    }
                };
                let installed = registry
                    .get(&ext.0)
                    .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
                let by_name = installed
                    .resolved_name
                    .clone()
                    .unwrap_or_else(|| installed.manifest.name.clone());
                let options = DownloadOptions {
                    url: req_str(map, "url")?.to_string(),
                    filename: opt_str(map, "filename")?.map(str::to_string),
                    conflict_action: match opt_str(map, "conflictAction")? {
                        None => None,
                        Some(raw) => Some(FilenameConflictAction::parse(raw)?),
                    },
                    save_as: opt_bool(map, "saveAs")?.unwrap_or(false),
                    method: opt_str(map, "method")?.map(str::to_string),
                    headers,
                    body: opt_str(map, "body")?.map(str::to_string),
                    incognito: false,
                    by_extension_id: Some(ext.0.clone()),
                    by_extension_name: Some(by_name),
                    referrer: None,
                };
                let (item, changes) = self.downloads.create(&options, now)?;
                outcome.value = Some(StorageValue::Num(item.id as f64));
                outcome.events = self.download_change_events(registry, &changes);
                outcome.plan = Some(if item.pending_prompt {
                    ApiPlan::DownloadFilenamePrompt {
                        download_id: item.id,
                        filename: item.filename.clone(),
                    }
                } else {
                    ApiPlan::StartDownload {
                        download_id: item.id,
                        url: item.url.clone(),
                        filename: item.filename.clone(),
                        method: item.method.clone(),
                        headers: item.request_headers.clone(),
                        body: item.request_body.clone(),
                        save_as: item.save_as,
                    }
                });
            }
            "search" => {
                arg_count(&call.args, 0, 1, &call.path)?;
                let empty = BTreeMap::new();
                let map = match call.args.first() {
                    None | Some(StorageValue::Null) => &empty,
                    Some(value) => as_obj(value, "downloads.search query")?,
                };
                let query = parse_download_query(map)?;
                let found = self.downloads.search(&query)?;
                outcome.value = Some(arr(found.iter().map(download_item_value).collect()));
            }
            "pause" | "resume" | "cancel" => {
                let id = download_id_arg(&call.args, &call.path)?;
                let changes = match method {
                    "pause" => self.downloads.pause(id)?,
                    "resume" => self.downloads.resume(id)?,
                    _ => self.downloads.cancel(id, now)?,
                };
                outcome.events = self.download_change_events(registry, &changes);
                outcome.plan = Some(match method {
                    "pause" => ApiPlan::PauseDownload { download_id: id },
                    "resume" => ApiPlan::ResumeDownload { download_id: id },
                    _ => ApiPlan::CancelDownload { download_id: id },
                });
            }
            "erase" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "downloads.erase query")?;
                let query = parse_download_query(map)?;
                let (erased, changes) = self.downloads.erase(&query)?;
                outcome.value = Some(arr(erased
                    .iter()
                    .map(|id| StorageValue::Num(*id as f64))
                    .collect()));
                outcome.events = self.download_change_events(registry, &changes);
            }
            "removeFile" => {
                let id = download_id_arg(&call.args, &call.path)?;
                let (item, changes) = self.downloads.remove_file(id)?;
                outcome.events = self.download_change_events(registry, &changes);
                outcome.plan = Some(ApiPlan::RemoveDownloadFile {
                    download_id: id,
                    filename: item.filename,
                });
            }
            "open" => {
                let id = download_id_arg(&call.args, &call.path)?;
                let item = self.downloads.check_open(id)?;
                outcome.plan = Some(ApiPlan::OpenDownload {
                    download_id: id,
                    filename: item.filename,
                });
            }
            "show" => {
                let id = download_id_arg(&call.args, &call.path)?;
                let item = self.downloads.check_show(id)?;
                outcome.plan = Some(ApiPlan::ShowDownload {
                    download_id: id,
                    filename: item.filename,
                });
            }
            "showDefaultFolder" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                outcome.plan = Some(ApiPlan::ShowDefaultDownloadFolder);
            }
            "acceptDanger" => {
                let id = download_id_arg(&call.args, &call.path)?;
                let item = self.downloads.check_accept_danger(id)?;
                outcome.plan = Some(ApiPlan::AcceptDownloadDanger {
                    download_id: id,
                    filename: item.filename,
                    danger: item.danger.label().to_string(),
                });
            }
            "setShelfEnabled" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let StorageValue::Bool(enabled) = call.args[0] else {
                    return Err("downloads.setShelfEnabled takes a boolean".into());
                };
                self.downloads.set_shelf_enabled(&ext.0, enabled);
                outcome.plan = Some(ApiPlan::SetDownloadShelf {
                    extension_id: ext.0.clone(),
                    enabled,
                });
            }
            "getFileIcon" => {
                arg_count(&call.args, 1, 2, &call.path)?;
                let id = download_id_arg(&call.args[..1], &call.path)?;
                let item = self.downloads.check_show(id)?;
                let mut size = 32i64;
                if let Some(value) = call.args.get(1) {
                    let map = as_obj(value, "downloads.getFileIcon options")?;
                    check_keys(map, &["size"], "downloads.getFileIcon options")?;
                    if let Some(requested) = opt_i64(map, "size")? {
                        if requested != 16 && requested != 32 {
                            return Err("getFileIcon size must be 16 or 32".into());
                        }
                        size = requested;
                    }
                }
                outcome.plan = Some(ApiPlan::DownloadFileIcon {
                    download_id: id,
                    filename: item.filename,
                    size,
                });
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- persistence

impl ExtensionApiHost {
    /// Serialize alarms, global action state, menus and
    /// download history. Listeners,
    /// ports, pending messages/requests, per-tab action
    /// state, and lastError are session-only by design.
    /// Length-prefixed fields; [`Self::from_state`]
    /// re-validates everything, so a tampered file cannot
    /// smuggle in state dispatch would refuse.
    pub fn save_state(&self) -> String {
        let mut out = String::from("CRABBY-EXTENSION-API 3\n");
        let field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        field(&mut out, &self.ui_locale);
        field(&mut out, &self.alarms.len().to_string());
        for ((extension_id, _), alarm) in &self.alarms {
            field(&mut out, extension_id);
            field(&mut out, &alarm.name);
            field(&mut out, &alarm.scheduled_ms.to_string());
            field(
                &mut out,
                &alarm.period_ms.map(|p| p.to_string()).unwrap_or_default(),
            );
        }
        field(&mut out, &self.action.len().to_string());
        for (extension_id, state) in &self.action {
            field(&mut out, extension_id);
            field(&mut out, &state.badge_text);
            field(
                &mut out,
                &state
                    .badge_color
                    .map(|c| format!("{},{},{},{}", c[0], c[1], c[2], c[3]))
                    .unwrap_or_default(),
            );
            field(&mut out, state.title.as_deref().unwrap_or_default());
            field(&mut out, state.popup.as_deref().unwrap_or_default());
            field(&mut out, if state.enabled { "1" } else { "0" });
        }
        field(&mut out, &self.menus.save_state());
        field(&mut out, &self.downloads.save_state());
        out
    }
}
fn req_str<'a>(map: &'a BTreeMap<String, StorageValue>, key: &str) -> Result<&'a str, String> {
    opt_str(map, key)?.ok_or_else(|| format!("{key} is required"))
}

fn parse_partition_filter(map: &BTreeMap<String, StorageValue>) -> Result<PartitionFilter, String> {
    match map.get("partitionKey") {
        None | Some(StorageValue::Null) => Ok(PartitionFilter::Any),
        Some(value) => {
            let key = as_obj(value, "partitionKey")?;
            check_keys(
                key,
                &["topLevelSite", "hasCrossSiteAncestor"],
                "partitionKey",
            )?;
            let top = opt_str(key, "topLevelSite")?.map(str::to_string);
            let ancestor = opt_bool(key, "hasCrossSiteAncestor")?;
            if top.is_none() && ancestor.is_none() {
                Ok(PartitionFilter::Unpartitioned)
    pub fn from_state(state: &str) -> Result<ExtensionApiHost, String> {
        if state.len() > MAX_API_STATE_BYTES {
            return Err(format!(
                "extension API state exceeds {MAX_API_STATE_BYTES} bytes"
            ));
        }
        let mut reader = StateReader { rest: state };
        let header = reader.line()?;
        if !matches!(
            header,
            "CRABBY-EXTENSION-API 1" | "CRABBY-EXTENSION-API 2" | "CRABBY-EXTENSION-API 3"
        ) {
            return Err(format!("unknown extension API state header \"{header}\""));
        }
        let version2 = header != "CRABBY-EXTENSION-API 1";
        let version3 = header == "CRABBY-EXTENSION-API 3";
        let ui_locale = reader.field()?;
        if ui_locale.is_empty() || ui_locale.len() > 64 {
            return Err("invalid UI locale in extension API state".into());
        }
        let mut host = ExtensionApiHost::new(&ui_locale);
        let alarm_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid alarm count in extension API state".to_string())?;
        if alarm_count > MAX_ALARMS_PER_EXTENSION * 256 {
            return Err("alarm count past cap in extension API state".into());
        }
        for _ in 0..alarm_count {
            let extension_id = reader.field()?;
            if !is_valid_extension_id(&extension_id) {
                return Err(format!(
                    "invalid extension ID \"{extension_id}\" in extension API state"
                ));
            }
            let name = reader.field()?;
            if name.len() > 256 {
                return Err("alarm name past cap in extension API state".into());
            }
            let scheduled_ms: u64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid alarm time in extension API state".to_string())?;
            let period_raw = reader.field()?;
            let period_ms = if period_raw.is_empty() {
                None
            } else {
                let period: u64 = period_raw
                    .parse()
                    .map_err(|_| "invalid alarm period in extension API state".to_string())?;
                if period < MIN_ALARM_PERIOD_MS {
                    return Err("alarm period below floor in extension API state".into());
                }
                Some(period)
            };
            if host.alarm_count(&extension_id) >= MAX_ALARMS_PER_EXTENSION {
                return Err("too many alarms for one extension in state".into());
            }
            if host
                .alarms
                .insert(
                    (extension_id, name.clone()),
                    Alarm {
                        name,
                        scheduled_ms,
                        period_ms,
                    },
                )
                .is_some()
            {
                return Err("duplicate alarm in extension API state".into());
            }
        }
        let action_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid action count in extension API state".to_string())?;
        if action_count > 256 {
            return Err("action count past cap in extension API state".into());
        }
        for _ in 0..action_count {
            let extension_id = reader.field()?;
            if !is_valid_extension_id(&extension_id) {
                return Err(format!(
                    "invalid extension ID \"{extension_id}\" in extension API state"
                ));
            }
            let badge_text = reader.field()?;
            if badge_text.chars().count() > MAX_BADGE_TEXT_CHARS {
                return Err("badge text past cap in extension API state".into());
            }
            let color_raw = reader.field()?;
            let badge_color = if color_raw.is_empty() {
                None
            } else {
                Ok(PartitionFilter::Key {
                    top_level_site: top,
                    has_cross_site_ancestor: ancestor,
                })
            }
        }
        if version2 {
            let menus_state = reader.field()?;
            host.menus = ExtensionMenus::from_state(&menus_state)?;
        }
        if version3 {
            let downloads_state = reader.field()?;
            host.downloads = ExtensionDownloads::from_state(&downloads_state)?;
        }
        if !reader.rest.is_empty() {
            return Err("trailing data in extension API state".into());
        }
        Ok(host)
    }
}

fn cookie_value(cookie: &ExtCookie) -> StorageValue {
    let mut pairs = vec![
        ("name", s(&cookie.name)),
        ("value", s(&cookie.value)),
        ("domain", s(&cookie.domain)),
        ("hostOnly", StorageValue::Bool(cookie.host_only)),
        ("path", s(&cookie.path)),
        ("secure", StorageValue::Bool(cookie.secure)),
        ("httpOnly", StorageValue::Bool(cookie.http_only)),
        ("session", StorageValue::Bool(cookie.session)),
        ("storeId", s(&cookie.store_id)),
        ("sameSite", s(cookie.same_site.label())),
    ];
    if let Some(expiration) = cookie.expiration_date {
        pairs.push(("expirationDate", StorageValue::Num(expiration)));
    }
    if let Some(key) = &cookie.partition_key {
        pairs.push((
            "partitionKey",
            obj(vec![
                ("topLevelSite", s(&key.top_level_site)),
                (
                    "hasCrossSiteAncestor",
                    StorageValue::Bool(key.has_cross_site_ancestor),
                ),
            ]),
        ));
    }
    obj(pairs)
}

// ---------------------------------------------------------------- bookmarks dispatch

/// Chrome's `BookmarkTreeNode` shape: `parentId`/`index`
/// absent on the root, `url` absent on folders,
/// `dateGroupModified` only on folders whose contents have
/// changed, `unmodifiable: "managed"` only on policy nodes
/// (permanent folders carry no marker, as in Chrome),
/// `children` only on tree reads.
fn bookmark_node_value(node: &BookmarkNode) -> StorageValue {
    let mut pairs: Vec<(&str, StorageValue)> = vec![("id", s(&node.id))];
    if let Some(parent) = &node.parent_id {
        pairs.push(("parentId", s(parent)));
        pairs.push(("index", StorageValue::Num(node.index as f64)));
    }
    pairs.push(("title", s(&node.title)));
    if let Some(url) = &node.url {
        pairs.push(("url", s(url)));
    }
    pairs.push(("dateAdded", StorageValue::Num(node.date_added_ms as f64)));
    if let Some(modified) = node.date_group_modified_ms {
        pairs.push(("dateGroupModified", StorageValue::Num(modified as f64)));
    }
    if node.unmodifiable == Some(BookmarkUnmodifiable::Managed) {
        pairs.push(("unmodifiable", s("managed")));
    }
    if let Some(children) = &node.children {
        pairs.push((
            "children",
            arr(children.iter().map(bookmark_node_value).collect()),
        ));
    }
    obj(pairs)
}

impl ExtensionApiHost {
    /// The cookie store this host owns. The shell adopts its
    /// jars (`adopt_normal` / `take_jars`), registers tabs
    /// against stores, and ends incognito sessions through it.
    pub fn cookies(&self) -> &ExtensionCookies {
        &self.cookies
    }
    pub fn cookies_mut(&mut self) -> &mut ExtensionCookies {
        &mut self.cookies
    }

    /// Plan `cookies.onChanged` deliveries for change records
    /// the shell caused outside dispatch (expiry purge, web
    /// `Set-Cookie` adoption): gated per listener extension on
    /// the `cookies` permission, granted host access to the
    /// cookie's domain, and incognito allowance.
    pub fn cookie_change_events(
        &self,
        registry: &ExtensionRegistry,
        changes: &[CookieChange],
    ) -> Vec<ApiEventDelivery> {
        let mut events = Vec::new();
        for change in changes {
            let payload = obj(vec![
                ("removed", StorageValue::Bool(change.removed)),
                ("cookie", cookie_value(&change.cookie)),
                ("cause", s(change.cause.label())),
            ]);
            for listener in self
                .listeners
                .iter()
                .filter(|l| l.event == "cookies.onChanged")
            {
                let Some(ext) = registry.get(&listener.extension_id) else {
                    continue;
                };
                if !ext.enabled || !ext.has_permission("cookies") {
                    continue;
                }
                let caller = CookieCaller {
                    granted_host_patterns: &ext.granted_host_patterns,
                    incognito_allowed: ext.manifest.incognito.as_deref() != Some("not_allowed"),
                };
                if ExtensionCookies::change_visible(&caller, change) {
                    events.push(ApiEventDelivery {
                        extension_id: listener.extension_id.clone(),
                        context: listener.kind,
                        tab_id: listener.tab_id,
                        event: "cookies.onChanged".into(),
                        payload: payload.clone(),
                    });
                }
            }
        }
        events
    }

    /// Shell timer hook: purge expired cookies from both
    /// stores and plan the `expired` onChanged deliveries.
    pub fn purge_expired_cookies(
        &mut self,
        registry: &ExtensionRegistry,
        now_ms: u64,
    ) -> Vec<ApiEventDelivery> {
        let changes = self.cookies.purge_expired((now_ms / 1000) as i64);
        self.cookie_change_events(registry, &changes)
    }

    fn dispatch_cookies(
        &mut self,
        registry: &mut ExtensionRegistry,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("cookies.").unwrap_or_default();
        let now = (now_ms / 1000) as i64;
        let installed = registry
            .get(&ext.0)
            .ok_or_else(|| format!("no installed extension with ID {}", ext.0))?;
        let patterns = installed.granted_host_patterns.clone();
        let incognito_allowed = installed.manifest.incognito.as_deref() != Some("not_allowed");
        let caller = CookieCaller {
            granted_host_patterns: &patterns,
            incognito_allowed,
        };
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "getAllCookieStores" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let stores = self.cookies.get_all_cookie_stores(&caller);
                outcome.value = Some(arr(stores
                    .iter()
                    .map(|store| {
                        obj(vec![
                            ("id", s(&store.id)),
                            (
                                "tabIds",
                                arr(store
                                    .tab_ids
                                    .iter()
                                    .map(|id| StorageValue::Num(*id as f64))
                                    .collect()),
                            ),
                        ])
                    })
                    .collect()));
            }
            "get" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "cookies.get details")?;
                check_keys(
                    map,
                    &["url", "name", "storeId", "partitionKey"],
                    "cookies.get details",
                )?;
                let details = GetDetails {
                    url: req_str(map, "url")?.to_string(),
                    name: req_str(map, "name")?.to_string(),
                    store_id: opt_str(map, "storeId")?.map(str::to_string),
                    partition: parse_partition_filter(map)?,
                };
                outcome.value = Some(match self.cookies.get(&caller, &details, now)? {
                    Some(cookie) => cookie_value(&cookie),
                    None => StorageValue::Null,
                });
            }
            "getAll" => {
                arg_count(&call.args, 0, 1, &call.path)?;
                let empty = BTreeMap::new();
                let map = match call.args.first() {
                    None | Some(StorageValue::Null) => &empty,
                    Some(value) => as_obj(value, "cookies.getAll details")?,
                };
                check_keys(
                    map,
                    &[
                        "url",
                        "name",
                        "domain",
                        "path",
                        "secure",
                        "session",
                        "storeId",
                        "partitionKey",
                    ],
                    "cookies.getAll details",
                )?;
                let details = GetAllDetails {
                    url: opt_str(map, "url")?.map(str::to_string),
                    name: opt_str(map, "name")?.map(str::to_string),
                    domain: opt_str(map, "domain")?.map(str::to_string),
                    path: opt_str(map, "path")?.map(str::to_string),
                    secure: opt_bool(map, "secure")?,
                    session: opt_bool(map, "session")?,
                    store_id: opt_str(map, "storeId")?.map(str::to_string),
                    partition: parse_partition_filter(map)?,
                };
                let cookies = self.cookies.get_all(&caller, &details, now)?;
                outcome.value = Some(arr(cookies.iter().map(cookie_value).collect()));
            }
            "set" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "cookies.set details")?;
                check_keys(
                    map,
                    &[
                        "url",
                        "name",
                        "value",
                        "domain",
                        "path",
                        "secure",
                        "httpOnly",
                        "expirationDate",
                        "storeId",
                        "sameSite",
                        "partitionKey",
                    ],
                    "cookies.set details",
                )?;
                let partition_key = match map.get("partitionKey") {
                    None | Some(StorageValue::Null) => None,
                    Some(value) => {
                        let key = as_obj(value, "partitionKey")?;
                        check_keys(
                            key,
                            &["topLevelSite", "hasCrossSiteAncestor"],
                            "partitionKey",
                        )?;
                        match opt_str(key, "topLevelSite")? {
                            Some(top) => Some(Some(PartitionKeyInput {
                                top_level_site: top.to_string(),
                                has_cross_site_ancestor: opt_bool(key, "hasCrossSiteAncestor")?,
                            })),
                            None => {
                                if key.contains_key("hasCrossSiteAncestor") {
                                    return Err(
                                        "partitionKey.hasCrossSiteAncestor without topLevelSite cannot set a partitioned cookie"
                                            .into(),
                                    );
                                }
                                Some(None)
                            }
                        }
                    }
                };
                let details = SetDetails {
                    url: req_str(map, "url")?.to_string(),
                    name: opt_str(map, "name")?.map(str::to_string),
                    value: opt_str(map, "value")?.map(str::to_string),
                    domain: opt_str(map, "domain")?.map(str::to_string),
                    path: opt_str(map, "path")?.map(str::to_string),
                    secure: opt_bool(map, "secure")?.unwrap_or(false),
                    http_only: opt_bool(map, "httpOnly")?.unwrap_or(false),
                    expiration_date: match map.get("expirationDate") {
                        None | Some(StorageValue::Null) => None,
                        Some(value) => Some(as_num(value, "expirationDate")?),
                    },
                    store_id: opt_str(map, "storeId")?.map(str::to_string),
                    same_site: match opt_str(map, "sameSite")? {
                        Some(raw) => Some(ExtSameSite::parse(raw)?),
                        None => None,
                    },
                    partition_key,
                };
                let result = self.cookies.set(&caller, &details, now)?;
                outcome.value = Some(match &result.cookie {
                    Some(cookie) => cookie_value(cookie),
                    None => StorageValue::Null,
                });
                outcome.events = self.cookie_change_events(registry, &result.changes);
            }
            "remove" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "cookies.remove details")?;
                check_keys(
                    map,
                    &["url", "name", "storeId", "partitionKey"],
                    "cookies.remove details",
                )?;
                let details = RemoveDetails {
                    url: req_str(map, "url")?.to_string(),
                    name: req_str(map, "name")?.to_string(),
                    store_id: opt_str(map, "storeId")?.map(str::to_string),
                    partition: parse_partition_filter(map)?,
                };
                let result = self.cookies.remove(&caller, &details, now)?;
                outcome.value = Some(match &result.details {
                    Some((url, name, store_id)) => obj(vec![
                        ("url", s(url)),
                        ("name", s(name)),
                        ("storeId", s(store_id)),
                    ]),
                    None => StorageValue::Null,
                });
                outcome.events = self.cookie_change_events(registry, &result.changes);
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }
}

fn bookmark_event_payload(event: &BookmarkEvent) -> StorageValue {
    match event {
        BookmarkEvent::Created { node } => obj(vec![
            ("id", s(&node.id)),
            ("bookmark", bookmark_node_value(node)),
        ]),
        BookmarkEvent::Removed {
            id,
            parent_id,
            index,
            node,
        } => obj(vec![
            ("id", s(id)),
            (
                "removeInfo",
                obj(vec![
                    ("parentId", s(parent_id)),
                    ("index", StorageValue::Num(*index as f64)),
                    ("node", bookmark_node_value(node)),
                ]),
            ),
        ]),
        BookmarkEvent::Changed { id, title, url } => {
            let mut change: Vec<(&str, StorageValue)> = vec![("title", s(title))];
            if let Some(url) = url {
                change.push(("url", s(url)));
            }
            obj(vec![("id", s(id)), ("changeInfo", obj(change))])
        }
        BookmarkEvent::Moved {
            id,
            parent_id,
            index,
            old_parent_id,
            old_index,
        } => obj(vec![
            ("id", s(id)),
            (
                "moveInfo",
                obj(vec![
                    ("parentId", s(parent_id)),
                    ("index", StorageValue::Num(*index as f64)),
                    ("oldParentId", s(old_parent_id)),
                    ("oldIndex", StorageValue::Num(*old_index as f64)),
                ]),
            ),
        ]),
        BookmarkEvent::ChildrenReordered { id, child_ids } => obj(vec![
            ("id", s(id)),
            ("reorderInfo", obj(vec![("childIds", str_arr(child_ids))])),
        ]),
        BookmarkEvent::ImportBegan | BookmarkEvent::ImportEnded => obj(vec![]),
    }
}

fn bookmark_index(map: &BTreeMap<String, StorageValue>) -> Result<Option<usize>, String> {
    match map.get("index") {
        None => Ok(None),
        Some(value) => {
            let n = as_num(value, "index")?;
            if n < 0.0 || n.fract() != 0.0 || n > 1_000_000.0 {
                return Err("index must be a non-negative integer".into());
            }
            Ok(Some(n as usize))
        }
    }
}

fn bookmark_opt_str(
    map: &BTreeMap<String, StorageValue>,
    key: &str,
) -> Result<Option<String>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(value) => Ok(Some(as_str(value, key)?.to_string())),
    }
}

impl ExtensionApiHost {
    /// Deliveries for bookmark events: the tree is
    /// profile-global, so every registered listener for the
    /// event hears it (the caller included, as in Chrome).
    /// Registration was permission-gated; a listener whose
    /// extension has since been forgotten is already gone.
    fn bookmark_deliveries(&self, events: &[BookmarkEvent]) -> Vec<ApiEventDelivery> {
        let mut out = Vec::new();
        for event in events {
            let name = event.event_name();
            let payload = bookmark_event_payload(event);
            for listener in self.listeners.iter().filter(|l| l.event == name) {
                out.push(ApiEventDelivery {
                    extension_id: listener.extension_id.clone(),
                    context: listener.kind,
                    tab_id: listener.tab_id,
                    event: name.to_string(),
                    payload: payload.clone(),
                });
            }
        }
        out
    }

    fn dispatch_bookmarks(&mut self, call: &ApiCall, now_ms: u64) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("bookmarks.").unwrap_or_default();
        let args = &call.args;
        let mut outcome = ApiOutcome::ok(None);
        let mut events: Vec<BookmarkEvent> = Vec::new();
        match method {
            "get" => {
                arg_count(args, 1, 1, &call.path)?;
                let ids = match &args[0] {
                    StorageValue::Str(id) => vec![id.clone()],
                    StorageValue::Arr(_) => as_str_list(&args[0], "idOrIdList")?,
                    _ => return Err("idOrIdList must be a string or array of strings".into()),
                };
                if ids.len() > 1_000 {
                    return Err("bookmarks.get ID list past the 1000 cap".into());
                }
                let nodes = self.bookmarks.get(&ids)?;
                outcome.value = Some(arr(nodes.iter().map(bookmark_node_value).collect()));
            }
            "getChildren" => {
                arg_count(args, 1, 1, &call.path)?;
                let nodes = self.bookmarks.get_children(as_str(&args[0], "id")?)?;
                outcome.value = Some(arr(nodes.iter().map(bookmark_node_value).collect()));
            }
            "getRecent" => {
                arg_count(args, 1, 1, &call.path)?;
                let n = as_num(&args[0], "numberOfItems")?;
                if n < 0.0 || n.fract() != 0.0 || n > 1_000_000.0 {
                    return Err("numberOfItems must be a non-negative integer".into());
                }
                let nodes = self.bookmarks.get_recent(n as usize)?;
                outcome.value = Some(arr(nodes.iter().map(bookmark_node_value).collect()));
            }
            "getTree" => {
                arg_count(args, 0, 0, &call.path)?;
                let nodes = self.bookmarks.get_tree();
                outcome.value = Some(arr(nodes.iter().map(bookmark_node_value).collect()));
            }
            "getSubTree" => {
                arg_count(args, 1, 1, &call.path)?;
                let nodes = self.bookmarks.get_sub_tree(as_str(&args[0], "id")?)?;
                outcome.value = Some(arr(nodes.iter().map(bookmark_node_value).collect()));
            }
            "search" => {
                arg_count(args, 1, 1, &call.path)?;
                let query = match &args[0] {
                    StorageValue::Str(text) => BookmarkSearch::Text(text.clone()),
                    StorageValue::Obj(map) => {
                        check_keys(map, &["title", "url"], "search query")?;
                        BookmarkSearch::Query {
                            title: bookmark_opt_str(map, "title")?,
                            url: bookmark_opt_str(map, "url")?,
                        }
                    }
                    _ => return Err("query must be a string or an object".into()),
                };
                let nodes = self.bookmarks.search(&query)?;
                outcome.value = Some(arr(nodes.iter().map(bookmark_node_value).collect()));
            }
            "create" => {
                arg_count(args, 1, 1, &call.path)?;
                let map = as_obj(&args[0], "create properties")?;
                check_keys(
                    map,
                    &["parentId", "index", "title", "url"],
                    "create properties",
                )?;
                let (node, fired) = self.bookmarks.create(
                    &BookmarkCreate {
                        parent_id: bookmark_opt_str(map, "parentId")?,
                        index: bookmark_index(map)?,
                        title: bookmark_opt_str(map, "title")?,
                        url: bookmark_opt_str(map, "url")?,
                    },
                    now_ms,
                )?;
                outcome.value = Some(bookmark_node_value(&node));
                events = fired;
            }
            "move" => {
                arg_count(args, 2, 2, &call.path)?;
                let id = as_str(&args[0], "id")?.to_string();
                let map = as_obj(&args[1], "destination")?;
                check_keys(map, &["parentId", "index"], "destination")?;
                let (node, fired) = self.bookmarks.move_node(
                    &id,
                    &BookmarkDestination {
                        parent_id: bookmark_opt_str(map, "parentId")?,
                        index: bookmark_index(map)?,
                    },
                    now_ms,
                )?;
                outcome.value = Some(bookmark_node_value(&node));
                events = fired;
            }
            "update" => {
                arg_count(args, 2, 2, &call.path)?;
                let id = as_str(&args[0], "id")?.to_string();
                let map = as_obj(&args[1], "changes")?;
                check_keys(map, &["title", "url"], "changes")?;
                let (node, fired) = self.bookmarks.update(
                    &id,
                    &BookmarkUpdate {
                        title: bookmark_opt_str(map, "title")?,
                        url: bookmark_opt_str(map, "url")?,
                    },
                    now_ms,
                )?;
                outcome.value = Some(bookmark_node_value(&node));
                events = fired;
            }
            "remove" => {
                arg_count(args, 1, 1, &call.path)?;
                events = self.bookmarks.remove(as_str(&args[0], "id")?, now_ms)?;
            }
            "removeTree" => {
                arg_count(args, 1, 1, &call.path)?;
                events = self
                    .bookmarks
                    .remove_tree(as_str(&args[0], "id")?, now_ms)?;
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        outcome.events = self.bookmark_deliveries(&events);
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- history dispatch

fn history_item_value(item: &HistoryItem) -> StorageValue {
    let mut pairs = vec![
        ("id", s(&item.id)),
        ("url", s(&item.url)),
        ("title", s(&item.title)),
        ("visitCount", StorageValue::Num(item.visit_count as f64)),
        ("typedCount", StorageValue::Num(item.typed_count as f64)),
    ];
    if let Some(last) = item.last_visit_time_ms {
        pairs.push(("lastVisitTime", StorageValue::Num(last as f64)));
    }
    obj(pairs)
}

fn visit_item_value(visit: &VisitItem) -> StorageValue {
    let mut pairs = vec![
        ("id", s(&visit.id)),
        ("visitId", s(&visit.visit_id)),
        ("referringVisitId", s(&visit.referring_visit_id)),
        ("transition", s(visit.transition.label())),
        ("isLocal", StorageValue::Bool(visit.is_local)),
    ];
    if let Some(time) = visit.visit_time_ms {
        pairs.push(("visitTime", StorageValue::Num(time as f64)));
    }
    obj(pairs)
}

fn history_removed_value(removed: &HistoryRemoved) -> StorageValue {
    // Chrome shapes deleteAll as {allHistory: true} with no
    // urls member; a partial removal names the URLs.
    if removed.all_history {
        obj(vec![("allHistory", StorageValue::Bool(true))])
    } else {
        obj(vec![
            ("allHistory", StorageValue::Bool(false)),
            ("urls", str_arr(&removed.urls)),
        ])
    }
}

/// An epoch-ms argument: finite, non-negative, inside the
/// accepted visit-time range. Fractional milliseconds are
/// truncated, as Chrome's double times resolve to whole ms.
fn time_ms_arg(value: &StorageValue, what: &str) -> Result<u64, String> {
    let n = as_num(value, what)?;
    if n < 0.0 || n > 253_402_300_799_999.0 {
        return Err(format!("{what} is outside the accepted time range"));
    }
    Ok(n as u64)
}

fn opt_time_ms(map: &BTreeMap<String, StorageValue>, key: &str) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(StorageValue::Null) => Ok(None),
        Some(value) => Ok(Some(time_ms_arg(value, key)?)),
    }
}

impl ExtensionApiHost {
    /// The history store this host owns. The shell adopts it
    /// (seed from the library history, record live
    /// navigations, persist it beside the profile); that
    /// adoption is not wired yet.
    pub fn history(&self) -> &ExtensionHistory {
        &self.history
    }
    pub fn history_mut(&mut self) -> &mut ExtensionHistory {
        &mut self.history
    }

    /// Plan `history.onVisited` deliveries for one item,
    /// gated per listener extension on the `history`
    /// permission (a grant revoked after registration stops
    /// deliveries, as with cookies).
    pub fn history_visited_events(
        &self,
        registry: &ExtensionRegistry,
        item: &HistoryItem,
    ) -> Vec<ApiEventDelivery> {
        self.history_events(registry, "history.onVisited", history_item_value(item))
    }

    /// Plan `history.onVisitRemoved` deliveries for one
    /// removal record, gated the same way.
    pub fn history_removed_events(
        &self,
        registry: &ExtensionRegistry,
        removed: &HistoryRemoved,
    ) -> Vec<ApiEventDelivery> {
        self.history_events(
            registry,
            "history.onVisitRemoved",
            history_removed_value(removed),
        )
    }

    fn history_events(
        &self,
        registry: &ExtensionRegistry,
        event: &str,
        payload: StorageValue,
    ) -> Vec<ApiEventDelivery> {
        self.listeners
            .iter()
            .filter(|l| l.event == event)
            .filter(|l| {
                registry
                    .get(&l.extension_id)
                    .is_some_and(|ext| ext.enabled && ext.has_permission("history"))
            })
            .map(|l| ApiEventDelivery {
                extension_id: l.extension_id.clone(),
                context: l.kind,
                tab_id: l.tab_id,
                event: event.to_string(),
                payload: payload.clone(),
            })
            .collect()
    }

    /// Shell navigation hook: record one visit and plan the
    /// `onVisited` (and any cap-eviction `onVisitRemoved`)
    /// deliveries. Incognito visits record nothing and plan
    /// no deliveries.
    #[allow(clippy::too_many_arguments)]
    pub fn record_history_visit(
        &mut self,
        registry: &ExtensionRegistry,
        url: &str,
        title: &str,
        transition: TransitionType,
        referring_visit_id: Option<&str>,
        incognito: bool,
        now_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let Some(outcome) = self.history.record_visit(
            url,
            title,
            transition,
            referring_visit_id,
            incognito,
            now_ms,
        )?
        else {
            return Ok(Vec::new());
        };
        let mut events = self.history_visited_events(registry, &outcome.item);
        if let Some(evicted) = &outcome.evicted {
            events.extend(self.history_removed_events(registry, evicted));
        }
        Ok(events)
    }

    fn dispatch_history(
        &mut self,
        registry: &ExtensionRegistry,
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("history.").unwrap_or_default();
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "search" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "history.search query")?;
                check_keys(
                    map,
                    &["text", "startTime", "endTime", "maxResults"],
                    "history.search query",
                )?;
                let text = req_str(map, "text")?.to_string();
                // Chrome defaults: last 24 hours, 100 results.
                // An explicit endTime with no startTime gets
                // the 24-hour window ending there, so a past
                // window is searchable instead of inverted.
                let end = opt_time_ms(map, "endTime")?.unwrap_or(now_ms);
                let start = opt_time_ms(map, "startTime")?
                    .unwrap_or_else(|| end.saturating_sub(86_400_000));
                let max_results = match map.get("maxResults") {
                    None | Some(StorageValue::Null) => 100,
                    Some(value) => {
                        let n = as_num(value, "maxResults")?;
                        if n < 0.0 || n.fract() != 0.0 || n > usize::MAX as f64 {
                            return Err("maxResults must be a non-negative integer".into());
                        }
                        n as usize
                    }
                };
                let hits = self.history.search(&HistorySearchQuery {
                    text,
                    start_time_ms: start,
                    end_time_ms: end,
                    max_results,
                })?;
                outcome.value = Some(arr(hits.iter().map(history_item_value).collect()));
            }
            "getVisits" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "history.getVisits details")?;
                check_keys(map, &["url"], "history.getVisits details")?;
                let visits = self.history.get_visits(req_str(map, "url")?)?;
                outcome.value = Some(arr(visits.iter().map(visit_item_value).collect()));
            }
            "addUrl" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "history.addUrl details")?;
                check_keys(map, &["url"], "history.addUrl details")?;
                let url = req_str(map, "url")?.to_string();
                let recorded = self.history.add_url(&url, now_ms)?;
                outcome.events = self.history_visited_events(registry, &recorded.item);
                if let Some(evicted) = &recorded.evicted {
                    outcome
                        .events
                        .extend(self.history_removed_events(registry, evicted));
                }
            }
            "deleteUrl" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "history.deleteUrl details")?;
                check_keys(map, &["url"], "history.deleteUrl details")?;
                if let Some(removed) = self.history.delete_url(req_str(map, "url")?)? {
                    outcome.events = self.history_removed_events(registry, &removed);
                }
            }
            "deleteRange" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let map = as_obj(&call.args[0], "history.deleteRange range")?;
                check_keys(map, &["startTime", "endTime"], "history.deleteRange range")?;
                let start = opt_time_ms(map, "startTime")?
                    .ok_or_else(|| "startTime is required".to_string())?;
                let end = opt_time_ms(map, "endTime")?
                    .ok_or_else(|| "endTime is required".to_string())?;
                let deleted = self.history.delete_range(start, end)?;
                if let Some(removed) = &deleted.removed {
                    outcome.events = self.history_removed_events(registry, removed);
                }
            }
            "deleteAll" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let removed = self.history.delete_all();
                outcome.events = self.history_removed_events(registry, &removed);
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- notifications dispatch

fn notification_options(
    map: &BTreeMap<String, StorageValue>,
) -> Result<NotificationOptions, String> {
    check_keys(
        map,
        &[
            "type",
            "iconUrl",
            "appIconMaskUrl",
            "title",
            "message",
            "contextMessage",
            "priority",
            "eventTime",
            "buttons",
            "imageUrl",
            "items",
            "progress",
            "requireInteraction",
            "silent",
        ],
        "notification options",
    )?;
    let template = match opt_str(map, "type")? {
        None => None,
        Some(label) => Some(
            NotificationTemplate::parse(label)
                .ok_or_else(|| format!("type \"{label}\" is not a notification template type"))?,
        ),
    };
    let priority = match map.get("priority") {
        None | Some(StorageValue::Null) => None,
        Some(value) => {
            let n = as_num(value, "priority")?;
            if n.fract() != 0.0 || !(-2.0..=2.0).contains(&n) {
                return Err("priority must be an integer between -2 and 2".into());
            }
            Some(n as i8)
        }
    };
    let progress = match map.get("progress") {
        None | Some(StorageValue::Null) => None,
        Some(value) => {
            let n = as_num(value, "progress")?;
            if n.fract() != 0.0 || !(0.0..=100.0).contains(&n) {
                return Err("progress must be an integer between 0 and 100".into());
            }
            Some(n as u8)
        }
    };
    let buttons = match map.get("buttons") {
        None | Some(StorageValue::Null) => None,
        Some(StorageValue::Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                let button = as_obj(item, "button")?;
                check_keys(button, &["title", "iconUrl"], "button")?;
                out.push(NotificationButton {
                    title: req_str(button, "title")?.to_string(),
                    icon_url: opt_str(button, "iconUrl")?.map(str::to_string),
                });
            }
            Some(out)
        }
        Some(_) => return Err("buttons must be an array".into()),
    };
    let items = match map.get("items") {
        None | Some(StorageValue::Null) => None,
        Some(StorageValue::Arr(entries)) => {
            let mut out = Vec::new();
            for entry in entries {
                let item = as_obj(entry, "item")?;
                check_keys(item, &["title", "message"], "item")?;
                out.push(NotificationItem {
                    title: req_str(item, "title")?.to_string(),
                    message: req_str(item, "message")?.to_string(),
                });
            }
            Some(out)
        }
        Some(_) => return Err("items must be an array".into()),
    };
    Ok(NotificationOptions {
        template,
        icon_url: opt_str(map, "iconUrl")?.map(str::to_string),
        app_icon_mask_url: opt_str(map, "appIconMaskUrl")?.map(str::to_string),
        title: opt_str(map, "title")?.map(str::to_string),
        message: opt_str(map, "message")?.map(str::to_string),
        context_message: opt_str(map, "contextMessage")?.map(str::to_string),
        priority,
        event_time_ms: opt_time_ms(map, "eventTime")?,
        buttons,
        image_url: opt_str(map, "imageUrl")?.map(str::to_string),
        items,
        progress,
        require_interaction: opt_bool(map, "requireInteraction")?,
        silent: opt_bool(map, "silent")?,
    })
}

/// Chrome's `getAll` value for one notification: the options
/// object keyed by ID in the enclosing map.
fn notification_value(n: &ExtNotification) -> StorageValue {
    let mut pairs: Vec<(&str, StorageValue)> = vec![
        ("type", s(n.template.label())),
        ("iconUrl", s(&n.icon_url)),
        ("title", s(&n.title)),
        ("message", s(&n.message)),
        ("priority", StorageValue::Num(f64::from(n.priority))),
        (
            "requireInteraction",
            StorageValue::Bool(n.require_interaction),
        ),
        ("silent", StorageValue::Bool(n.silent)),
    ];
    if let Some(mask) = &n.app_icon_mask_url {
        pairs.push(("appIconMaskUrl", s(mask)));
    }
    if let Some(context) = &n.context_message {
        pairs.push(("contextMessage", s(context)));
    }
    if let Some(event_time) = n.event_time_ms {
        pairs.push(("eventTime", StorageValue::Num(event_time as f64)));
    }
    if !n.buttons.is_empty() {
        pairs.push((
            "buttons",
            arr(n
                .buttons
                .iter()
                .map(|button| {
                    let mut button_pairs = vec![("title", s(&button.title))];
                    if let Some(icon) = &button.icon_url {
                        button_pairs.push(("iconUrl", s(icon)));
                    }
                    obj(button_pairs)
                })
                .collect()),
        ));
    }
    if let Some(image) = &n.image_url {
        pairs.push(("imageUrl", s(image)));
    }
    if !n.items.is_empty() {
        pairs.push((
            "items",
            arr(n
                .items
                .iter()
                .map(|item| {
                    obj(vec![
                        ("title", s(&item.title)),
                        ("message", s(&item.message)),
                    ])
                })
                .collect()),
        ));
    }
    if let Some(progress) = n.progress {
        pairs.push(("progress", StorageValue::Num(f64::from(progress))));
// ---------------------------------------------------------------- webNavigation dispatch

/// Parse one Chrome `events.UrlFilter` object. Unknown keys,
/// wrong types, and invalid patterns refuse by name.
fn nav_url_filter(map: &BTreeMap<String, StorageValue>) -> Result<NavUrlFilter, String> {
    check_keys(
        map,
        &[
            "hostContains",
            "hostEquals",
            "hostPrefix",
            "hostSuffix",
            "pathContains",
            "pathEquals",
            "pathPrefix",
            "pathSuffix",
            "queryContains",
            "queryEquals",
            "queryPrefix",
            "querySuffix",
            "urlContains",
            "urlEquals",
            "urlPrefix",
            "urlSuffix",
            "urlMatches",
            "originAndPathMatches",
            "schemes",
            "ports",
        ],
        "url filter",
    )?;
    let text = |key: &str| -> Result<Option<String>, String> {
        Ok(opt_str(map, key)?.map(str::to_string))
    };
    let schemes = match map.get("schemes") {
        None | Some(StorageValue::Null) => Vec::new(),
        Some(value) => as_str_list(value, "schemes")?,
    };
    let mut ports = Vec::new();
    match map.get("ports") {
        None | Some(StorageValue::Null) => {}
        Some(StorageValue::Arr(items)) => {
            for item in items {
                match item {
                    StorageValue::Arr(range) if range.len() == 2 => {
                        let min = int_value(&range[0], "ports")?;
                        let max = int_value(&range[1], "ports")?;
                        if !(0..=65_535).contains(&min) || !(0..=65_535).contains(&max) {
                            return Err("ports entries must be between 0 and 65535".into());
                        }
                        ports.push((min as u16, max as u16));
                    }
                    StorageValue::Num(_) => {
                        let port = int_value(item, "ports")?;
                        if !(0..=65_535).contains(&port) {
                            return Err("ports entries must be between 0 and 65535".into());
                        }
                        ports.push((port as u16, port as u16));
                    }
                    _ => {
                        return Err("ports entries must be numbers or [min, max] ranges".into());
                    }
                }
            }
        }
        Some(_) => return Err("ports must be an array".into()),
    }
    let filter = NavUrlFilter {
        host_contains: text("hostContains")?,
        host_equals: text("hostEquals")?,
        host_prefix: text("hostPrefix")?,
        host_suffix: text("hostSuffix")?,
        path_contains: text("pathContains")?,
        path_equals: text("pathEquals")?,
        path_prefix: text("pathPrefix")?,
        path_suffix: text("pathSuffix")?,
        query_contains: text("queryContains")?,
        query_equals: text("queryEquals")?,
        query_prefix: text("queryPrefix")?,
        query_suffix: text("querySuffix")?,
        url_contains: text("urlContains")?,
        url_equals: text("urlEquals")?,
        url_prefix: text("urlPrefix")?,
        url_suffix: text("urlSuffix")?,
        url_matches: text("urlMatches")?,
        origin_and_path_matches: text("originAndPathMatches")?,
        schemes,
        ports,
    };
    filter.validate()?;
    Ok(filter)
}

/// Chrome's `FrameInfo` value.
fn nav_frame_value(frame: &NavFrame) -> StorageValue {
    let mut pairs: Vec<(&str, StorageValue)> = vec![
        ("frameId", StorageValue::Num(frame.frame_id as f64)),
        (
            "parentFrameId",
            StorageValue::Num(frame.parent_frame_id as f64),
        ),
        ("url", s(&frame.url)),
        ("documentId", s(&frame.document_id)),
        ("documentLifecycle", s(frame.document_lifecycle())),
        ("frameType", s(frame.frame_type())),
        ("errorOccurred", StorageValue::Bool(frame.error_occurred)),
    ];
    if let Some(parent) = &frame.parent_document_id {
        pairs.push(("parentDocumentId", s(parent)));
    }
    obj(pairs)
}

fn notification_event_payload(event: &NotificationEvent) -> StorageValue {
    match event {
        NotificationEvent::Closed { id, by_user } => obj(vec![
            ("notificationId", s(id)),
            ("byUser", StorageValue::Bool(*by_user)),
        ]),
        NotificationEvent::Clicked { id } => obj(vec![("notificationId", s(id))]),
        NotificationEvent::ButtonClicked { id, button_index } => obj(vec![
            ("notificationId", s(id)),
            ("buttonIndex", StorageValue::Num(*button_index as f64)),
        ]),
        NotificationEvent::PermissionLevelChanged { level } => {
            obj(vec![("level", s(level.label()))])
        }
        NotificationEvent::ShowSettings => obj(vec![]),
fn nav_event_payload(event: &NavEvent) -> StorageValue {
    fn base(
        tab_id: i64,
        url: &str,
        process_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        time_ms: u64,
    ) -> Vec<(&'static str, StorageValue)> {
        vec![
            ("tabId", StorageValue::Num(tab_id as f64)),
            ("url", s(url)),
            ("processId", StorageValue::Num(process_id as f64)),
            ("frameId", StorageValue::Num(frame_id as f64)),
            ("parentFrameId", StorageValue::Num(parent_frame_id as f64)),
            ("timeStamp", StorageValue::Num(time_ms as f64)),
        ]
    }
    fn transition(
        pairs: &mut Vec<(&'static str, StorageValue)>,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
    ) {
        pairs.push(("transitionType", s(transition_type.label())));
        pairs.push((
            "transitionQualifiers",
            arr(qualifiers.iter().map(|q| s(q.label())).collect()),
        ));
    }
    match event {
        NavEvent::BeforeNavigate {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            document_id,
            parent_document_id,
            ..
        } => {
            let mut pairs = base(
                *tab_id,
                url,
                *process_id,
                *frame_id,
                *parent_frame_id,
                *time_ms,
            );
            pairs.push(("documentId", s(document_id)));
            if let Some(parent) = parent_document_id {
                pairs.push(("parentDocumentId", s(parent)));
            }
            pairs.push(("documentLifecycle", s("active")));
            pairs.push((
                "frameType",
                s(if *parent_frame_id == -1 {
                    "outermost_frame"
                } else {
                    "sub_frame"
                }),
            ));
            obj(pairs)
        }
        NavEvent::Committed {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            transition_type,
            transition_qualifiers,
            document_id,
            parent_document_id,
            ..
        } => {
            let mut pairs = base(
                *tab_id,
                url,
                *process_id,
                *frame_id,
                *parent_frame_id,
                *time_ms,
            );
            transition(&mut pairs, *transition_type, transition_qualifiers);
            pairs.push(("documentId", s(document_id)));
            if let Some(parent) = parent_document_id {
                pairs.push(("parentDocumentId", s(parent)));
            }
            pairs.push(("documentLifecycle", s("active")));
            pairs.push((
                "frameType",
                s(if *parent_frame_id == -1 {
                    "outermost_frame"
                } else {
                    "sub_frame"
                }),
            ));
            obj(pairs)
        }
        NavEvent::DomContentLoaded {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            ..
        }
        | NavEvent::Completed {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            ..
        } => obj(base(
            *tab_id,
            url,
            *process_id,
            *frame_id,
            *parent_frame_id,
            *time_ms,
        )),
        NavEvent::ErrorOccurred {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            error,
            ..
        } => {
            let mut pairs = base(
                *tab_id,
                url,
                *process_id,
                *frame_id,
                *parent_frame_id,
                *time_ms,
            );
            pairs.push(("error", s(error)));
            obj(pairs)
        }
        NavEvent::HistoryStateUpdated {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            transition_type,
            transition_qualifiers,
            ..
        }
        | NavEvent::ReferenceFragmentUpdated {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            transition_type,
            transition_qualifiers,
            ..
        } => {
            let mut pairs = base(
                *tab_id,
                url,
                *process_id,
                *frame_id,
                *parent_frame_id,
                *time_ms,
            );
            transition(&mut pairs, *transition_type, transition_qualifiers);
            obj(pairs)
        }
        NavEvent::CreatedNavigationTarget {
            source_tab_id,
            source_frame_id,
            source_process_id,
            url,
            tab_id,
            time_ms,
            ..
        } => obj(vec![
            ("sourceTabId", StorageValue::Num(*source_tab_id as f64)),
            (
                "sourceProcessId",
                StorageValue::Num(*source_process_id as f64),
            ),
            ("sourceFrameId", StorageValue::Num(*source_frame_id as f64)),
            ("url", s(url)),
            ("tabId", StorageValue::Num(*tab_id as f64)),
            ("timeStamp", StorageValue::Num(*time_ms as f64)),
        ]),
        NavEvent::TabReplaced {
            replaced_tab_id,
            tab_id,
            time_ms,
            ..
        } => obj(vec![
            ("replacedTabId", StorageValue::Num(*replaced_tab_id as f64)),
            ("tabId", StorageValue::Num(*tab_id as f64)),
            ("timeStamp", StorageValue::Num(*time_ms as f64)),
        ]),
    }
}

impl ExtensionApiHost {
    /// The notification store this host owns; the shell
    /// renders it in the OS notification center and feeds
    /// clicks/closes/permission decisions back through the
    /// `notification_*` methods below. That adoption is not
    /// wired yet.
    pub fn notifications(&self) -> &ExtensionNotifications {
        &self.notifications
    }
    pub fn notifications_mut(&mut self) -> &mut ExtensionNotifications {
        &mut self.notifications
    }

    /// Deliveries for notification events: the owning
    /// extension's listeners only, gated on the
    /// `notifications` permission still being granted.
    fn notification_deliveries(
        &self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        events: &[NotificationEvent],
    ) -> Vec<ApiEventDelivery> {
        let permitted = registry
            .get(extension_id)
            .is_some_and(|ext| ext.enabled && ext.has_permission("notifications"));
        if !permitted {
            return Vec::new();
        }
        let mut out = Vec::new();
        for event in events {
            out.extend(self.deliveries(
                extension_id,
                event.event_name(),
                notification_event_payload(event),
            ));
    /// The frame-tree store this host owns; the shell feeds
    /// real navigations through the `web_navigation_*`
    /// methods below. That adoption is not wired yet.
    pub fn web_navigation(&self) -> &ExtensionWebNavigation {
        &self.web_navigation
    }
    pub fn web_navigation_mut(&mut self) -> &mut ExtensionWebNavigation {
        &mut self.web_navigation
    }

    /// Deliveries for webNavigation events: every listener
    /// extension still holding the `webNavigation`
    /// permission, incognito events only to extensions with
    /// incognito access, and each listener's URL filters
    /// applied to the event URL.
    fn web_navigation_deliveries(
        &self,
        registry: &ExtensionRegistry,
        events: &[NavEvent],
    ) -> Vec<ApiEventDelivery> {
        let mut out = Vec::new();
        for event in events {
            for listener in self
                .listeners
                .iter()
                .filter(|l| l.event == event.event_name())
            {
                let permitted = registry.get(&listener.extension_id).is_some_and(|ext| {
                    ext.enabled
                        && ext.has_permission("webNavigation")
                        && (!event.incognito()
                            || ext.manifest.incognito.as_deref() != Some("not_allowed"))
                });
                if !permitted {
                    continue;
                }
                if !nav_filters_match(listener.url_filters.as_deref(), event.filter_url()) {
                    continue;
                }
                out.push(ApiEventDelivery {
                    extension_id: listener.extension_id.clone(),
                    context: listener.kind,
                    tab_id: listener.tab_id,
                    event: event.event_name().to_string(),
                    payload: nav_event_payload(event),
                });
            }
        }
        out
    }

    /// Shell feed: user clicked the notification body.
    pub fn notification_clicked(
        &self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        id: &str,
    ) -> Vec<ApiEventDelivery> {
        match self.notifications.click(extension_id, id) {
            Some(event) => self.notification_deliveries(registry, extension_id, &[event]),
            None => Vec::new(),
        }
    }

    /// Shell feed: user clicked a button; a button index
    /// the notification does not have refuses.
    pub fn notification_button_clicked(
        &self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        id: &str,
        button_index: usize,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        match self
            .notifications
            .button_click(extension_id, id, button_index)?
        {
            Some(event) => Ok(self.notification_deliveries(registry, extension_id, &[event])),
            None => Ok(Vec::new()),
        }
    }

    /// Shell feed: user closed the notification.
    pub fn notification_closed_by_user(
        &mut self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        id: &str,
    ) -> Vec<ApiEventDelivery> {
        match self.notifications.close(extension_id, id, true) {
            Some(event) => self.notification_deliveries(registry, extension_id, &[event]),
            None => Vec::new(),
        }
    }

    /// Shell feed: user asked for notification settings
    /// from the notification center.
    pub fn notification_show_settings(
        &self,
        registry: &ExtensionRegistry,
        extension_id: &str,
    ) -> Vec<ApiEventDelivery> {
        self.notification_deliveries(registry, extension_id, &[NotificationEvent::ShowSettings])
    }

    /// Shell decision: set the permission level, planning
    /// `onClosed` for cleared notifications and
    /// `onPermissionLevelChanged` for the owner.
    pub fn set_notification_permission_level(
        &mut self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        level: NotificationPermissionLevel,
    ) -> Vec<ApiEventDelivery> {
        let events = self.notifications.set_permission_level(extension_id, level);
        self.notification_deliveries(registry, extension_id, &events)
    }

    fn dispatch_notifications(
    /// Shell feed: navigation about to happen in a frame.
    pub fn web_navigation_before_navigate(
        &mut self,
        registry: &ExtensionRegistry,
        start: NavigationStart,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self.web_navigation.before_navigate(start)?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: navigation committed in a frame.
    #[allow(clippy::too_many_arguments)]
    pub fn web_navigation_committed(
        &mut self,
        registry: &ExtensionRegistry,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self.web_navigation.committed(
            tab_id,
            frame_id,
            url,
            transition_type,
            qualifiers,
            time_ms,
        )?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: DOMContentLoaded in a frame.
    pub fn web_navigation_dom_content_loaded(
        &mut self,
        registry: &ExtensionRegistry,
        tab_id: i64,
        frame_id: i64,
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self
            .web_navigation
            .dom_content_loaded(tab_id, frame_id, time_ms)?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: frame finished loading.
    pub fn web_navigation_completed(
        &mut self,
        registry: &ExtensionRegistry,
        tab_id: i64,
        frame_id: i64,
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self.web_navigation.completed(tab_id, frame_id, time_ms)?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: frame load failed with a named error.
    pub fn web_navigation_error_occurred(
        &mut self,
        registry: &ExtensionRegistry,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        error: &str,
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self
            .web_navigation
            .error_occurred(tab_id, frame_id, url, error, time_ms)?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: same-document history update in a frame.
    #[allow(clippy::too_many_arguments)]
    pub fn web_navigation_history_state_updated(
        &mut self,
        registry: &ExtensionRegistry,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self.web_navigation.history_state_updated(
            tab_id,
            frame_id,
            url,
            transition_type,
            qualifiers,
            time_ms,
        )?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: reference-fragment update in a frame.
    #[allow(clippy::too_many_arguments)]
    pub fn web_navigation_reference_fragment_updated(
        &mut self,
        registry: &ExtensionRegistry,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self.web_navigation.reference_fragment_updated(
            tab_id,
            frame_id,
            url,
            transition_type,
            qualifiers,
            time_ms,
        )?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: a frame created a navigation target.
    pub fn web_navigation_created_target(
        &self,
        registry: &ExtensionRegistry,
        source_tab_id: i64,
        source_frame_id: i64,
        url: &str,
        tab_id: i64,
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self.web_navigation.created_navigation_target(
            source_tab_id,
            source_frame_id,
            url,
            tab_id,
            time_ms,
        )?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: a tab was replaced; its frame tree moved.
    pub fn web_navigation_tab_replaced(
        &mut self,
        registry: &ExtensionRegistry,
        replaced_tab_id: i64,
        tab_id: i64,
        time_ms: u64,
    ) -> Result<Vec<ApiEventDelivery>, String> {
        let events = self
            .web_navigation
            .tab_replaced(replaced_tab_id, tab_id, time_ms)?;
        Ok(self.web_navigation_deliveries(registry, &events))
    }

    /// Shell feed: a tab closed; drop its frame tree.
    pub fn web_navigation_tab_closed(&mut self, tab_id: i64) -> usize {
        self.web_navigation.tab_closed(tab_id)
    }

    fn dispatch_web_navigation(
        &mut self,
        registry: &ExtensionRegistry,
        ext: &(String, u8, BTreeSet<String>),
        call: &ApiCall,
        now_ms: u64,
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("notifications.").unwrap_or_default();
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "create" => {
                // Chrome: create(options) or create(id, options).
                arg_count(&call.args, 1, 2, &call.path)?;
                let (id, options_arg) = if call.args.len() == 2 {
                    (
                        Some(as_str(&call.args[0], "notificationId")?.to_string()),
                        &call.args[1],
                    )
                } else {
                    (None, &call.args[0])
                };
                let options = notification_options(as_obj(options_arg, "notification options")?)?;
                let created = self
                    .notifications
                    .create(&ext.0, id.as_deref(), &options, now_ms)?;
                if created.replaced {
                    outcome.events = self.notification_deliveries(
                        registry,
                        &ext.0,
                        &[NotificationEvent::Closed {
                            id: created.id.clone(),
                            by_user: false,
                        }],
                    );
                }
                outcome.value = Some(s(&created.id));
            }
            "update" => {
                arg_count(&call.args, 2, 2, &call.path)?;
                let id = as_str(&call.args[0], "notificationId")?.to_string();
                let options = notification_options(as_obj(&call.args[1], "notification options")?)?;
                let updated = self.notifications.update(&ext.0, &id, &options, now_ms)?;
                outcome.value = Some(StorageValue::Bool(updated));
            }
            "clear" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let id = as_str(&call.args[0], "notificationId")?;
                let cleared = self.notifications.clear(&ext.0, id)?;
                outcome.value = Some(StorageValue::Bool(cleared));
            }
            "getAll" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                let map: BTreeMap<String, StorageValue> = self
                    .notifications
                    .get_all(&ext.0)
                    .into_iter()
                    .map(|n| (n.id.clone(), notification_value(n)))
                    .collect();
                outcome.value = Some(StorageValue::Obj(map));
            }
            "getPermissionLevel" => {
                arg_count(&call.args, 0, 0, &call.path)?;
                outcome.value = Some(s(self.notifications.permission_level(&ext.0).label()));
    ) -> Result<ApiOutcome, String> {
        let method = call.path.strip_prefix("webNavigation.").unwrap_or_default();
        let incognito_allowed = registry.get(&ext.0).is_some_and(|installed| {
            installed.manifest.incognito.as_deref() != Some("not_allowed")
        });
        let mut outcome = ApiOutcome::ok(None);
        match method {
            "getFrame" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let details = as_obj(&call.args[0], "getFrame details")?;
                check_keys(
                    details,
                    &["tabId", "frameId", "documentId"],
                    "getFrame details",
                )?;
                let tab_id =
                    opt_int(details, "tabId")?.ok_or_else(|| "tabId is required".to_string())?;
                // Chrome: frameId or documentId identifies the
                // frame; both together must agree.
                let frame = match (
                    opt_int(details, "frameId")?,
                    opt_str(details, "documentId")?,
                ) {
                    (Some(frame_id), document_id) => {
                        let frame =
                            self.web_navigation
                                .get_frame(tab_id, frame_id, incognito_allowed);
                        match (frame, document_id) {
                            (Some(frame), Some(wanted)) if frame.document_id != wanted => None,
                            (frame, _) => frame,
                        }
                    }
                    (None, Some(document_id)) => self
                        .web_navigation
                        .get_all_frames(tab_id, incognito_allowed)
                        .into_iter()
                        .find(|frame| frame.document_id == document_id),
                    (None, None) => {
                        return Err("getFrame needs a frameId or a documentId".into());
                    }
                };
                outcome.value = Some(match frame {
                    Some(frame) => nav_frame_value(&frame),
                    None => StorageValue::Null,
                });
            }
            "getAllFrames" => {
                arg_count(&call.args, 1, 1, &call.path)?;
                let details = as_obj(&call.args[0], "getAllFrames details")?;
                check_keys(details, &["tabId"], "getAllFrames details")?;
                let tab_id =
                    opt_int(details, "tabId")?.ok_or_else(|| "tabId is required".to_string())?;
                let frames = self
                    .web_navigation
                    .get_all_frames(tab_id, incognito_allowed);
                outcome.value = Some(arr(frames.iter().map(nav_frame_value).collect()));
            }
            _ => return Err(format!("no such API: {}", call.path)),
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------- persistence

impl ExtensionApiHost {
    /// Serialize alarms, global action state, menus/
    /// commands, the profile bookmark tree, and extension
    /// notifications. Listeners,
    /// ports, pending messages/requests, per-tab action
    /// state, and lastError are session-only by design.
    /// Length-prefixed fields; [`Self::from_state`]
    /// re-validates everything, so a tampered file cannot
    /// smuggle in state dispatch would refuse.
    pub fn save_state(&self) -> String {
        let mut out = String::from("CRABBY-EXTENSION-API 4\n");
        let field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        field(&mut out, &self.ui_locale);
        field(&mut out, &self.alarms.len().to_string());
        for ((extension_id, _), alarm) in &self.alarms {
            field(&mut out, extension_id);
            field(&mut out, &alarm.name);
            field(&mut out, &alarm.scheduled_ms.to_string());
            field(
                &mut out,
                &alarm.period_ms.map(|p| p.to_string()).unwrap_or_default(),
            );
        }
        field(&mut out, &self.action.len().to_string());
        for (extension_id, state) in &self.action {
            field(&mut out, extension_id);
            field(&mut out, &state.badge_text);
            field(
                &mut out,
                &state
                    .badge_color
                    .map(|c| format!("{},{},{},{}", c[0], c[1], c[2], c[3]))
                    .unwrap_or_default(),
            );
            field(&mut out, state.title.as_deref().unwrap_or_default());
            field(&mut out, state.popup.as_deref().unwrap_or_default());
            field(&mut out, if state.enabled { "1" } else { "0" });
        }
        field(&mut out, &self.menus.save_state());
        field(&mut out, &self.bookmarks.save_state());
        field(&mut out, &self.notifications.save_state());
        out
    }

    pub fn from_state(state: &str) -> Result<ExtensionApiHost, String> {
        if state.len() > MAX_API_STATE_BYTES {
            return Err(format!(
                "extension API state exceeds {MAX_API_STATE_BYTES} bytes"
            ));
        }
        let mut reader = StateReader { rest: state };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-API 1"
            && header != "CRABBY-EXTENSION-API 2"
            && header != "CRABBY-EXTENSION-API 3"
            && header != "CRABBY-EXTENSION-API 4"
        {
            return Err(format!("unknown extension API state header \"{header}\""));
        }
        // v1: alarms + action. v2: + menus/commands.
        // v3: + the profile bookmark tree.
        // v4: + extension notifications.
        let version = match header {
            "CRABBY-EXTENSION-API 1" => 1,
            "CRABBY-EXTENSION-API 2" => 2,
            "CRABBY-EXTENSION-API 3" => 3,
            _ => 4,
        };
        let ui_locale = reader.field()?;
        if ui_locale.is_empty() || ui_locale.len() > 64 {
            return Err("invalid UI locale in extension API state".into());
        }
        let mut host = ExtensionApiHost::new(&ui_locale);
        let alarm_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid alarm count in extension API state".to_string())?;
        if alarm_count > MAX_ALARMS_PER_EXTENSION * 256 {
            return Err("alarm count past cap in extension API state".into());
        }
        for _ in 0..alarm_count {
            let extension_id = reader.field()?;
            if !is_valid_extension_id(&extension_id) {
                return Err(format!(
                    "invalid extension ID \"{extension_id}\" in extension API state"
                ));
            }
            let name = reader.field()?;
            if name.len() > 256 {
                return Err("alarm name past cap in extension API state".into());
            }
            let scheduled_ms: u64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid alarm time in extension API state".to_string())?;
            let period_raw = reader.field()?;
            let period_ms = if period_raw.is_empty() {
                None
            } else {
                let period: u64 = period_raw
                    .parse()
                    .map_err(|_| "invalid alarm period in extension API state".to_string())?;
                if period < MIN_ALARM_PERIOD_MS {
                    return Err("alarm period below floor in extension API state".into());
                }
                Some(period)
            };
            if host.alarm_count(&extension_id) >= MAX_ALARMS_PER_EXTENSION {
                return Err("too many alarms for one extension in state".into());
            }
            if host
                .alarms
                .insert(
                    (extension_id, name.clone()),
                    Alarm {
                        name,
                        scheduled_ms,
                        period_ms,
                    },
                )
                .is_some()
            {
                return Err("duplicate alarm in extension API state".into());
            }
        }
        let action_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid action count in extension API state".to_string())?;
        if action_count > 256 {
            return Err("action count past cap in extension API state".into());
        }
        for _ in 0..action_count {
            let extension_id = reader.field()?;
            if !is_valid_extension_id(&extension_id) {
                return Err(format!(
                    "invalid extension ID \"{extension_id}\" in extension API state"
                ));
            }
            let badge_text = reader.field()?;
            if badge_text.chars().count() > MAX_BADGE_TEXT_CHARS {
                return Err("badge text past cap in extension API state".into());
            }
            let color_raw = reader.field()?;
            let badge_color = if color_raw.is_empty() {
                None
            } else {
                let parts: Vec<&str> = color_raw.split(',').collect();
                if parts.len() != 4 {
                    return Err("invalid badge color in extension API state".into());
                }
                let mut color = [0u8; 4];
                for (i, part) in parts.iter().enumerate() {
                    color[i] = part
                        .parse()
                        .map_err(|_| "invalid badge color in state".to_string())?;
                }
                Some(color)
            };
            let title_raw = reader.field()?;
            let popup_raw = reader.field()?;
            if !popup_raw.is_empty() {
                extension_url(&extension_id, &popup_raw)?;
            }
            let enabled = match reader.field()?.as_str() {
                "1" => true,
                "0" => false,
                _ => return Err("invalid enabled flag in extension API state".into()),
            };
            if host
                .action
                .insert(
                    extension_id,
                    ActionState {
                        badge_text,
                        badge_color,
                        title: if title_raw.is_empty() {
                            None
                        } else {
                            Some(title_raw)
                        },
                        popup: if popup_raw.is_empty() {
                            None
                        } else {
                            Some(popup_raw)
                        },
                        enabled,
                        tabs: BTreeMap::new(),
                    },
                )
                .is_some()
            {
                return Err("duplicate action state in extension API state".into());
            }
        }
        if version >= 2 {
            let menus_state = reader.field()?;
            host.menus = ExtensionMenus::from_state(&menus_state)?;
        }
        if version >= 3 {
            let bookmarks_state = reader.field()?;
            host.bookmarks = BookmarkTree::from_state(&bookmarks_state)?;
        }
        if version >= 4 {
            let notifications_state = reader.field()?;
            host.notifications = ExtensionNotifications::from_state(&notifications_state)?;
        }
        if !reader.rest.is_empty() {
            return Err("trailing data in extension API state".into());
        }
        Ok(host)
    }
}

struct StateReader<'a> {
    rest: &'a str,
}

impl<'a> StateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let (line, rest) = self
            .rest
            .split_once('\n')
            .ok_or_else(|| "truncated extension API state".to_string())?;
        self.rest = rest;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "invalid field length in extension API state".to_string())?;
        if len > self.rest.len() {
            return Err("truncated extension API state".into());
        }
        let (value, rest) = self.rest.split_at(len);
        let rest = rest
            .strip_prefix('\n')
            .ok_or_else(|| "malformed extension API state field".to_string())?;
        self.rest = rest;
        Ok(value.to_string())
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_package::{inspect_package, unpacked_extension_id};
    use crate::extension_registry::InstallConsent;
    use crate::gzip::crc32;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in entries {
            let crc = crc32(data);
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x21u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0x21u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn manifest_mv3(name: &str, permissions: &str) -> String {
        format!(
            r#"{{"manifest_version":3,"name":"{name}","version":"1.2",
            "description":"fixture",
            "permissions":[{permissions}],
            "host_permissions":["https://example.com/*"],
            "optional_permissions":["tabs","history"],
            "optional_host_permissions":["https://*.example.org/*"],
            "background":{{"service_worker":"bg.js"}},
            "action":{{"default_title":"Fixture","default_popup":"popup.html"}},
            "options_page":"options.html",
            "externally_connectable":{{"matches":["https://partner.example/*"]}},
            "content_scripts":[{{"matches":["https://example.com/*"],"js":["content.js"]}}],
            "declarative_net_request":{{"rule_resources":[
              {{"id":"ruleset_1","enabled":true,"path":"rules.json"}},
              {{"id":"ruleset_2","enabled":false,"path":"rules2.json"}}]}}}}"#
        )
    }

    fn manifest_mv2(name: &str) -> String {
        format!(
            r#"{{"manifest_version":2,"name":"{name}","version":"0.9",
            "permissions":["storage","alarms","https://example.com/*"],
            "background":{{"scripts":["bg.js"],"persistent":false}},
            "browser_action":{{"default_title":"Legacy"}}}}"#
        )
    }

    fn install(registry: &mut ExtensionRegistry, manifest_json: &str, path: &str) -> String {
        let zip = build_zip(&[
            ("manifest.json", manifest_json.as_bytes()),
            ("bg.js", b"// bg"),
            ("content.js", b"// content"),
            ("popup.html", b"<p>pop</p>"),
            ("options.html", b"<p>opt</p>"),
            ("rules.json", b"[]"),
            ("rules2.json", b"[]"),
        ]);
        let report = inspect_package(&zip);
        assert!(
            report.is_installable(),
            "fixture must install: {:?}",
            report.diagnostics
        );
        let id = unpacked_extension_id(path);
        registry
            .install(
                &report,
                Some(&id),
                &InstallConsent {
                    granted: true,
                    allow_unsigned: true,
                    ..InstallConsent::default()
                },
                1_000,
            )
            .expect("install");
        id
    }

    struct Fixture {
        registry: ExtensionRegistry,
        storage: ExtensionStorage,
        host: ExtensionApiHost,
        id: String,
        legacy: String,
        now: u64,
    }

    fn fixture() -> Fixture {
        let mut registry = ExtensionRegistry::new();
        let id = install(
            &mut registry,
            &manifest_mv3(
                "Fixture",
                r#""storage","alarms","declarativeNetRequest","declarativeNetRequestFeedback""#,
            ),
            "/ext/fixture",
        );
        let legacy = install(&mut registry, &manifest_mv2("Legacy"), "/ext/legacy");
        Fixture {
            registry,
            storage: ExtensionStorage::new(),
            host: ExtensionApiHost::new("en-US"),
            id,
            legacy,
            now: 10_000,
        }
    }

    impl Fixture {
        fn call(&mut self, caller: &ApiCaller, path: &str, args: Vec<StorageValue>) -> ApiOutcome {
            self.now += 1;
            let now = self.now;
            self.host.dispatch(
                &mut self.registry,
                &mut self.storage,
                caller,
                &ApiCall::new(path, args),
                now,
            )
        }
        fn bg(&self) -> ApiCaller {
            ApiCaller::background(&self.id)
        }
    }

    fn v(json: &str) -> StorageValue {
        StorageValue::from_json(json).expect("json")
    }

    #[test]
    fn catalog_is_unique_and_gating_is_deterministic() {
        let mut seen = BTreeSet::new();
        for desc in API_CATALOG {
            assert!(
                seen.insert((desc.namespace, desc.method)),
                "duplicate catalog entry {}.{}",
                desc.namespace,
                desc.method
            );
            assert!(desc.contexts != 0);
        }
        assert!(API_CATALOG.len() > 120);
        assert!(api_descriptor("storage.local.get").unwrap().implemented);
        assert!(api_descriptor("storage.session.onChanged").unwrap().event);
        assert!(api_descriptor("storage.bogus.get").is_none());
        assert!(api_descriptor("runtime.nope").is_none());

        let mut fx = fixture();
        let bg = fx.bg();
        // Unknown API, event-as-call, missing permission,
        // wrong MV, wrong context, owed namespace: each
        // refuses by name, in gating order.
        assert!(fx
            .call(&bg, "runtime.nope", vec![])
            .error
            .unwrap()
            .contains("no such API"));
        assert!(fx
            .call(&bg, "runtime.onMessage", vec![])
            .error
            .unwrap()
            .contains("register a listener"));
        assert!(fx
            .call(&bg, "history.search", vec![v(r#"{"text":"x"}"#)])
            .error
            .unwrap()
            .contains("requires the \"history\" permission"));
        assert!(fx
            .call(
                &bg,
                "browserAction.setBadgeText",
                vec![v(r#"{"text":"1"}"#)]
            )
            .error
            .unwrap()
            .contains("manifest version 3"));
        let content = ApiCaller::content_script(&fx.id, 7, 0, "https://example.com/");
        assert!(fx
            .call(
                &content,
                "alarms.create",
                vec![v(r#"{"delayInMinutes":1}"#)]
            )
            .error
            .unwrap()
            .contains("content script"));
        // Owed but permission-held: scripting is not granted
        // here, so permission refusal comes first; cookies
        // likewise. Grant history via request flow is covered
        // below; here an owed API with permission held:
        let owed = fx.call(&bg, "scripting.executeScript", vec![v("{}")]);
        assert!(owed.error.unwrap().contains("scripting"));
        // Disabled extension refuses everything.
        fx.registry.set_enabled(&fx.id, false).unwrap();
        assert!(fx
            .call(&bg, "runtime.id", vec![])
            .error
            .unwrap()
            .contains("disabled"));
        fx.registry.set_enabled(&fx.id, true).unwrap();
        // Unknown caller extension.
        let ghost = ApiCaller::background(&unpacked_extension_id("/ext/ghost"));
        assert!(fx
            .call(&ghost, "runtime.id", vec![])
            .error
            .unwrap()
            .contains("no installed extension"));
    }

    #[test]
    fn storage_dispatch_with_on_changed_and_session_access() {
        let mut fx = fixture();
        let bg = fx.bg();
        fx.host
            .register_listener(&fx.registry, &bg, "storage.onChanged")
            .unwrap();
        fx.host
            .register_listener(&fx.registry, &bg, "storage.local.onChanged")
            .unwrap();
        let out = fx.call(
            &bg,
            "storage.local.set",
            vec![v(r#"{"theme":"dark","count":2}"#)],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events.len(), 2, "global + area listener");
        assert_eq!(out.events[0].event, "storage.onChanged");
        let got = fx.call(
            &bg,
            "storage.local.get",
            vec![v(r#"{"theme":"light","missing":true}"#)],
        );
        assert_eq!(got.value, Some(v(r#"{"theme":"dark","missing":true}"#)));
        let keys = fx.call(&bg, "storage.local.getKeys", vec![]);
        assert_eq!(keys.value, Some(v(r#"["count","theme"]"#)));
        let bytes = fx.call(&bg, "storage.local.getBytesInUse", vec![v(r#""theme""#)]);
        assert!(matches!(bytes.value, Some(StorageValue::Num(n)) if n > 0.0));
        // No-change set fires nothing.
        let out = fx.call(&bg, "storage.local.set", vec![v(r#"{"theme":"dark"}"#)]);
        assert!(out.events.is_empty());
        // Content script: local works, session is trusted-only
        // until setAccessLevel opens it.
        let content = ApiCaller::content_script(&fx.id, 7, 0, "https://example.com/");
        assert!(fx.call(&content, "storage.local.get", vec![]).is_ok());
        assert!(fx
            .call(&content, "storage.session.set", vec![v(r#"{"a":1}"#)])
            .error
            .unwrap()
            .contains("trusted contexts"));
        assert!(fx
            .call(
                &bg,
                "storage.session.setAccessLevel",
                vec![v(r#"{"accessLevel":"TRUSTED_AND_UNTRUSTED_CONTEXTS"}"#)],
            )
            .is_ok());
        assert!(fx
            .call(&content, "storage.session.set", vec![v(r#"{"a":1}"#)])
            .is_ok());
        // Managed is read-only; setAccessLevel only on session.
        assert!(fx
            .call(&bg, "storage.managed.set", vec![v(r#"{"a":1}"#)])
            .error
            .unwrap()
            .contains("read-only"));
        assert!(fx
            .call(
                &bg,
                "storage.local.setAccessLevel",
                vec![v(r#"{"accessLevel":"TRUSTED_CONTEXTS"}"#)],
            )
            .error
            .unwrap()
            .contains("only on storage.session"));
        // Remove/clear report changes.
        let out = fx.call(&bg, "storage.local.remove", vec![v(r#""count""#)]);
        assert_eq!(out.events.len(), 2);
        let out = fx.call(&bg, "storage.local.clear", vec![]);
        assert_eq!(out.events.len(), 2);
        // Bad argument shapes refuse by name.
        assert!(fx
            .call(&bg, "storage.local.set", vec![v(r#"[1]"#)])
            .error
            .is_some());
        assert!(fx
            .call(&bg, "storage.local.get", vec![v("42")])
            .error
            .is_some());
    }

    #[test]
    fn runtime_identity_manifest_url_i18n_and_plans() {
        let mut fx = fixture();
        let bg = fx.bg();
        assert_eq!(
            fx.call(&bg, "runtime.id", vec![]).value,
            Some(s(&fx.id.clone()))
        );
        let manifest = fx.call(&bg, "runtime.getManifest", vec![]).value.unwrap();
        let text = manifest.to_canonical_json();
        assert!(text.contains(r#""name":"Fixture""#), "{text}");
        assert!(text.contains(r#""manifest_version":3"#));
        assert!(text.contains("declarativeNetRequest"));
        assert_eq!(
            fx.call(&bg, "runtime.getURL", vec![v(r#""popup.html""#)])
                .value,
            Some(s(&format!("chrome-extension://{}/popup.html", fx.id)))
        );
        assert!(fx
            .call(&bg, "runtime.getURL", vec![v(r#""../secret""#)])
            .error
            .is_some());
        assert_eq!(
            fx.call(&bg, "i18n.getMessage", vec![v(r#""@@extension_id""#)])
                .value,
            Some(s(&fx.id.clone()))
        );
        assert_eq!(
            fx.call(&bg, "i18n.getUILanguage", vec![]).value,
            Some(s("en-US"))
        );
        assert!(fx
            .call(&bg, "i18n.getMessage", vec![v(r#""hello""#)])
            .error
            .unwrap()
            .contains("locale catalog"));
        let out = fx.call(&bg, "runtime.openOptionsPage", vec![]);
        assert!(matches!(out.plan, Some(ApiPlan::OpenOptionsPage { .. })));
        let out = fx.call(&bg, "runtime.reload", vec![]);
        assert!(matches!(out.plan, Some(ApiPlan::ReloadExtension { .. })));
        let out = fx.call(&bg, "runtime.requestUpdateCheck", vec![]);
        assert!(matches!(out.plan, Some(ApiPlan::RequestUpdateCheck { .. })));
        let platform = fx
            .call(&bg, "runtime.getPlatformInfo", vec![])
            .value
            .unwrap();
        assert!(platform.to_canonical_json().contains("\"os\""));
    }

    #[test]
    fn messaging_ports_and_external_connectable() {
        let mut fx = fixture();
        let bg = fx.bg();
        let popup = ApiCaller::page(&fx.id, ApiContextKind::Popup);
        // No listener yet: Chrome's exact failure.
        let out = fx.call(&popup, "runtime.sendMessage", vec![v(r#"{"hi":1}"#)]);
        assert!(out.error.unwrap().contains("Receiving end does not exist"));
        fx.host
            .register_listener(&fx.registry, &bg, "runtime.onMessage")
            .unwrap();
        let out = fx.call(&popup, "runtime.sendMessage", vec![v(r#"{"hi":1}"#)]);
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events.len(), 1);
        let message_id = match out.plan {
            Some(ApiPlan::MessageDelivered {
                message_id,
                recipients,
            }) => {
                assert_eq!(recipients, 1);
                message_id
            }
            other => panic!("expected MessageDelivered, got {other:?}"),
        };
        let response = fx
            .host
            .respond_message(message_id, Some(v(r#"{"ok":true}"#)))
            .unwrap();
        assert_eq!(response.value, Some(v(r#"{"ok":true}"#)));
        assert!(fx.host.respond_message(message_id, None).is_err());
        // Sender context does not receive its own message.
        let out = fx.call(&bg, "runtime.sendMessage", vec![v(r#"{"self":1}"#)]);
        assert!(out.error.is_some());
        // Content script to background works; tabs.sendMessage
        // reaches content listeners in that tab/frame only.
        let content = ApiCaller::content_script(&fx.id, 7, 0, "https://example.com/");
        assert!(fx
            .call(&content, "runtime.sendMessage", vec![v("1")])
            .is_ok());
        fx.host
            .register_listener(&fx.registry, &content, "runtime.onMessage")
            .unwrap();
        let out = fx.call(&bg, "tabs.sendMessage", vec![v("7"), v(r#"{"to":"tab"}"#)]);
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events[0].tab_id, Some(7));
        assert!(fx
            .call(&bg, "tabs.sendMessage", vec![v("9"), v("1")])
            .error
            .is_some());
        // Ports: connect, post both ways, disconnect.
        fx.host
            .register_listener(&fx.registry, &bg, "runtime.onConnect")
            .unwrap();
        let out = fx.call(&popup, "runtime.connect", vec![v(r#"{"name":"chan"}"#)]);
        assert!(out.is_ok(), "{:?}", out.error);
        let port_id = match out.plan {
            Some(ApiPlan::PortOpened { port_id, name }) => {
                assert_eq!(name, "chan");
                port_id
            }
            other => panic!("expected PortOpened, got {other:?}"),
        };
        let delivery = fx
            .host
            .post_port_message(&popup, port_id, v(r#"{"n":1}"#))
            .unwrap();
        assert_eq!(delivery.extension_id, fx.id);
        let delivery = fx.host.post_port_message(&bg, port_id, v("2")).unwrap();
        assert_eq!(delivery.context, ApiContextKind::Popup);
        let stranger = ApiCaller::background(&fx.legacy);
        assert!(fx
            .host
            .post_port_message(&stranger, port_id, v("3"))
            .is_err());
        let delivery = fx.host.disconnect_port(&popup, port_id).unwrap();
        assert_eq!(delivery.event, "runtime.onDisconnect");
        assert!(fx.host.post_port_message(&popup, port_id, v("4")).is_err());
        // External page: only connectable origins, only
        // onMessageExternal listeners.
        fx.host
            .register_listener(&fx.registry, &bg, "runtime.onMessageExternal")
            .unwrap();
        let partner = ApiCaller::external("https://partner.example/page");
        let out = fx.call(
            &partner,
            "runtime.sendMessage",
            vec![s(&fx.id.clone()), v(r#"{"ext":1}"#)],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events[0].event, "runtime.onMessageExternal");
        let evil = ApiCaller::external("https://evil.example/page");
        assert!(fx
            .call(
                &evil,
                "runtime.sendMessage",
                vec![s(&fx.id.clone()), v("1")]
            )
            .error
            .unwrap()
            .contains("not externally connectable"));
        assert!(fx
            .call(&partner, "storage.local.get", vec![])
            .error
            .unwrap()
            .contains("not available to external"));
        // Cross-extension message needs onMessageExternal on
        // the receiver (registered above).
        let other = ApiCaller::background(&fx.legacy);
        let out = fx.call(
            &other,
            "runtime.sendMessage",
            vec![s(&fx.id.clone()), v(r#"{"cross":1}"#)],
        );
        assert!(out.is_ok(), "{:?}", out.error);
    }

    #[test]
    fn cookies_dispatch_into_backing_model() {
        let mut fx = fixture();
        let manifest = r#"{"manifest_version":3,"name":"Cookies","version":"1.0",
            "permissions":["cookies"],
            "host_permissions":["https://*.example.com/*"],
            "background":{"service_worker":"bg.js"}}"#;
        let id = install(&mut fx.registry, manifest, "/ext/cookies");
        let bg = ApiCaller::background(&id);
        // Second extension: cookies permission but host access
        // only elsewhere; onChanged must not leak to it.
        let manifest2 = r#"{"manifest_version":3,"name":"Outsider","version":"1.0",
            "permissions":["cookies"],
            "host_permissions":["https://other.test/*"],
            "background":{"service_worker":"bg.js"}}"#;
        let outsider = install(&mut fx.registry, manifest2, "/ext/outsider");
        let out_bg = ApiCaller::background(&outsider);
        fx.host
            .register_listener(&fx.registry, &bg, "cookies.onChanged")
            .unwrap();
        fx.host
            .register_listener(&fx.registry, &out_bg, "cookies.onChanged")
            .unwrap();
        assert!(api_descriptor("cookies.get").unwrap().implemented);
        assert!(
            api_descriptor("cookies.getAllCookieStores")
                .unwrap()
                .implemented
        );
        assert!(api_descriptor("cookies.onChanged").unwrap().event);

        // Set: value shaping + onChanged only to the granted
        // listener.
        let out = fx.call(
            &bg,
            "cookies.set",
            vec![v(
                r#"{"url":"https://sub.example.com/","name":"sid","value":"v1","domain":"example.com","secure":true,"httpOnly":true,"expirationDate":1000000,"sameSite":"lax"}"#,
            )],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        let value = out.value.clone().unwrap();
        let json = value.to_canonical_json();
        assert!(json.contains(r#""domain":".example.com""#), "{json}");
        assert!(json.contains(r#""hostOnly":false"#), "{json}");
        assert!(json.contains(r#""sameSite":"lax""#), "{json}");
        assert!(json.contains(r#""expirationDate":1000000"#), "{json}");
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].extension_id, id);
        assert_eq!(out.events[0].event, "cookies.onChanged");
        let payload = out.events[0].payload.to_canonical_json();
        assert!(payload.contains(r#""cause":"explicit""#), "{payload}");
        assert!(payload.contains(r#""removed":false"#), "{payload}");

        // Outsider sees nothing and cannot write here.
        let out = fx.call(&out_bg, "cookies.getAll", vec![v("{}")]);
        assert_eq!(out.value, Some(v("[]")));
        let out = fx.call(
            &out_bg,
            "cookies.set",
            vec![v(
                r#"{"url":"https://example.com/","name":"x","value":"y"}"#,
            )],
        );
        assert!(out.error.unwrap().contains("host permission"));

        // get / getAll / stores / remove round trip.
        let out = fx.call(
            &bg,
            "cookies.get",
            vec![v(r#"{"url":"https://example.com/","name":"sid"}"#)],
        );
        assert!(out
            .value
            .unwrap()
            .to_canonical_json()
            .contains(r#""value":"v1""#));
        let out = fx.call(
            &bg,
            "cookies.getAll",
            vec![v(r#"{"domain":"example.com","secure":true}"#)],
        );
        assert_eq!(
            out.value
                .unwrap()
                .to_canonical_json()
                .matches("sid")
                .count(),
            1
        );
        fx.host.cookies_mut().register_tab(3, false).unwrap();
        fx.host.cookies_mut().register_tab(4, true).unwrap();
        let out = fx.call(&bg, "cookies.getAllCookieStores", vec![]);
        let json = out.value.unwrap().to_canonical_json();
        assert!(
            json.contains(r#""id":"0""#) && json.contains(r#""id":"1""#),
            "{json}"
        );
        assert!(json.contains("[4]"), "{json}");
        // Incognito store write/read stays separate.
        let out = fx.call(
            &bg,
            "cookies.set",
            vec![v(
                r#"{"url":"https://example.com/","name":"sid","value":"incog","storeId":"1"}"#,
            )],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        let out = fx.call(
            &bg,
            "cookies.get",
            vec![v(
                r#"{"url":"https://example.com/","name":"sid","storeId":"1"}"#,
            )],
        );
        assert!(out
            .value
            .unwrap()
            .to_canonical_json()
            .contains(r#""value":"incog""#));
        let out = fx.call(
            &bg,
            "cookies.remove",
            vec![v(r#"{"url":"https://example.com/","name":"sid"}"#)],
        );
        assert!(out
            .value
            .unwrap()
            .to_canonical_json()
            .contains(r#""storeId":"0""#));
        assert_eq!(out.events.len(), 1);
        assert!(out.events[0]
            .payload
            .to_canonical_json()
            .contains(r#""removed":true"#));

        // Strict detail validation + model refusals by name.
        let out = fx.call(
            &bg,
            "cookies.set",
            vec![v(r#"{"url":"https://example.com/","name":"a","bogus":1}"#)],
        );
        assert!(out.error.unwrap().contains("unknown key"));
        let out = fx.call(
            &bg,
            "cookies.set",
            vec![v(
                r#"{"url":"https://example.com/","name":"a","sameSite":"no_restriction"}"#,
            )],
        );
        assert!(out.error.unwrap().contains("no_restriction"));
        let out = fx.call(
            &bg,
            "cookies.set",
            vec![v(
                r#"{"url":"https://example.com/","name":"a","sameSite":"bogus"}"#,
            )],
        );
        assert!(out.error.unwrap().contains("sameSite"));
        // Permission gate: the fixture extension has no
        // cookies permission.
        let plain = fx.bg();
        let out = fx.call(&plain, "cookies.getAll", vec![v("{}")]);
        assert!(out.error.unwrap().contains("\"cookies\" permission"));

        // Expiry purge plans gated deliveries.
        let out = fx.call(
            &bg,
            "cookies.set",
            vec![v(
                r#"{"url":"https://example.com/","name":"short","value":"1","expirationDate":20}"#,
            )],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        let events = fx.host.purge_expired_cookies(&fx.registry, 30_000);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].extension_id, id);
        assert!(events[0]
            .payload
            .to_canonical_json()
            .contains(r#""cause":"expired""#));
    }

    #[test]
    fn permissions_contains_request_resolve_remove() {
        let mut fx = fixture();
        let bg = fx.bg();
        fx.host
            .register_listener(&fx.registry, &bg, "permissions.onAdded")
            .unwrap();
        fx.host
            .register_listener(&fx.registry, &bg, "permissions.onRemoved")
            .unwrap();
        let all = fx.call(&bg, "permissions.getAll", vec![]).value.unwrap();
        assert!(all.to_canonical_json().contains("storage"));
        assert_eq!(
            fx.call(
                &bg,
                "permissions.contains",
                vec![v(r#"{"permissions":["tabs"]}"#)]
            )
            .value,
            Some(StorageValue::Bool(false))
        );
        // Undeclared optional refuses by name.
        assert!(fx
            .call(
                &bg,
                "permissions.request",
                vec![v(r#"{"permissions":["cookies"]}"#)]
            )
            .error
            .unwrap()
            .contains("not declared optional"));
        // Declared optional -> consent plan; denial changes
        // nothing, grant applies + onAdded.
        let out = fx.call(
            &bg,
            "permissions.request",
            vec![v(
                r#"{"permissions":["tabs"],"origins":["https://*.example.org/*"]}"#,
            )],
        );
        let request_id = match out.plan {
            Some(ApiPlan::RequestPermissions { request_id, .. }) => request_id,
            other => panic!("expected RequestPermissions, got {other:?}"),
        };
        let denied = fx
            .host
            .resolve_permission_request(&mut fx.registry, request_id, false)
            .unwrap();
        assert_eq!(denied.value, Some(StorageValue::Bool(false)));
        assert!(!fx.registry.get(&fx.id).unwrap().has_permission("tabs"));
        let out = fx.call(
            &bg,
            "permissions.request",
            vec![v(r#"{"permissions":["tabs"]}"#)],
        );
        let request_id = match out.plan {
            Some(ApiPlan::RequestPermissions { request_id, .. }) => request_id,
            other => panic!("expected RequestPermissions, got {other:?}"),
        };
        let granted = fx
            .host
            .resolve_permission_request(&mut fx.registry, request_id, true)
            .unwrap();
        assert_eq!(granted.value, Some(StorageValue::Bool(true)));
        assert_eq!(granted.events.len(), 1);
        assert!(fx.registry.get(&fx.id).unwrap().has_permission("tabs"));
        // Already held: immediate true, no plan.
        let out = fx.call(
            &bg,
            "permissions.request",
            vec![v(r#"{"permissions":["tabs"]}"#)],
        );
        assert_eq!(out.value, Some(StorageValue::Bool(true)));
        assert!(out.plan.is_none());
        // Remove optional works + onRemoved; required refuses.
        let out = fx.call(
            &bg,
            "permissions.remove",
            vec![v(r#"{"permissions":["tabs"]}"#)],
        );
        assert_eq!(out.value, Some(StorageValue::Bool(true)));
        assert_eq!(out.events.len(), 1);
        assert!(fx
            .call(
                &bg,
                "permissions.remove",
                vec![v(r#"{"permissions":["storage"]}"#)]
            )
            .error
            .unwrap()
            .contains("cannot be removed"));
    }

    #[test]
    fn dnr_dispatch_into_registry() {
        let mut fx = fixture();
        let bg = fx.bg();
        assert_eq!(
            fx.call(&bg, "declarativeNetRequest.getEnabledRulesets", vec![])
                .value,
            Some(v(r#"["ruleset_1"]"#))
        );
        assert!(fx
            .call(
                &bg,
                "declarativeNetRequest.updateEnabledRulesets",
                vec![v(r#"{"enableRulesetIds":["ruleset_2"]}"#)],
            )
            .is_ok());
        assert_eq!(
            fx.call(&bg, "declarativeNetRequest.getEnabledRulesets", vec![])
                .value,
            Some(v(r#"["ruleset_1","ruleset_2"]"#))
        );
        let rule = r#"{"addRules":[{"id":5,"priority":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example.com/"}}]}"#;
        assert!(fx
            .call(
                &bg,
                "declarativeNetRequest.updateDynamicRules",
                vec![v(rule)]
            )
            .is_ok());
        let rules = fx
            .call(&bg, "declarativeNetRequest.getDynamicRules", vec![])
            .value
            .unwrap();
        assert!(rules.to_canonical_json().contains("\"id\":5"));
        assert!(fx
            .call(
                &bg,
                "declarativeNetRequest.updateDynamicRules",
                vec![v(r#"{"removeRuleIds":[5]}"#)],
            )
            .is_ok());
        // Invalid rule refuses atomically through the registry.
        assert!(fx
            .call(
                &bg,
                "declarativeNetRequest.updateSessionRules",
                vec![v(r#"{"addRules":[{"id":0}]}"#)],
            )
            .error
            .is_some());
        let matched = fx
            .call(&bg, "declarativeNetRequest.getMatchedRules", vec![])
            .value
            .unwrap();
        assert!(matched.to_canonical_json().contains("rulesMatchedInfo"));
        let available = fx
            .call(
                &bg,
                "declarativeNetRequest.getAvailableStaticRuleCount",
                vec![],
            )
            .value
            .unwrap();
        assert!(matches!(available, StorageValue::Num(n) if n > 0.0));
        // Unknown option key refuses.
        assert!(fx
            .call(
                &bg,
                "declarativeNetRequest.updateDynamicRules",
                vec![v(r#"{"bogus":[]}"#)],
            )
            .error
            .unwrap()
            .contains("unknown key"));
    }

    #[test]
    fn alarms_schedule_fire_coalesce_and_persist() {
        let mut fx = fixture();
        let bg = fx.bg();
        fx.host
            .register_listener(&fx.registry, &bg, "alarms.onAlarm")
            .unwrap();
        assert!(fx
            .call(
                &bg,
                "alarms.create",
                vec![s("once"), v(r#"{"delayInMinutes":1}"#)]
            )
            .is_ok());
        assert!(fx
            .call(
                &bg,
                "alarms.create",
                vec![s("tick"), v(r#"{"periodInMinutes":0.5}"#)],
            )
            .is_ok());
        let all = fx.call(&bg, "alarms.getAll", vec![]).value.unwrap();
        assert!(all.to_canonical_json().contains("\"once\""));
        let deadline = fx.host.next_alarm_deadline().unwrap();
        // Fire far in the future: both fire once, periodic
        // reschedules past now (coalesced), one-shot removed.
        fx.now = deadline + 10 * 60_000;
        let deliveries = fx.host.tick_alarms(&fx.registry, fx.now).unwrap();
        assert_eq!(deliveries.len(), 2);
        assert_eq!(fx.host.alarm_count(&fx.id), 1);
        let tick = fx.call(&bg, "alarms.get", vec![s("tick")]).value.unwrap();
        assert!(tick.to_canonical_json().contains("periodInMinutes"));
        assert_eq!(
            fx.call(&bg, "alarms.get", vec![s("once")]).value,
            Some(StorageValue::Null)
        );
        assert_eq!(
            fx.call(&bg, "alarms.clear", vec![s("tick")]).value,
            Some(StorageValue::Bool(true))
        );
        assert_eq!(
            fx.call(&bg, "alarms.clearAll", vec![]).value,
            Some(StorageValue::Bool(false))
        );
        // Bad alarm info refuses.
        assert!(fx.call(&bg, "alarms.create", vec![v("{}")]).error.is_some());
        assert!(fx
            .call(&bg, "alarms.create", vec![v(r#"{"periodInMinutes":-1}"#)])
            .error
            .is_some());
        // Persistence round-trip + tamper refusal.
        assert!(fx
            .call(
                &bg,
                "alarms.create",
                vec![s("keep"), v(r#"{"delayInMinutes":5}"#)]
            )
            .is_ok());
        let state = fx.host.save_state();
        let restored = ExtensionApiHost::from_state(&state).unwrap();
        assert_eq!(restored.alarm_count(&fx.id), 1);
        assert!(ExtensionApiHost::from_state(&format!("{state}junk")).is_err());
        assert!(ExtensionApiHost::from_state(&state[..state.len() / 2]).is_err());
        assert!(ExtensionApiHost::from_state("CRABBY-EXTENSION-API 9\n").is_err());
    }

    #[test]
    fn action_state_per_tab_click_and_persistence() {
        let mut fx = fixture();
        let bg = fx.bg();
        assert!(fx
            .call(&bg, "action.setBadgeText", vec![v(r#"{"text":"3"}"#)])
            .is_ok());
        assert!(fx
            .call(
                &bg,
                "action.setBadgeText",
                vec![v(r#"{"text":"9","tabId":7}"#)]
            )
            .is_ok());
        assert_eq!(
            fx.call(&bg, "action.getBadgeText", vec![]).value,
            Some(s("3"))
        );
        assert_eq!(
            fx.call(&bg, "action.getBadgeText", vec![v(r#"{"tabId":7}"#)])
                .value,
            Some(s("9"))
        );
        assert!(fx
            .call(
                &bg,
                "action.setBadgeBackgroundColor",
                vec![v(r##"{"color":"#f00"}"##)]
            )
            .is_ok());
        assert_eq!(
            fx.call(&bg, "action.getBadgeBackgroundColor", vec![]).value,
            Some(v("[255,0,0,255]"))
        );
        assert!(fx
            .call(
                &bg,
                "action.setBadgeBackgroundColor",
                vec![v(r#"{"color":"red"}"#)]
            )
            .error
            .is_some());
        assert!(fx
            .call(
                &bg,
                "action.setBadgeText",
                vec![v(r#"{"text":"12345678901234567"}"#)],
            )
            .error
            .is_some());
        // Default popup suppresses onClicked; clearing it
        // (empty string) lets the click fire.
        fx.host
            .register_listener(&fx.registry, &bg, "action.onClicked")
            .unwrap();
        assert!(fx
            .host
            .action_clicked(&fx.registry, &fx.id, 7, Some("https://example.com/"))
            .unwrap()
            .is_empty());
        assert!(fx
            .call(&bg, "action.setPopup", vec![v(r#"{"popup":""}"#)])
            .is_ok());
        let deliveries = fx
            .host
            .action_clicked(&fx.registry, &fx.id, 7, Some("https://example.com/"))
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        // Host access to example.com makes the tab URL visible.
        assert!(deliveries[0]
            .payload
            .to_canonical_json()
            .contains("example.com"));
        let deliveries = fx
            .host
            .action_clicked(&fx.registry, &fx.id, 7, Some("https://other.example/"))
            .unwrap();
        assert!(!deliveries[0]
            .payload
            .to_canonical_json()
            .contains("other.example"));
        // Disable per tab suppresses; global state persists,
        // per-tab does not.
        assert!(fx.call(&bg, "action.disable", vec![v("7")]).is_ok());
        assert_eq!(
            fx.call(&bg, "action.isEnabled", vec![v(r#"{"tabId":7}"#)])
                .value,
            Some(StorageValue::Bool(false))
        );
        assert!(fx
            .host
            .action_clicked(&fx.registry, &fx.id, 7, None)
            .unwrap()
            .is_empty());
        let state = fx.host.save_state();
        let restored = ExtensionApiHost::from_state(&state).unwrap();
        assert_eq!(restored.action.get(&fx.id).unwrap().badge_text, "3");
        assert!(restored.action.get(&fx.id).unwrap().tabs.is_empty());
        // MV2 alias surface on the legacy extension.
        let legacy_bg = ApiCaller::background(&fx.legacy);
        assert!(fx
            .call(
                &legacy_bg,
                "browserAction.setBadgeText",
                vec![v(r#"{"text":"L"}"#)]
            )
            .is_ok());
        assert!(fx
            .call(
                &legacy_bg,
                "action.setBadgeText",
                vec![v(r#"{"text":"L"}"#)]
            )
            .error
            .unwrap()
            .contains("manifest version 2"));
    }

    #[test]
    fn completion_shaping_and_last_error() {
        let mut fx = fixture();
        let bg = fx.bg();
        // MV3 promise by default, callback when passed.
        let out = fx.call(&bg, "runtime.id", vec![]);
        assert_eq!(out.completion, ApiCompletion::Promise);
        fx.now += 1;
        let now = fx.now;
        let out = fx.host.dispatch(
            &mut fx.registry,
            &mut fx.storage,
            &bg,
            &ApiCall::new("runtime.id", vec![]).with_callback(),
            now,
        );
        assert_eq!(out.completion, ApiCompletion::Callback);
        // MV2 always callback; failure sets lastError, next
        // success clears it.
        let legacy_bg = ApiCaller::background(&fx.legacy);
        let out = fx.call(&legacy_bg, "runtime.nope", vec![]);
        assert_eq!(out.completion, ApiCompletion::Callback);
        assert!(out.error.is_some());
        let last = fx
            .call(&legacy_bg, "runtime.lastError", vec![])
            .value
            .unwrap();
        assert!(last.to_canonical_json().contains("no such API"));
        assert!(fx.call(&legacy_bg, "runtime.id", vec![]).is_ok());
        assert_eq!(
            fx.call(&legacy_bg, "runtime.lastError", vec![]).value,
            Some(StorageValue::Null)
        );
    }

    #[test]
    fn lifecycle_cleanup_and_clock_regression() {
        let mut fx = fixture();
        let bg = fx.bg();
        fx.host
            .register_listener(&fx.registry, &bg, "storage.onChanged")
            .unwrap();
        assert!(fx
            .call(
                &bg,
                "alarms.create",
                vec![s("a"), v(r#"{"delayInMinutes":1}"#)]
            )
            .is_ok());
        // Clock regression refuses and mutates nothing.
        let out = fx.host.dispatch(
            &mut fx.registry,
            &mut fx.storage,
            &bg,
            &ApiCall::new("runtime.id", vec![]),
            1,
        );
        assert!(out.error.unwrap().contains("clock regression"));
        // Restart keeps alarms, drops listeners.
        fx.host.browser_restart();
        assert_eq!(fx.host.listener_count(), 0);
        assert_eq!(fx.host.alarm_count(&fx.id), 1);
        // Forget drops everything for the extension.
        fx.host.forget_extension(&fx.id);
        assert_eq!(fx.host.alarm_count(&fx.id), 0);
        // Tab cleanup drops content listeners for that tab.
        let content = ApiCaller::content_script(&fx.id, 7, 0, "https://example.com/");
        fx.host
            .register_listener(&fx.registry, &content, "runtime.onMessage")
            .unwrap();
        fx.host.clear_tab(7);
        assert!(!fx.host.has_listener(&fx.id, "runtime.onMessage"));
        // Listener registration gating.
        assert!(fx
            .host
            .register_listener(&fx.registry, &content, "alarms.onAlarm")
            .is_err());
        assert!(fx
            .host
            .register_listener(&fx.registry, &bg, "runtime.id")
            .is_err());
        assert!(fx
            .host
            .register_listener(&fx.registry, &bg, "nope.onThing")
            .is_err());
    }

    #[test]
    fn seeded_hostile_dispatch_never_panics() {
        let mut fx = fixture();
        let bg = fx.bg();
        let content = ApiCaller::content_script(&fx.id, 7, 0, "https://example.com/");
        let paths: Vec<String> = API_CATALOG
            .iter()
            .map(|d| format!("{}.{}", d.namespace, d.method))
            .chain(
                ["local", "sync", "session", "managed"]
                    .iter()
                    .flat_map(|area| {
                        STORAGE_METHODS
                            .iter()
                            .map(move |m| format!("storage.{area}.{m}"))
                    }),
            )
            .collect();
        let arg_pool = [
            "null",
            "true",
            "0",
            "-1",
            "1e30",
            "\"\"",
            "\"x\"",
            "[]",
            "[1,\"a\",null]",
            "{}",
            "{\"tabId\":7}",
            "{\"text\":\"hi\"}",
            "{\"permissions\":[\"tabs\"]}",
            "{\"delayInMinutes\":1}",
            "{\"addRules\":[]}",
            "{\"color\":\"#123456\"}",
        ];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for i in 0..2_000 {
            let path = &paths[(next() as usize) % paths.len()];
            let argc = (next() as usize) % 3;
            let args: Vec<StorageValue> = (0..argc)
                .map(|_| v(arg_pool[(next() as usize) % arg_pool.len()]))
                .collect();
            let caller = if i % 3 == 0 { &content } else { &bg };
            let outcome = fx.call(caller, path, args);
            // Every call answers exactly one way.
            assert!(
                outcome.error.is_some()
                    || outcome.value.is_some()
                    || outcome.plan.is_some()
                    || outcome.is_ok()
            );
        }
        // State still round-trips after the sweep.
        let state = fx.host.save_state();
        assert!(ExtensionApiHost::from_state(&state).is_ok());
    }

    #[test]
    fn history_dispatch_into_backing_model() {
        let mut fx = fixture();
        let manifest = r#"{"manifest_version":3,"name":"History","version":"1.0",
            "permissions":["history"],
            "background":{"service_worker":"bg.js"}}"#;
        let id = install(&mut fx.registry, manifest, "/ext/history");
        let bg = ApiCaller::background(&id);
        // The fixture extension has no history grant: calls and
        // listener registration both refuse by name.
        let plain = fx.bg();
        assert!(fx
            .call(&plain, "history.search", vec![v(r#"{"text":""}"#)])
            .error
            .unwrap()
            .contains("requires the \"history\" permission"));
        assert!(fx
            .host
            .register_listener(&fx.registry, &plain, "history.onVisited")
            .is_err());
        fx.host
            .register_listener(&fx.registry, &bg, "history.onVisited")
            .unwrap();
        fx.host
            .register_listener(&fx.registry, &bg, "history.onVisitRemoved")
            .unwrap();
        for path in [
            "history.search",
            "history.getVisits",
            "history.addUrl",
            "history.deleteUrl",
            "history.deleteRange",
            "history.deleteAll",
        ] {
            assert!(api_descriptor(path).unwrap().implemented, "{path}");
        }
        assert!(api_descriptor("history.onVisited").unwrap().event);
        assert!(api_descriptor("history.onVisitRemoved").unwrap().event);

        // addUrl records and fires onVisited to the listener.
        let out = fx.call(
            &bg,
            "history.addUrl",
            vec![v(r#"{"url":"https://example.com/rust"}"#)],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].event, "history.onVisited");
        let payload = out.events[0].payload.to_canonical_json();
        assert!(
            payload.contains(r#""url":"https://example.com/rust""#),
            "{payload}"
        );
        assert!(payload.contains(r#""visitCount":1"#), "{payload}");

        // Shell hook: a typed visit counts as typed; an
        // incognito visit records and fires nothing.
        let events = fx
            .host
            .record_history_visit(
                &fx.registry,
                "https://example.com/rust",
                "Rust",
                TransitionType::Typed,
                None,
                false,
                fx.now + 100,
            )
            .unwrap();
        assert_eq!(events.len(), 1);
        let events = fx
            .host
            .record_history_visit(
                &fx.registry,
                "https://secret.example/",
                "Secret",
                TransitionType::Typed,
                None,
                true,
                fx.now + 101,
            )
            .unwrap();
        assert!(events.is_empty());
        fx.now += 200;

        // Search with Chrome defaults finds it; shaping is
        // Chrome's HistoryItem.
        let out = fx.call(&bg, "history.search", vec![v(r#"{"text":"rust"}"#)]);
        assert!(out.is_ok(), "{:?}", out.error);
        let json = out.value.unwrap().to_canonical_json();
        assert!(json.contains(r#""title":"Rust""#), "{json}");
        assert!(json.contains(r#""visitCount":2"#), "{json}");
        assert!(json.contains(r#""typedCount":1"#), "{json}");
        assert!(json.contains(r#""lastVisitTime":"#), "{json}");
        let out = fx.call(&bg, "history.search", vec![v(r#"{"text":"secret"}"#)]);
        assert_eq!(out.value, Some(v("[]")));

        // getVisits shapes VisitItems oldest first.
        let out = fx.call(
            &bg,
            "history.getVisits",
            vec![v(r#"{"url":"https://example.com/rust"}"#)],
        );
        let json = out.value.unwrap().to_canonical_json();
        assert!(json.contains(r#""transition":"link""#), "{json}");
        assert!(json.contains(r#""transition":"typed""#), "{json}");
        assert!(json.contains(r#""referringVisitId":"0""#), "{json}");
        assert!(json.contains(r#""isLocal":true"#), "{json}");

        // Hostile arguments refuse by name, nothing recorded.
        for (path, arg) in [
            ("history.search", r#"{}"#),
            ("history.search", r#"{"text":"x","bogus":1}"#),
            ("history.search", r#"{"text":"x","maxResults":1.5}"#),
            ("history.search", r#"{"text":"x","startTime":-1}"#),
            ("history.addUrl", r#"{"url":"javascript:alert(1)"}"#),
            ("history.deleteRange", r#"{"startTime":5}"#),
            ("history.deleteRange", r#"{"startTime":9,"endTime":5}"#),
        ] {
            let out = fx.call(&bg, path, vec![v(arg)]);
            assert!(out.error.is_some(), "{path} {arg} must refuse");
        }
        assert_eq!(fx.host.history().item_count(), 1);

        // deleteUrl fires onVisitRemoved naming the URL;
        // deleting again is a silent no-op.
        let out = fx.call(
            &bg,
            "history.deleteUrl",
            vec![v(r#"{"url":"https://example.com/rust"}"#)],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events.len(), 1);
        let payload = out.events[0].payload.to_canonical_json();
        assert!(payload.contains(r#""allHistory":false"#), "{payload}");
        assert!(
            payload.contains(r#""urls":["https://example.com/rust"]"#),
            "{payload}"
        );
        let out = fx.call(
            &bg,
            "history.deleteUrl",
            vec![v(r#"{"url":"https://example.com/rust"}"#)],
        );
        assert!(out.is_ok() && out.events.is_empty());

        // deleteAll shapes {allHistory:true} with no urls.
        fx.call(
            &bg,
            "history.addUrl",
            vec![v(r#"{"url":"https://b.example/"}"#)],
        );
        let out = fx.call(&bg, "history.deleteAll", vec![]);
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.events.len(), 1);
        let payload = out.events[0].payload.to_canonical_json();
        assert_eq!(payload, r#"{"allHistory":true}"#);
        assert_eq!(fx.host.history().item_count(), 0);
    }

    #[test]
    fn context_menus_and_commands_dispatch() {
        let mut registry = ExtensionRegistry::new();
        let manifest = r#"{"manifest_version":3,"name":"Menus","version":"1.0",
            "permissions":["contextMenus"],
            "background":{"service_worker":"bg.js"},
            "commands":{
              "toggle":{"description":"Toggle thing","suggested_key":{"default":"Ctrl+Shift+K"}},
              "_execute_action":{"suggested_key":{"default":"Alt+Shift+A"}}}}"#;
        let id = install(&mut registry, manifest, "/ext/menus");
        let mut storage = ExtensionStorage::new();
        let mut host = ExtensionApiHost::new("en-US");
        let bg = ApiCaller::background(&id);
        let mut now = 50_000u64;
        let mut call = |host: &mut ExtensionApiHost, path: &str, args: Vec<StorageValue>| {
            now += 1;
            host.dispatch(
                &mut registry,
                &mut storage,
                &bg,
                &ApiCall::new(path, args),
                now,
            )
        };
        let outcome = call(
            &mut host,
            "contextMenus.create",
            vec![v(
                r#"{"id":"root","title":"Search %s","contexts":["selection"]}"#,
            )],
        );
        assert!(outcome.is_ok(), "{:?}", outcome.error);
        assert_eq!(outcome.value, Some(s("root")));
        // Duplicate, MV3 onclick, unknown key, unknown context.
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"root","title":"Again"}"#)],
        )
        .error
        .unwrap()
        .contains("already exists"));
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"x","title":"X","onclick":true}"#)],
        )
        .error
        .unwrap()
        .contains("onClicked"));
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"x","title":"X","bogus":1}"#)],
        )
        .error
        .unwrap()
        .contains("unknown key"));
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"x","title":"X","contexts":["nope"]}"#)],
        )
        .error
        .unwrap()
        .contains("unknown menu context"));
        assert!(call(
            &mut host,
            "contextMenus.update",
            vec![s("root"), v(r#"{"enabled":false}"#)],
        )
        .is_ok());
        assert!(!host.menus().menus.get(&id, "root").unwrap().enabled);
        // commands.getAll registers manifest definitions.
        let outcome = call(&mut host, "commands.getAll", vec![]);
        assert!(outcome.is_ok(), "{:?}", outcome.error);
        let text = outcome.value.unwrap().to_canonical_json();
        assert!(text.contains("Ctrl+Shift+K"), "{text}");
        assert!(text.contains("Toggle thing"), "{text}");
        assert!(text.contains("_execute_action"), "{text}");
        // remove / removeAll, then persistence round-trip v2.
        assert!(call(&mut host, "contextMenus.remove", vec![s("root")]).is_ok());
        assert!(call(&mut host, "contextMenus.removeAll", vec![]).is_ok());
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"keep","title":"Keep"}"#)],
        )
        .is_ok());
        let state = host.save_state();
        assert!(state.starts_with("CRABBY-EXTENSION-API 4"));
        let loaded = ExtensionApiHost::from_state(&state).unwrap();
        assert!(loaded.menus().menus.get(&id, "keep").is_some());
        assert_eq!(
            loaded.menus().commands.get_all(&id)[0].shortcut.as_deref(),
            Some("Ctrl+Shift+K")
        );
    }

    #[test]
    fn bookmarks_dispatch_events_and_persistence() {
        let mut registry = ExtensionRegistry::new();
        let manifest = r#"{"manifest_version":3,"name":"Marks","version":"1.0",
            "permissions":["bookmarks"],
            "background":{"service_worker":"bg.js"}}"#;
        let id = install(&mut registry, manifest, "/ext/marks");
        let other = install(&mut registry, manifest, "/ext/marks-two");
        let plain = install(
            &mut registry,
            r#"{"manifest_version":3,"name":"Plain","version":"1.0",
                "background":{"service_worker":"bg.js"}}"#,
            "/ext/plain",
        );
        let mut storage = ExtensionStorage::new();
        let mut host = ExtensionApiHost::new("en-US");
        let bg = ApiCaller::background(&id);
        let bg_other = ApiCaller::background(&other);
        // Permission gating: no bookmarks permission, no API;
        // content scripts never get the namespace.
        let plain_bg = ApiCaller::background(&plain);
        let denied = host.dispatch(
            &mut registry,
            &mut storage,
            &plain_bg,
            &ApiCall::new("bookmarks.getTree", vec![]),
            60_000,
        );
        assert!(denied
            .error
            .unwrap()
            .contains("requires the \"bookmarks\" permission"));
        let content = ApiCaller::content_script(&id, 3, 0, "https://example.com/");
        assert!(host
            .register_listener(&registry, &content, "bookmarks.onCreated")
            .is_err());
        // Both bookmark extensions listen; events broadcast
        // to every listener, caller included.
        host.register_listener(&registry, &bg, "bookmarks.onCreated")
            .unwrap();
        host.register_listener(&registry, &bg_other, "bookmarks.onCreated")
            .unwrap();
        host.register_listener(&registry, &bg, "bookmarks.onRemoved")
            .unwrap();
        let mut now = 60_000u64;
        let mut call = |host: &mut ExtensionApiHost,
                        caller: &ApiCaller,
                        path: &str,
                        args: Vec<StorageValue>| {
            now += 1;
            host.dispatch(
                &mut registry,
                &mut storage,
                caller,
                &ApiCall::new(path, args),
                now,
            )
        };
        let created = call(
            &mut host,
            &bg,
            "bookmarks.create",
            vec![v(
                r#"{"parentId":"1","title":"Example","url":"https://example.com/"}"#,
            )],
        );
        assert!(created.is_ok(), "{:?}", created.error);
        let text = created.value.clone().unwrap().to_canonical_json();
        assert!(text.contains(r#""parentId":"1""#), "{text}");
        assert!(text.contains(r#""dateAdded":"#), "{text}");
        assert_eq!(created.events.len(), 2, "broadcast to both listeners");
        assert!(created
            .events
            .iter()
            .all(|e| e.event == "bookmarks.onCreated"));
        let node_id = match created.value.unwrap() {
            StorageValue::Obj(map) => match map.get("id") {
                Some(StorageValue::Str(id)) => id.clone(),
                _ => panic!("created node carries an id"),
            },
            _ => panic!("created node is an object"),
        };
        // Reads: get (string + list), getChildren, getTree,
        // getSubTree, getRecent, search both forms.
        assert!(call(&mut host, &bg, "bookmarks.get", vec![s(&node_id)]).is_ok());
        assert!(call(
            &mut host,
            &bg,
            "bookmarks.get",
            vec![v(&format!(r#"["{node_id}","1"]"#))],
        )
        .is_ok());
        assert!(call(&mut host, &bg, "bookmarks.getChildren", vec![s("1")]).is_ok());
        let tree = call(&mut host, &bg, "bookmarks.getTree", vec![]);
        let text = tree.value.unwrap().to_canonical_json();
        assert!(text.contains("Bookmarks bar"), "{text}");
        assert!(text.contains("Example"), "{text}");
        assert!(call(&mut host, &bg, "bookmarks.getSubTree", vec![s("1")]).is_ok());
        assert!(call(&mut host, &bg, "bookmarks.getRecent", vec![v("5")]).is_ok());
        let hits = call(&mut host, &bg_other, "bookmarks.search", vec![s("example")]);
        assert_eq!(
            hits.value
                .unwrap()
                .to_canonical_json()
                .matches("Example")
                .count(),
            1,
            "the other extension sees the same profile tree"
        );
        assert!(call(
            &mut host,
            &bg,
            "bookmarks.search",
            vec![v(r#"{"url":"https://example.com/"}"#)],
        )
        .is_ok());
        // Update / move / remove with events; hostile shapes
        // refuse by name and mutate nothing.
        assert!(call(
            &mut host,
            &bg,
            "bookmarks.update",
            vec![s(&node_id), v(r#"{"title":"Example 2"}"#)],
        )
        .is_ok());
        assert!(call(
            &mut host,
            &bg,
            "bookmarks.move",
            vec![s(&node_id), v(r#"{"parentId":"2","index":0}"#)],
        )
        .is_ok());
        for (path, args) in [
            (
                "bookmarks.create",
                vec![v(r#"{"url":"javascript:alert(1)"}"#)],
            ),
            (
                "bookmarks.create",
                vec![v(r#"{"parentId":"0","title":"x"}"#)],
            ),
            ("bookmarks.create", vec![v(r#"{"bogus":1}"#)]),
            ("bookmarks.create", vec![v(r#"{"index":-1}"#)]),
            ("bookmarks.create", vec![v(r#"{"index":1.5}"#)]),
            ("bookmarks.get", vec![v("42")]),
            ("bookmarks.getRecent", vec![s("five")]),
            ("bookmarks.search", vec![v("{}")]),
            ("bookmarks.remove", vec![s("1")]),
            ("bookmarks.removeTree", vec![s("999")]),
        ] {
            let outcome = call(&mut host, &bg, path, args);
            assert!(outcome.error.is_some(), "{path} must refuse");
        }
        let removed = call(&mut host, &bg, "bookmarks.remove", vec![s(&node_id)]);
        assert!(removed.is_ok(), "{:?}", removed.error);
        assert_eq!(removed.events.len(), 1);
        assert_eq!(removed.events[0].event, "bookmarks.onRemoved");
        // Persistence v3 round-trips the tree; a v2 state
        // (no bookmark field) still loads with an empty tree.
        call(
            &mut host,
            &bg,
            "bookmarks.create",
            vec![v(r#"{"title":"Kept","url":"https://kept.example/"}"#)],
        );
        let state = host.save_state();
        assert!(state.starts_with("CRABBY-EXTENSION-API 4"));
        let loaded = ExtensionApiHost::from_state(&state).unwrap();
        assert_eq!(loaded.bookmarks().len(), host.bookmarks().len());
        assert!(
            loaded
                .bookmarks()
                .search(&BookmarkSearch::Text("kept".into()))
                .unwrap()
                .len()
                == 1
        );
        // Forget-extension never deletes profile bookmarks.
        let mut host = host;
        host.forget_extension(&id);
        assert_eq!(host.bookmarks().len(), loaded.bookmarks().len());
    }

    #[test]
    fn tabs_windows_dispatch_with_redaction_and_incognito_hiding() {
        let mut fx = fixture();
        let bg = fx.bg();
        for event in ["tabs.onCreated", "windows.onCreated", "tabs.onRemoved"] {
            fx.host.register_listener(&fx.registry, &bg, event).unwrap();
        }
        // Create a window with two tabs. The fixture has host
        // access to example.com but no "tabs" permission, so
        // only the example.com tab's URL is shaped.
        let created = fx.call(
            &bg,
            "windows.create",
            vec![v(
                r#"{"url":["https://example.com/a","https://other.example.org/b"],"width":900}"#,
            )],
        );
        assert!(created.is_ok(), "{:?}", created.error);
        assert!(created
            .events
            .iter()
            .any(|e| e.event == "windows.onCreated"));
        assert_eq!(
            created
                .events
                .iter()
                .filter(|e| e.event == "tabs.onCreated")
                .count(),
            2
        );
        let text = created.value.clone().unwrap().to_canonical_json();
        assert!(text.contains("https://example.com/a"), "{text}");
        assert!(!text.contains("other.example.org"), "{text}");
        let window_id = fx.host.tabs().windows()[0].id;
        let tab_ids: Vec<i64> = fx
            .host
            .tabs()
            .tabs_in_window(window_id)
            .iter()
            .map(|tab| tab.id)
            .collect();
        assert_eq!(tab_ids.len(), 2);

        // Query without the tabs permission works, but url /
        // title filters refuse by name.
        let queried = fx.call(&bg, "tabs.query", vec![v(r#"{"active":true}"#)]);
        assert!(queried.is_ok(), "{:?}", queried.error);
        assert!(fx
            .call(
                &bg,
                "tabs.query",
                vec![v(r#"{"url":"https://example.com/*"}"#)]
            )
            .error
            .unwrap()
            .contains("\"tabs\" permission"));

        // Create/update/get/move/zoom/group-permission/print.
        let tab = fx.call(
            &bg,
            "tabs.create",
            vec![v(r#"{"url":"https://example.com/c","pinned":false}"#)],
        );
        assert!(tab.is_ok(), "{:?}", tab.error);
        let new_tab_id = fx.host.tabs().tabs_in_window(window_id).last().unwrap().id;
        let updated = fx.call(
            &bg,
            "tabs.update",
            vec![v(&new_tab_id.to_string()), v(r#"{"muted":true}"#)],
        );
        assert!(updated.is_ok(), "{:?}", updated.error);
        assert!(updated
            .value
            .unwrap()
            .to_canonical_json()
            .contains("\"muted\":true"));
        assert!(fx
            .call(
                &bg,
                "tabs.setZoom",
                vec![v(&new_tab_id.to_string()), v("1.25")]
            )
            .is_ok());
        assert_eq!(
            fx.call(&bg, "tabs.getZoom", vec![v(&new_tab_id.to_string())])
                .value,
            Some(StorageValue::Num(1.25))
        );
        assert!(fx
            .call(&bg, "tabGroups.query", vec![v("{}")])
            .error
            .unwrap()
            .contains("\"tabGroups\" permission"));
        let printed = fx.call(&bg, "tabs.print", vec![v(&new_tab_id.to_string())]);
        assert_eq!(printed.plan, Some(ApiPlan::PrintTab { tab_id: new_tab_id }));
        // Honest refusals stay refusals.
        assert!(fx
            .call(&bg, "tabs.detectLanguage", vec![v(&new_tab_id.to_string())])
            .error
            .unwrap()
            .contains("not implemented"));
        assert!(fx
            .call(&bg, "tabs.captureVisibleTab", vec![])
            .error
            .unwrap()
            .contains("activeTab"));

        // Incognito inventory is hidden from an extension
        // whose manifest says not_allowed.
        let incognito_window = fx
            .host
            .tabs_mut()
            .create_window(
                &CreateWindowProps {
                    incognito: true,
                    urls: vec!["https://example.com/secret".into()],
                    focused: Some(false),
                    ..CreateWindowProps::default()
                },
                20_000,
            )
            .unwrap()
            .value;
        let secret_tab_id = fx.host.tabs().tabs_in_window(incognito_window.id)[0].id;
        let manifest = manifest_mv3("NoIncognito", r#""storage""#).replacen(
            "\"manifest_version\":3,",
            "\"manifest_version\":3,\"incognito\":\"not_allowed\",",
            1,
        );
        let no_incognito = install(&mut fx.registry, &manifest, "/ext/no-incognito");
        let bg2 = ApiCaller::background(&no_incognito);
        let all = fx.call(&bg2, "windows.getAll", vec![v(r#"{"populate":true}"#)]);
        let text = all.value.unwrap().to_canonical_json();
        assert!(!text.contains("secret"), "{text}");
        assert!(fx
            .call(&bg2, "tabs.get", vec![v(&secret_tab_id.to_string())])
            .error
            .unwrap()
            .contains("No tab with id"));
        assert!(fx
            .call(&bg2, "windows.create", vec![v(r#"{"incognito":true}"#)])
            .error
            .unwrap()
            .contains("incognito access"));

        // Remove tab then window; onRemoved deliveries fire.
        let removed = fx.call(&bg, "tabs.remove", vec![v(&new_tab_id.to_string())]);
        assert!(removed.is_ok(), "{:?}", removed.error);
        assert!(removed.events.iter().any(|e| e.event == "tabs.onRemoved"));
        assert!(fx
            .call(&bg, "windows.remove", vec![v(&window_id.to_string())])
            .is_ok());
        assert!(fx.host.tabs().get_window(window_id).is_none());
        assert!(fx
            .call(&bg, "tabs.get", vec![v("99999")])
            .error
            .unwrap()
            .contains("No tab with id"));
    }

    #[test]
    fn notifications_dispatch_model_and_hostile_cases() {
        let mut fx = fixture();
        let nid = install(
            &mut fx.registry,
            &manifest_mv3("Notifier", r#""notifications""#),
            "/ext/notifier",
        );
        let other = install(
            &mut fx.registry,
            &manifest_mv3("OtherNotifier", r#""notifications""#),
            "/ext/other-notifier",
        );
        let bg = ApiCaller::background(&nid);
        let bg_other = ApiCaller::background(&other);
        for event in [
            "notifications.onClosed",
            "notifications.onClicked",
            "notifications.onButtonClicked",
            "notifications.onPermissionLevelChanged",
        ] {
            fx.host.register_listener(&fx.registry, &bg, event).unwrap();
            fx.host
                .register_listener(&fx.registry, &bg_other, event)
                .unwrap();
        }
        // Permission gate: fixture extension lacks it.
        let denied = fx.call(
            &fx.bg(),
            "notifications.create",
            vec![v(
                r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M"}"#,
            )],
        );
        assert!(denied
            .error
            .unwrap()
            .contains("requires the \"notifications\" permission"));

        // Create with explicit id, buttons, priority.
        let created = fx.call(
            &bg,
            "notifications.create",
            vec![
                s("n1"),
                v(r#"{"type":"basic","iconUrl":"icon.png","title":"Hello","message":"World","contextMessage":"ctx","priority":2,"requireInteraction":true,"buttons":[{"title":"Open"},{"title":"Later","iconUrl":"later.png"}]}"#),
            ],
        );
        assert!(created.is_ok(), "{:?}", created.error);
        assert_eq!(created.value, Some(s("n1")));
        // Generated id when omitted / empty.
        let generated = fx.call(
            &bg,
            "notifications.create",
            vec![v(
                r#"{"type":"progress","iconUrl":"icon.png","title":"Up","message":"50%","progress":50}"#,
            )],
        );
        assert!(generated.is_ok(), "{:?}", generated.error);
        let generated_id = match generated.value.unwrap() {
            StorageValue::Str(id) => id,
            other => panic!("generated id not a string: {other:?}"),
        };
        assert!(!generated_id.is_empty() && generated_id != "n1");

        // getAll is per-extension isolated and shaped.
        let all = fx.call(&bg, "notifications.getAll", vec![]);
        let text = all.value.unwrap().to_canonical_json();
        assert!(text.contains("\"n1\"") && text.contains("Hello"), "{text}");
        assert!(text.contains(&generated_id), "{text}");
        let all_other = fx.call(&bg_other, "notifications.getAll", vec![]);
        assert_eq!(all_other.value.unwrap().to_canonical_json(), "{}");
        // Other extension cannot update/clear ours.
        assert_eq!(
            fx.call(
                &bg_other,
                "notifications.update",
                vec![s("n1"), v(r#"{"message":"hijack"}"#)]
            )
            .value,
            Some(StorageValue::Bool(false))
        );
        assert_eq!(
            fx.call(&bg_other, "notifications.clear", vec![s("n1")])
                .value,
            Some(StorageValue::Bool(false))
        );

        // Update merges, validates the merged whole.
        assert_eq!(
            fx.call(
                &bg,
                "notifications.update",
                vec![s("n1"), v(r#"{"message":"Updated","priority":-2}"#)]
            )
            .value,
            Some(StorageValue::Bool(true))
        );
        assert_eq!(
            fx.call(
                &bg,
                "notifications.update",
                vec![s("missing"), v(r#"{"message":"x"}"#)]
            )
            .value,
            Some(StorageValue::Bool(false))
        );
        // Progress update on a basic notification refuses.
        assert!(fx
            .call(
                &bg,
                "notifications.update",
                vec![s("n1"), v(r#"{"progress":10}"#)]
            )
            .error
            .is_some());
        // Type change refuses.
        assert!(fx
            .call(
                &bg,
                "notifications.update",
                vec![
                    s("n1"),
                    v(r#"{"type":"list","items":[{"title":"a","message":"b"}]}"#)
                ]
            )
            .error
            .is_some());

        // Hostile creates: each refuses whole, nothing stored.
        for bad in [
            r#"{"type":"basic","title":"T","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"icon.png","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"icon.png","title":"T"}"#,
            r#"{"iconUrl":"icon.png","title":"T","message":"M"}"#,
            r#"{"type":"bogus","iconUrl":"icon.png","title":"T","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"javascript:alert(1)","title":"T","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"https://evil.example/i.png","title":"T","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"../escape.png","title":"T","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M","priority":3}"#,
            r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M","priority":1.5}"#,
            r#"{"type":"progress","iconUrl":"icon.png","title":"T","message":"M","progress":101}"#,
            r#"{"type":"progress","iconUrl":"icon.png","title":"T","message":"M"}"#,
            r#"{"type":"list","iconUrl":"icon.png","title":"T","message":"M"}"#,
            r#"{"type":"image","iconUrl":"icon.png","title":"T","message":"M"}"#,
            r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M","imageUrl":"x.png"}"#,
            r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M","buttons":[{"title":"a"},{"title":"b"},{"title":"c"}]}"#,
            r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M","unknownKey":1}"#,
            "{\"type\":\"basic\",\"iconUrl\":\"icon.png\",\"title\":\"spoof\\u202etitle\",\"message\":\"M\"}",
        ] {
            let out = fx.call(&bg, "notifications.create", vec![s("bad"), v(bad)]);
            assert!(out.error.is_some(), "accepted hostile {bad}: {:?}", out.value);
        }
        let after = fx
            .call(&bg, "notifications.getAll", vec![])
            .value
            .unwrap()
            .to_canonical_json();
        assert!(!after.contains("\"bad\""), "{after}");

        // Replace on create with same id: onClosed byUser=false
        // planned for the owner only.
        let replaced = fx.call(
            &bg,
            "notifications.create",
            vec![
                s("n1"),
                v(r#"{"type":"basic","iconUrl":"icon.png","title":"New","message":"Again"}"#),
            ],
        );
        assert!(replaced.is_ok(), "{:?}", replaced.error);
        assert!(replaced.events.iter().any(|e| {
            e.event == "notifications.onClosed"
                && e.extension_id == nid
                && e.payload.to_canonical_json().contains("\"byUser\":false")
        }));
        assert!(replaced.events.iter().all(|e| e.extension_id == nid));

        // Shell click / button / close planning, owner only.
        let clicked = fx.host.notification_clicked(&fx.registry, &nid, "n1");
        assert_eq!(clicked.len(), 1);
        assert_eq!(clicked[0].event, "notifications.onClicked");
        // New notification has no buttons: button click refuses.
        assert!(fx
            .host
            .notification_button_clicked(&fx.registry, &nid, "n1", 0)
            .is_err());
        let closed = fx
            .host
            .notification_closed_by_user(&fx.registry, &nid, "n1");
        assert_eq!(closed.len(), 1);
        assert!(closed[0]
            .payload
            .to_canonical_json()
            .contains("\"byUser\":true"));
        assert!(fx
            .host
            .notification_closed_by_user(&fx.registry, &nid, "n1")
            .is_empty());

        // Permission level: granted default, denied suppresses
        // create (id returned, nothing stored) and clears
        // existing with onClosed + onPermissionLevelChanged.
        assert_eq!(
            fx.call(&bg, "notifications.getPermissionLevel", vec![])
                .value,
            Some(s("granted"))
        );
        let level_events = fx.host.set_notification_permission_level(
            &fx.registry,
            &nid,
            crate::extension_notifications::NotificationPermissionLevel::Denied,
        );
        assert!(level_events
            .iter()
            .any(|e| e.event == "notifications.onPermissionLevelChanged"));
        assert!(level_events
            .iter()
            .any(|e| e.event == "notifications.onClosed"));
        assert_eq!(
            fx.call(&bg, "notifications.getPermissionLevel", vec![])
                .value,
            Some(s("denied"))
        );
        let suppressed = fx.call(
            &bg,
            "notifications.create",
            vec![
                s("quiet"),
                v(r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M"}"#),
            ],
        );
        assert_eq!(suppressed.value, Some(s("quiet")));
        assert_eq!(
            fx.call(&bg, "notifications.getAll", vec![])
                .value
                .unwrap()
                .to_canonical_json(),
            "{}"
        );
        fx.host.set_notification_permission_level(
            &fx.registry,
            &nid,
            crate::extension_notifications::NotificationPermissionLevel::Granted,
        );

        // Clear returns was-present; persistence round-trips
        // through host state and rejects tampering whole.
        assert!(fx
            .call(
                &bg,
                "notifications.create",
                vec![
                    s("keep"),
                    v(r#"{"type":"list","iconUrl":"icon.png","title":"L","message":"M","items":[{"title":"a","message":"b"}]}"#),
                ],
            )
            .is_ok());
        let state = fx.host.save_state();
        let restored = ExtensionApiHost::from_state(&state).unwrap();
        assert_eq!(restored.notifications().count_for(&nid), 1);
        assert!(ExtensionApiHost::from_state(&format!("{state}junk")).is_err());
        assert_eq!(
            fx.call(&bg, "notifications.clear", vec![s("keep")]).value,
            Some(StorageValue::Bool(true))
        );
        assert_eq!(
            fx.call(&bg, "notifications.clear", vec![s("keep")]).value,
            Some(StorageValue::Bool(false))
        );
        // forget_extension drops notifications + permission.
        assert!(fx
            .call(
                &bg,
                "notifications.create",
                vec![
                    s("gone"),
                    v(r#"{"type":"basic","iconUrl":"icon.png","title":"T","message":"M"}"#),
                ],
            )
            .is_ok());
        fx.host.forget_extension(&nid);
        assert_eq!(fx.host.notifications().count_for(&nid), 0);
    fn web_navigation_dispatch_model_and_hostile_cases() {
        let mut fx = fixture();
        let id = install(
            &mut fx.registry,
            &manifest_mv3("Navigator", r#""webNavigation""#),
            "/ext/navigator",
        );
        let bg = ApiCaller::background(&id);
        // Filtered listener: only example.com https commits.
        fx.host
            .register_web_navigation_listener(
                &fx.registry,
                &bg,
                "webNavigation.onCommitted",
                Some(vec![v(
                    r#"{"hostSuffix":"example.com","schemes":["https"]}"#,
                )]),
            )
            .expect("filtered listener");
        fx.host
            .register_listener(&fx.registry, &bg, "webNavigation.onBeforeNavigate")
            .expect("listener");
        fx.host
            .register_listener(&fx.registry, &bg, "webNavigation.onCompleted")
            .expect("listener");
        let start = NavigationStart {
            tab_id: 7,
            frame_id: 0,
            parent_frame_id: -1,
            url: "https://example.com/start".into(),
            process_id: 42,
            time_ms: 20_000,
            document_id: None,
            incognito: false,
        };
        let events = fx
            .host
            .web_navigation_before_navigate(&fx.registry, start)
            .expect("before navigate");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "webNavigation.onBeforeNavigate");
        let committed = fx
            .host
            .web_navigation_committed(
                &fx.registry,
                7,
                0,
                "https://example.com/final",
                TransitionType::Typed,
                &[TransitionQualifier::FromAddressBar],
                20_100,
            )
            .expect("commit");
        assert_eq!(committed.len(), 1, "filter matches");
        assert!(committed[0]
            .payload
            .to_canonical_json()
            .contains("from_address_bar"));
        let frame = fx.call(
            &bg,
            "webNavigation.getFrame",
            vec![v(r#"{"tabId":7,"frameId":0}"#)],
        );
        assert!(frame.is_ok(), "{:?}", frame.error);
        let text = frame.value.unwrap().to_canonical_json();
        assert!(text.contains("example.com/final"), "{text}");
        assert!(text.contains("outermost_frame"), "{text}");
        let all = fx.call(&bg, "webNavigation.getAllFrames", vec![v(r#"{"tabId":7}"#)]);
        assert!(all.is_ok(), "{:?}", all.error);
        // Hostile: unknown keys, fractional ids, missing frame.
        assert!(fx
            .call(
                &bg,
                "webNavigation.getFrame",
                vec![v(r#"{"tabId":7,"frameId":0,"x":1}"#)]
            )
            .error
            .unwrap()
            .contains("unknown key"));
        assert!(fx
            .call(
                &bg,
                "webNavigation.getFrame",
                vec![v(r#"{"tabId":7.5,"frameId":0}"#)]
            )
            .error
            .is_some());
        let missing = fx.call(
            &bg,
            "webNavigation.getFrame",
            vec![v(r#"{"tabId":7,"frameId":99}"#)],
        assert!(outcome.is_ok(), "{:?}", outcome.error);
        assert_eq!(outcome.value, Some(s("root")));
        // Duplicate, MV3 onclick, unknown key, unknown context.
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"root","title":"Again"}"#)],
        )
        .error
        .unwrap()
        .contains("already exists"));
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"x","title":"X","onclick":true}"#)],
        )
        .error
        .unwrap()
        .contains("onClicked"));
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"x","title":"X","bogus":1}"#)],
        )
        .error
        .unwrap()
        .contains("unknown key"));
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"x","title":"X","contexts":["nope"]}"#)],
        )
        .error
        .unwrap()
        .contains("unknown menu context"));
        assert!(call(
            &mut host,
            "contextMenus.update",
            vec![s("root"), v(r#"{"enabled":false}"#)],
        )
        .is_ok());
        assert!(!host.menus().menus.get(&id, "root").unwrap().enabled);
        // commands.getAll registers manifest definitions.
        let outcome = call(&mut host, "commands.getAll", vec![]);
        assert!(outcome.is_ok(), "{:?}", outcome.error);
        let text = outcome.value.unwrap().to_canonical_json();
        assert!(text.contains("Ctrl+Shift+K"), "{text}");
        assert!(text.contains("Toggle thing"), "{text}");
        assert!(text.contains("_execute_action"), "{text}");
        // remove / removeAll, then persistence round-trip v2.
        assert!(call(&mut host, "contextMenus.remove", vec![s("root")]).is_ok());
        assert!(call(&mut host, "contextMenus.removeAll", vec![]).is_ok());
        assert!(call(
            &mut host,
            "contextMenus.create",
            vec![v(r#"{"id":"keep","title":"Keep"}"#)],
        )
        .is_ok());
        let state = host.save_state();
        assert!(state.starts_with("CRABBY-EXTENSION-API 3"));
        let loaded = ExtensionApiHost::from_state(&state).unwrap();
        assert!(loaded.menus().menus.get(&id, "keep").is_some());
        assert_eq!(
            loaded.menus().commands.get_all(&id)[0].shortcut.as_deref(),
            Some("Ctrl+Shift+K")
        );
        assert_eq!(missing.value, Some(StorageValue::Null));
    }

    #[test]
    fn downloads_dispatch_into_backing_model() {
        let mut fx = fixture();
        // Permission gate first: fixture has no downloads.
        let bg = fx.bg();
        let out = fx.call(&bg, "downloads.search", vec![v("{}")]);
        assert!(out.error.unwrap().contains("\"downloads\" permission"));

        let id = install(
            &mut fx.registry,
            &manifest_mv3(
                "Downloader",
                r#""downloads","downloads.open","downloads.ui""#,
            ),
            "/ext/downloader",
        );
        let bg = ApiCaller::background(&id);
        for event in [
            "downloads.onCreated",
            "downloads.onChanged",
            "downloads.onDeterminingFilename",
            "downloads.onErased",
        ] {
            fx.host
                .register_listener(&fx.registry, &bg, event)
                .expect("register download listener");
        }
        // download(): id value, created+determining events,
        // StartDownload plan.
        let out = fx.call(
            &bg,
            "downloads.download",
            vec![v(
                r#"{"url":"https://example.com/files/report.zip","filename":"docs/report.zip"}"#,
            )],
        );
        assert!(out.is_ok(), "{:?}", out.error);
        assert_eq!(out.value, Some(StorageValue::Num(1.0)));
        assert_eq!(out.events.len(), 2);
        assert_eq!(out.events[0].event, "downloads.onCreated");
        assert!(out.events[0]
            .payload
            .to_canonical_json()
            .contains(r#""byExtensionName":"Downloader""#));
        assert_eq!(out.events[1].event, "downloads.onDeterminingFilename");
        assert!(matches!(
            out.plan,
            Some(ApiPlan::StartDownload { download_id: 1, .. })
        ));
        // Hostile options refuse by name.
        for bad in [
            r#"{"url":"file:///etc/passwd"}"#,
            r#"{"url":"https://example.com/x.zip","filename":"../x.zip"}"#,
            r#"{"url":"https://example.com/x.zip","conflictAction":"bogus"}"#,
            r#"{"url":"https://example.com/x.zip","bogus":1}"#,
            r#"{"url":"https://example.com/x.zip","headers":[{"name":"Cookie","value":"a=b"}]}"#,
        ] {
            let out = fx.call(&bg, "downloads.download", vec![v(bad)]);
            assert!(out.error.is_some(), "must refuse {bad}");
        }
        // Filename arbitration through the shell hooks.
        fx.host
            .download_suggest_filename(
                &fx.registry,
                &id,
                1,
                "suggested.zip",
                FilenameConflictAction::Uniquify,
            )
            .unwrap();
        let (item, events) = fx
            .host
            .download_finalize_filename(&fx.registry, 1, Some("server.zip"))
            .unwrap();
        assert_eq!(item.filename, "suggested.zip");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "downloads.onChanged");
        // Pause/resume plans + delta events; shell completes.
        let out = fx.call(&bg, "downloads.pause", vec![StorageValue::Num(1.0)]);
        assert!(matches!(out.plan, Some(ApiPlan::PauseDownload { .. })));
        assert_eq!(out.events.len(), 1);
        let out = fx.call(&bg, "downloads.resume", vec![StorageValue::Num(1.0)]);
        assert!(matches!(out.plan, Some(ApiPlan::ResumeDownload { .. })));
        let events = fx
            .host
            .download_progress(&fx.registry, 1, 50, 100, None)
            .unwrap();
        assert_eq!(events.len(), 1, "totalBytes delta fires onChanged");
        fx.now += 1;
        let now = fx.now;
        let events = fx
            .host
            .download_complete(&fx.registry, 1, Some(100), Some("application/zip"), now)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0]
            .payload
            .to_canonical_json()
            .contains(r#""state":{"current":"complete","previous":"in_progress"}"#));
        // Search shaping + query validation.
        let out = fx.call(
            &bg,
            "downloads.search",
            vec![v(r#"{"state":"complete","filenameRegex":"\\.zip$"}"#)],
        );
        let text = out.value.unwrap().to_canonical_json();
        assert!(text.contains(r#""filename":"suggested.zip""#), "{text}");
        assert!(text.contains(r#""fileSize":100"#), "{text}");
        assert!(text.contains(r#""startTime":"1970-01-01T00:00:"#,), "{text}");
        let out = fx.call(
            &bg,
            "downloads.search",
            vec![v(r#"{"startedAfter":"not-a-time"}"#)],
        );
        assert!(out.error.unwrap().contains("ISO 8601"));
        // open/show/getFileIcon/setShelfEnabled plans.
        let out = fx.call(&bg, "downloads.open", vec![StorageValue::Num(1.0)]);
        assert!(matches!(out.plan, Some(ApiPlan::OpenDownload { .. })));
        let out = fx.call(&bg, "downloads.show", vec![StorageValue::Num(1.0)]);
        assert!(matches!(out.plan, Some(ApiPlan::ShowDownload { .. })));
        let out = fx.call(
            &bg,
            "downloads.getFileIcon",
            vec![StorageValue::Num(1.0), v(r#"{"size":16}"#)],
        );
        assert!(matches!(
            out.plan,
            Some(ApiPlan::DownloadFileIcon { size: 16, .. })
        ));
        let out = fx.call(
            &bg,
            "downloads.getFileIcon",
            vec![StorageValue::Num(1.0), v(r#"{"size":64}"#)],
        );
        assert!(out.error.unwrap().contains("16 or 32"));
        let out = fx.call(&bg, "downloads.showDefaultFolder", vec![]);
        assert!(matches!(
            out.plan,
            Some(ApiPlan::ShowDefaultDownloadFolder)
        ));
        let out = fx.call(
            &bg,
            "downloads.setShelfEnabled",
            vec![StorageValue::Bool(false)],
        );
        assert!(matches!(
            out.plan,
            Some(ApiPlan::SetDownloadShelf { enabled: false, .. })
        ));
        assert!(!fx.host.downloads().shelf_enabled(&id));
        // Dangerous download: acceptDanger prompt plan, then
        // shell resolution; open refused before acceptance.
        let out = fx.call(
            &bg,
            "downloads.download",
            vec![v(r#"{"url":"https://example.com/tool.exe","saveAs":true}"#)],
        );
        assert!(matches!(
            out.plan,
            Some(ApiPlan::DownloadFilenamePrompt { download_id: 2, .. })
        ));
        fx.now += 1;
        let now = fx.now;
        let (item, _) = fx
            .host
            .download_resolve_filename_prompt(&fx.registry, 2, Some("tool.exe"), now)
            .unwrap();
        assert_eq!(item.danger, DangerType::Uncommon);
        fx.now += 1;
        let now = fx.now;
        fx.host
            .download_complete(&fx.registry, 2, Some(5), None, now)
            .unwrap();
        let out = fx.call(&bg, "downloads.open", vec![StorageValue::Num(2.0)]);
        assert!(out.error.unwrap().contains("accept it before opening"));
        let out = fx.call(
            &bg,
            "downloads.acceptDanger",
            vec![StorageValue::Num(2.0)],
        );
        assert!(matches!(
            out.plan,
            Some(ApiPlan::AcceptDownloadDanger { .. })
        ));
        fx.now += 1;
        let now = fx.now;
        fx.host
            .download_resolve_accept_danger(&fx.registry, 2, true, now)
            .unwrap();
        let out = fx.call(&bg, "downloads.open", vec![StorageValue::Num(2.0)]);
        assert!(out.is_ok(), "{:?}", out.error);
        // removeFile + erase with onErased deliveries.
        let out = fx.call(
            &bg,
            "downloads.removeFile",
            vec![StorageValue::Num(1.0)],
        );
        assert!(matches!(
            out.plan,
            Some(ApiPlan::RemoveDownloadFile { .. })
        ));
        let out = fx.call(&bg, "downloads.erase", vec![v("{}")]);
        assert_eq!(
            out.value.unwrap().to_canonical_json(),
            "[2,1]",
            "newest first"
        );
        assert_eq!(out.events.len(), 2);
        assert!(out.events.iter().all(|e| e.event == "downloads.onErased"));
        // Persistence: history + shelf ride host state v3.
        let out = fx.call(
            &bg,
            "downloads.download",
            vec![v(r#"{"url":"https://example.com/keep.zip"}"#)],
        );
        assert!(out.is_ok());
        let state = fx.host.save_state();
        assert!(state.starts_with("CRABBY-EXTENSION-API 3"));
        let loaded = ExtensionApiHost::from_state(&state).unwrap();
        assert_eq!(loaded.downloads().len(), 1);
        assert!(!loaded.downloads().shelf_enabled(&id));
        let kept = loaded.downloads().items().next().unwrap();
        assert_eq!(kept.state, DownloadState::Interrupted);
        assert_eq!(kept.error, Some(InterruptReason::UserShutdown));
    }
}
