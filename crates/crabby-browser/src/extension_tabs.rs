//! `chrome.tabs` + `chrome.windows` (+ the `chrome.tabGroups`
//! records `tabs.group` creates) backing model: the window/tab
//! inventory an extension may read and mutate, with change
//! planning for every `tabs.*` / `windows.*` / `tabGroups.*`
//! event.
//!
//! Semantics modeled on Chrome's tabs/windows APIs:
//! - Windows carry type (normal/popup/panel/app/devtools),
//!   state (normal/minimized/maximized/fullscreen/
//!   locked-fullscreen), bounds, focus, incognito, and
//!   always-on-top. At most one window is focused; the
//!   last-focused window is remembered across focus loss
//!   (`windows.getLastFocused`), and `WINDOW_ID_NONE` (-1) /
//!   `WINDOW_ID_CURRENT` (-2) resolve as Chrome's constants.
//! - Tabs carry window, contiguous index, url/pendingUrl,
//!   title, favIconUrl, status (loading/complete), active,
//!   highlighted, pinned, audible, mutedInfo, discarded,
//!   autoDiscardable, groupId, openerTabId, incognito
//!   (inherited from the window), size, lastAccessed, a
//!   per-tab zoom factor/settings, and back/forward stacks
//!   behind `tabs.goBack`/`goForward`. Pinned tabs always
//!   precede unpinned tabs; exactly one tab per non-empty
//!   window is active and the active tab is always
//!   highlighted. Closing the last tab closes its window;
//!   closing the active tab activates a neighbour. Tabs
//!   cannot move between incognito and normal windows, and
//!   pinned tabs cannot be grouped (both Chrome rules).
//! - Mutations are atomic: every named tab/window is
//!   validated before anything changes, and each mutation
//!   returns the event records it caused (created/updated
//!   with a change-info diff/moved/activated/highlighted/
//!   detached/attached/removed/replaced/zoom-change, window
//!   created/removed/focus-changed/bounds-changed, group
//!   created/updated/removed/moved) for the dispatch layer
//!   to gate per listener extension. The shell feeds real
//!   navigation back through `mark_tab_loaded` /
//!   `shell_update_tab` / focus and bounds updates, which
//!   plan the same events.
//! - Query filters cover active/pinned/highlighted/
//!   discarded/autoDiscardable/muted/audible/status/title
//!   (glob)/url (match-pattern-ish glob list)/windowId/
//!   windowType/index/groupId/currentWindow/
//!   lastFocusedWindow. Sensitive fields (url/title/
//!   favIconUrl/pendingUrl) are shaped by the dispatch
//!   layer, which owns permission checks; this model is the
//!   browser-global inventory.
//! - Persistence is bounded and re-validated whole on load
//!   (duplicate IDs, index contiguity, pinned ordering, one
//!   active tab per window, group references, caps, and
//!   next-ID monotonicity are all re-checked; a hostile line
//!   refuses the whole state). Incognito windows/tabs/groups
//!   are never written.
//!
//! Honest scope: this is the inventory/decision model. The
//! API host owns it and exposes it for the shell to adopt
//! and seed from real windows; live window/tab adoption,
//! pixel capture (`tabs.captureVisibleTab`), language
//! detection (`tabs.detectLanguage`), MV2 script/CSS
//! injection (`tabs.executeScript` and friends, superseded
//! by `chrome.scripting`), and executing extension code
//! remain owed. Print/save-as-PDF/reader-mode are planned
//! shell actions, not performed here.

use std::collections::{BTreeMap, BTreeSet};

/// Chrome's `chrome.windows.WINDOW_ID_NONE`.
pub const WINDOW_ID_NONE: i64 = -1;
/// Chrome's `chrome.windows.WINDOW_ID_CURRENT`.
pub const WINDOW_ID_CURRENT: i64 = -2;
/// Chrome's `chrome.tabs.TAB_ID_NONE`.
pub const TAB_ID_NONE: i64 = -1;
/// Chrome's `chrome.tabGroups.TAB_GROUP_ID_NONE`.
pub const TAB_GROUP_ID_NONE: i64 = -1;

/// Windows kept in the inventory (labeled subset cap).
pub const MAX_TAB_WINDOWS: usize = 256;
/// Tabs kept across all windows (labeled subset cap).
pub const MAX_INVENTORY_TABS: usize = 4_096;
/// Tab groups kept across all windows (labeled subset cap).
pub const MAX_TAB_GROUPS: usize = 1_024;
/// Tab URL length cap (labeled subset cap).
pub const MAX_TAB_URL_CHARS: usize = 8_192;
/// Tab title / group title length cap (labeled subset cap).
pub const MAX_TAB_TITLE_CHARS: usize = 1_024;
/// Back/forward stack depth per tab (labeled subset cap).
pub const MAX_TAB_NAV_STACK: usize = 128;
/// Persisted inventory size cap.
pub const MAX_TABS_STATE_BYTES: usize = 4 * 1024 * 1024;
/// Default zoom factor when none is set.
pub const DEFAULT_ZOOM_FACTOR: f64 = 1.0;

// ---------------------------------------------------------------- records

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowType {
    Normal,
    Popup,
    Panel,
    App,
    DevTools,
}

impl WindowType {
    pub fn label(self) -> &'static str {
        match self {
            WindowType::Normal => "normal",
            WindowType::Popup => "popup",
            WindowType::Panel => "panel",
            WindowType::App => "app",
            WindowType::DevTools => "devtools",
        }
    }
    pub fn parse(label: &str) -> Option<WindowType> {
        Some(match label {
            "normal" => WindowType::Normal,
            "popup" => WindowType::Popup,
            "panel" => WindowType::Panel,
            "app" => WindowType::App,
            "devtools" => WindowType::DevTools,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowState {
    Normal,
    Minimized,
    Maximized,
    Fullscreen,
    LockedFullscreen,
}

impl WindowState {
    pub fn label(self) -> &'static str {
        match self {
            WindowState::Normal => "normal",
            WindowState::Minimized => "minimized",
            WindowState::Maximized => "maximized",
            WindowState::Fullscreen => "fullscreen",
            WindowState::LockedFullscreen => "locked-fullscreen",
        }
    }
    pub fn parse(label: &str) -> Option<WindowState> {
        Some(match label {
            "normal" => WindowState::Normal,
            "minimized" => WindowState::Minimized,
            "maximized" => WindowState::Maximized,
            "fullscreen" => WindowState::Fullscreen,
            "locked-fullscreen" => WindowState::LockedFullscreen,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabStatus {
    Loading,
    Complete,
}

impl TabStatus {
    pub fn label(self) -> &'static str {
        match self {
            TabStatus::Loading => "loading",
            TabStatus::Complete => "complete",
        }
    }
    pub fn parse(label: &str) -> Option<TabStatus> {
        Some(match label {
            "loading" => TabStatus::Loading,
            "complete" => TabStatus::Complete,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupColor {
    Grey,
    Blue,
    Red,
    Yellow,
    Green,
    Pink,
    Purple,
    Cyan,
    Orange,
}

impl GroupColor {
    pub fn label(self) -> &'static str {
        match self {
            GroupColor::Grey => "grey",
            GroupColor::Blue => "blue",
            GroupColor::Red => "red",
            GroupColor::Yellow => "yellow",
            GroupColor::Green => "green",
            GroupColor::Pink => "pink",
            GroupColor::Purple => "purple",
            GroupColor::Cyan => "cyan",
            GroupColor::Orange => "orange",
        }
    }
    pub fn parse(label: &str) -> Option<GroupColor> {
        Some(match label {
            "grey" => GroupColor::Grey,
            "blue" => GroupColor::Blue,
            "red" => GroupColor::Red,
            "yellow" => GroupColor::Yellow,
            "green" => GroupColor::Green,
            "pink" => GroupColor::Pink,
            "purple" => GroupColor::Purple,
            "cyan" => GroupColor::Cyan,
            "orange" => GroupColor::Orange,
            _ => return None,
        })
    }
}

/// One window in the inventory (`chrome.windows.Window`
/// without its `tabs` array, which shaping adds on request).
#[derive(Clone, Debug, PartialEq)]
pub struct ExtWindow {
    pub id: i64,
    pub focused: bool,
    pub top: i64,
    pub left: i64,
    pub width: i64,
    pub height: i64,
    pub incognito: bool,
    pub window_type: WindowType,
    pub state: WindowState,
    pub always_on_top: bool,
}

/// `chrome.tabs.MutedInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MutedInfo {
    pub muted: bool,
    /// "user", "capture", or "extension" when known.
    pub reason: Option<String>,
    pub extension_id: Option<String>,
}

/// `chrome.tabs.ZoomSettings`.
#[derive(Clone, Debug, PartialEq)]
pub struct ZoomSettings {
    /// "automatic", "manual", or "disabled".
    pub mode: String,
    /// "per-origin" or "per-tab".
    pub scope: String,
    pub default_zoom_factor: f64,
}

impl Default for ZoomSettings {
    fn default() -> Self {
        ZoomSettings {
            mode: "automatic".into(),
            scope: "per-origin".into(),
            default_zoom_factor: DEFAULT_ZOOM_FACTOR,
        }
    }
}

/// One tab in the inventory (`chrome.tabs.Tab` plus the
/// model-only navigation stacks and zoom the dispatch layer
/// does not shape into the Tab object).
#[derive(Clone, Debug, PartialEq)]
pub struct ExtTab {
    pub id: i64,
    pub window_id: i64,
    pub index: i64,
    pub url: String,
    pub pending_url: Option<String>,
    pub title: String,
    pub fav_icon_url: Option<String>,
    pub status: TabStatus,
    pub active: bool,
    pub highlighted: bool,
    pub pinned: bool,
    pub audible: bool,
    pub muted_info: MutedInfo,
    pub discarded: bool,
    pub auto_discardable: bool,
    pub group_id: i64,
    pub opener_tab_id: Option<i64>,
    pub incognito: bool,
    pub width: i64,
    pub height: i64,
    pub last_accessed_ms: u64,
    pub zoom_factor: f64,
    pub zoom_settings: ZoomSettings,
    pub back_stack: Vec<String>,
    pub forward_stack: Vec<String>,
    pub reload_count: u64,
}

impl ExtTab {
    fn blank(id: i64, window_id: i64, incognito: bool, now_ms: u64) -> ExtTab {
        ExtTab {
            id,
            window_id,
            index: 0,
            url: "about:blank".into(),
            pending_url: None,
            title: String::new(),
            fav_icon_url: None,
            status: TabStatus::Complete,
            active: false,
            highlighted: false,
            pinned: false,
            audible: false,
            muted_info: MutedInfo::default(),
            discarded: false,
            auto_discardable: true,
            group_id: TAB_GROUP_ID_NONE,
            opener_tab_id: None,
            incognito,
            width: 0,
            height: 0,
            last_accessed_ms: now_ms,
            zoom_factor: DEFAULT_ZOOM_FACTOR,
            zoom_settings: ZoomSettings::default(),
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            reload_count: 0,
        }
    }
}

/// One tab group (`chrome.tabGroups.TabGroup`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtTabGroup {
    pub id: i64,
    pub window_id: i64,
    pub title: String,
    pub color: GroupColor,
    pub collapsed: bool,
}

/// The `changeInfo` of `tabs.onUpdated`: only fields that
/// actually changed are `Some`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TabChangeInfo {
    pub status: Option<TabStatus>,
    pub url: Option<String>,
    pub pinned: Option<bool>,
    pub audible: Option<bool>,
    pub muted_info: Option<MutedInfo>,
    pub fav_icon_url: Option<String>,
    pub title: Option<String>,
    pub discarded: Option<bool>,
    pub auto_discardable: Option<bool>,
    pub group_id: Option<i64>,
}

impl TabChangeInfo {
    pub fn is_empty(&self) -> bool {
        *self == TabChangeInfo::default()
    }
}

/// One planned event record. The dispatch layer turns these
/// into per-listener deliveries, gating incognito visibility
/// and sensitive Tab fields per extension.
#[derive(Clone, Debug, PartialEq)]
pub enum TabWindowEvent {
    TabCreated(ExtTab),
    TabUpdated {
        tab_id: i64,
        change: TabChangeInfo,
        tab: ExtTab,
    },
    TabMoved {
        tab_id: i64,
        window_id: i64,
        from_index: i64,
        to_index: i64,
    },
    TabActivated {
        tab_id: i64,
        window_id: i64,
    },
    TabHighlighted {
        window_id: i64,
        tab_ids: Vec<i64>,
    },
    TabDetached {
        tab_id: i64,
        old_window_id: i64,
        old_position: i64,
    },
    TabAttached {
        tab_id: i64,
        new_window_id: i64,
        new_position: i64,
    },
    TabRemoved {
        tab_id: i64,
        window_id: i64,
        is_window_closing: bool,
    },
    TabReplaced {
        added_tab_id: i64,
        removed_tab_id: i64,
    },
    TabZoomChange {
        tab_id: i64,
        old_zoom_factor: f64,
        new_zoom_factor: f64,
        zoom_settings: ZoomSettings,
    },
    WindowCreated(ExtWindow),
    WindowRemoved {
        window_id: i64,
    },
    WindowFocusChanged {
        window_id: i64,
    },
    WindowBoundsChanged(ExtWindow),
    GroupCreated(ExtTabGroup),
    GroupUpdated(ExtTabGroup),
    GroupRemoved(ExtTabGroup),
    GroupMoved(ExtTabGroup),
}

impl TabWindowEvent {
    /// The dotted event name listeners register for.
    pub fn label(&self) -> &'static str {
        match self {
            TabWindowEvent::TabCreated(_) => "tabs.onCreated",
            TabWindowEvent::TabUpdated { .. } => "tabs.onUpdated",
            TabWindowEvent::TabMoved { .. } => "tabs.onMoved",
            TabWindowEvent::TabActivated { .. } => "tabs.onActivated",
            TabWindowEvent::TabHighlighted { .. } => "tabs.onHighlighted",
            TabWindowEvent::TabDetached { .. } => "tabs.onDetached",
            TabWindowEvent::TabAttached { .. } => "tabs.onAttached",
            TabWindowEvent::TabRemoved { .. } => "tabs.onRemoved",
            TabWindowEvent::TabReplaced { .. } => "tabs.onReplaced",
            TabWindowEvent::TabZoomChange { .. } => "tabs.onZoomChange",
            TabWindowEvent::WindowCreated(_) => "windows.onCreated",
            TabWindowEvent::WindowRemoved { .. } => "windows.onRemoved",
            TabWindowEvent::WindowFocusChanged { .. } => "windows.onFocusChanged",
            TabWindowEvent::WindowBoundsChanged(_) => "windows.onBoundsChanged",
            TabWindowEvent::GroupCreated(_) => "tabGroups.onCreated",
            TabWindowEvent::GroupUpdated(_) => "tabGroups.onUpdated",
            TabWindowEvent::GroupRemoved(_) => "tabGroups.onRemoved",
            TabWindowEvent::GroupMoved(_) => "tabGroups.onMoved",
        }
    }

    /// Whether the event concerns an incognito window/tab
    /// (dispatch hides those from extensions without
    /// incognito access). Removed records carry the flag
    /// captured before removal via the tab/window snapshot
    /// variants; bare-ID removals are resolved by the caller
    /// passing through `incognito_hint` on the store side —
    /// here they report `false` and the dispatch layer
    /// consults its pre-mutation snapshot instead.
    pub fn incognito(&self) -> bool {
        match self {
            TabWindowEvent::TabCreated(tab) => tab.incognito,
            TabWindowEvent::TabUpdated { tab, .. } => tab.incognito,
            TabWindowEvent::WindowCreated(window) => window.incognito,
            TabWindowEvent::WindowBoundsChanged(window) => window.incognito,
            _ => false,
        }
    }
}

/// A mutation result plus the events it caused.
#[derive(Clone, Debug, PartialEq)]
pub struct TabsMutation<T> {
    pub value: T,
    pub events: Vec<TabWindowEvent>,
}

// ---------------------------------------------------------------- inputs

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CreateTabProps {
    pub window_id: Option<i64>,
    pub index: Option<i64>,
    pub url: Option<String>,
    /// Chrome default: true.
    pub active: Option<bool>,
    pub pinned: bool,
    pub opener_tab_id: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpdateTabProps {
    pub url: Option<String>,
    pub active: Option<bool>,
    pub highlighted: Option<bool>,
    pub pinned: Option<bool>,
    pub muted: Option<bool>,
    /// Outer `Some` sets/clears the opener.
    pub opener_tab_id: Option<Option<i64>>,
    pub auto_discardable: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CreateWindowProps {
    pub urls: Vec<String>,
    pub tab_id: Option<i64>,
    pub incognito: bool,
    pub window_type: Option<WindowType>,
    /// Chrome default: true.
    pub focused: Option<bool>,
    pub top: Option<i64>,
    pub left: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub state: Option<WindowState>,
    pub set_self_as_opener: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UpdateWindowProps {
    pub focused: Option<bool>,
    pub draw_attention: Option<bool>,
    pub state: Option<WindowState>,
    pub top: Option<i64>,
    pub left: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TabQuery {
    pub active: Option<bool>,
    pub pinned: Option<bool>,
    pub highlighted: Option<bool>,
    pub discarded: Option<bool>,
    pub auto_discardable: Option<bool>,
    pub muted: Option<bool>,
    pub audible: Option<bool>,
    pub status: Option<TabStatus>,
    pub title: Option<String>,
    pub urls: Vec<String>,
    pub window_id: Option<i64>,
    pub window_type: Option<WindowType>,
    pub index: Option<i64>,
    pub group_id: Option<i64>,
    pub current_window: bool,
    pub last_focused_window: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupQuery {
    pub window_id: Option<i64>,
    pub title: Option<String>,
    pub color: Option<GroupColor>,
    pub collapsed: Option<bool>,
}

// ---------------------------------------------------------------- validation

/// Validate a URL a tab may be created/updated to. Script
/// schemes and credential-bearing authorities refuse by
/// name; the shell never navigates to them from here.
pub fn validate_tab_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("tab URL must not be empty".into());
    }
    if url.chars().count() > MAX_TAB_URL_CHARS {
        return Err(format!("tab URL exceeds {MAX_TAB_URL_CHARS} characters"));
    }
    if url.chars().any(|c| c.is_control() || c == ' ') {
        return Err("tab URL contains control characters or spaces".into());
    }
    let lower = url.to_ascii_lowercase();
    for scheme in ["javascript:", "vbscript:", "data:text/html"] {
        if lower.starts_with(scheme) {
            return Err(format!("tab URL scheme \"{scheme}\" is refused"));
        }
    }
    let Some((scheme, rest)) = url.split_once(':') else {
        return Err(format!("tab URL \"{url}\" has no scheme"));
    };
    let scheme_ok = !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok {
        return Err(format!("tab URL \"{url}\" has an invalid scheme"));
    }
    if let Some(authority) = rest.strip_prefix("//") {
        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err("tab URL must not carry credentials".into());
        }
        if authority.is_empty() && matches!(scheme, "http" | "https" | "ftp" | "ws" | "wss") {
            return Err(format!("tab URL \"{url}\" has no host"));
        }
    }
    Ok(())
}

fn validate_title(title: &str, what: &str) -> Result<(), String> {
    if title.chars().count() > MAX_TAB_TITLE_CHARS {
        return Err(format!("{what} exceeds {MAX_TAB_TITLE_CHARS} characters"));
    }
    if title.chars().any(|c| c.is_control()) {
        return Err(format!("{what} contains control characters"));
    }
    Ok(())
}

fn validate_bounds(
    top: Option<i64>,
    left: Option<i64>,
    width: Option<i64>,
    height: Option<i64>,
) -> Result<(), String> {
    for (name, value) in [("top", top), ("left", left)] {
        if let Some(value) = value {
            if !(-100_000..=100_000).contains(&value) {
                return Err(format!("window {name} {value} is out of range"));
            }
        }
    }
    for (name, value) in [("width", width), ("height", height)] {
        if let Some(value) = value {
            if !(1..=100_000).contains(&value) {
                return Err(format!("window {name} {value} is out of range"));
            }
        }
    }
    Ok(())
}

/// Glob match with `*` as the only wildcard (Chrome title
/// patterns and the match-pattern-ish URL filters).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob_at(&pattern, 0, &text, 0)
}

fn glob_at(pattern: &[char], mut p: usize, text: &[char], mut t: usize) -> bool {
    while p < pattern.len() {
        if pattern[p] == '*' {
            while p < pattern.len() && pattern[p] == '*' {
                p += 1;
            }
            if p == pattern.len() {
                return true;
            }
            for skip in t..=text.len() {
                if glob_at(pattern, p, text, skip) {
                    return true;
                }
            }
            return false;
        }
        if t >= text.len() || pattern[p] != text[t] {
            return false;
        }
        p += 1;
        t += 1;
    }
    t == text.len()
}

/// Whether a query URL pattern matches a tab URL. Supports
/// Chrome match-pattern shapes (`*://*.example.com/*`,
/// `https://example.com/*`, `<all_urls>`) and plain globs.
pub fn tab_url_matches(pattern: &str, url: &str) -> bool {
    if pattern == "<all_urls>" {
        return true;
    }
    if glob_match(pattern, url) {
        return true;
    }
    // Match-pattern scheme `*` means http/https only.
    if let Some(rest) = pattern.strip_prefix("*://") {
        for scheme in ["http://", "https://"] {
            if glob_match(&format!("{scheme}{rest}"), url) {
                return true;
            }
        }
    }
    // `*.example.com` host also matches the bare domain.
    if let Some(pos) = pattern.find("://*.") {
        let bare = format!("{}://{}", &pattern[..pos], &pattern[pos + 5..]);
        if glob_match(&bare, url) || tab_url_matches(&bare, url) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------- store

/// The browser-global window/tab/group inventory.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExtensionTabs {
    windows: BTreeMap<i64, ExtWindow>,
    tabs: BTreeMap<i64, ExtTab>,
    groups: BTreeMap<i64, ExtTabGroup>,
    next_window_id: i64,
    next_tab_id: i64,
    next_group_id: i64,
    focused_window_id: Option<i64>,
    last_focused_window_id: Option<i64>,
}

impl ExtensionTabs {
    pub fn new() -> ExtensionTabs {
        ExtensionTabs {
            next_window_id: 1,
            next_tab_id: 1,
            next_group_id: 1,
            ..ExtensionTabs::default()
        }
    }

    pub fn window_count(&self) -> usize {
        self.windows.len()
    }
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
    pub fn get_window(&self, window_id: i64) -> Option<&ExtWindow> {
        self.windows.get(&window_id)
    }
    pub fn get_tab(&self, tab_id: i64) -> Option<&ExtTab> {
        self.tabs.get(&tab_id)
    }
    pub fn get_group(&self, group_id: i64) -> Option<&ExtTabGroup> {
        self.groups.get(&group_id)
    }
    pub fn windows(&self) -> Vec<ExtWindow> {
        self.windows.values().cloned().collect()
    }
    pub fn tabs(&self) -> Vec<ExtTab> {
        let mut tabs: Vec<ExtTab> = self.tabs.values().cloned().collect();
        tabs.sort_by_key(|t| (t.window_id, t.index));
        tabs
    }
    pub fn groups(&self) -> Vec<ExtTabGroup> {
        self.groups.values().cloned().collect()
    }
    pub fn tabs_in_window(&self, window_id: i64) -> Vec<ExtTab> {
        let mut tabs: Vec<ExtTab> = self
            .tabs
            .values()
            .filter(|t| t.window_id == window_id)
            .cloned()
            .collect();
        tabs.sort_by_key(|t| t.index);
        tabs
    }
    pub fn focused_window_id(&self) -> Option<i64> {
        self.focused_window_id
    }
    pub fn last_focused_window_id(&self) -> Option<i64> {
        self.last_focused_window_id
            .filter(|id| self.windows.contains_key(id))
            .or(self.focused_window_id)
    }

    /// Resolve `WINDOW_ID_CURRENT` against a caller window
    /// (falling back to focused/last-focused), passing real
    /// IDs through.
    pub fn resolve_window_id(&self, window_id: i64, current: Option<i64>) -> Option<i64> {
        if window_id == WINDOW_ID_CURRENT {
            current
                .filter(|id| self.windows.contains_key(id))
                .or(self.focused_window_id)
                .or_else(|| self.last_focused_window_id())
        } else if window_id == WINDOW_ID_NONE {
            None
        } else {
            Some(window_id)
        }
    }

    fn require_window(&self, window_id: i64) -> Result<&ExtWindow, String> {
        self.windows
            .get(&window_id)
            .ok_or_else(|| format!("No window with id: {window_id}."))
    }
    fn require_tab(&self, tab_id: i64) -> Result<&ExtTab, String> {
        self.tabs
            .get(&tab_id)
            .ok_or_else(|| format!("No tab with id: {tab_id}."))
    }

    /// Reassign contiguous indices in one window, pinned
    /// tabs first, preserving relative order within each
    /// region. Returns tab IDs whose index changed.
    fn reindex(&mut self, window_id: i64) -> Vec<(i64, i64, i64)> {
        let mut order: Vec<(i64, bool, i64)> = self
            .tabs
            .values()
            .filter(|t| t.window_id == window_id)
            .map(|t| (t.id, t.pinned, t.index))
            .collect();
        order.sort_by_key(|(_, pinned, index)| (!pinned, *index));
        let mut changed = Vec::new();
        for (position, (tab_id, _, old_index)) in order.iter().enumerate() {
            let new_index = position as i64;
            if *old_index != new_index {
                changed.push((*tab_id, *old_index, new_index));
            }
            if let Some(tab) = self.tabs.get_mut(tab_id) {
                tab.index = new_index;
            }
        }
        changed
    }

    /// Enforce one active tab (highlighted) in a window,
    /// activating `prefer` or the first tab when needed.
    /// Returns the newly activated tab ID, if activation
    /// changed.
    fn ensure_active(&mut self, window_id: i64, prefer: Option<i64>) -> Option<i64> {
        let tabs = self.tabs_in_window(window_id);
        if tabs.is_empty() {
            return None;
        }
        let current_active = tabs.iter().find(|t| t.active).map(|t| t.id);
        let target = prefer
            .filter(|id| tabs.iter().any(|t| t.id == *id))
            .or(current_active)
            .unwrap_or(tabs[0].id);
        for tab in self.tabs.values_mut().filter(|t| t.window_id == window_id) {
            tab.active = tab.id == target;
            if tab.active {
                tab.highlighted = true;
            }
        }
        if current_active == Some(target) {
            None
        } else {
            Some(target)
        }
    }

    fn set_focus(&mut self, window_id: Option<i64>, events: &mut Vec<TabWindowEvent>) {
        if self.focused_window_id == window_id {
            if let Some(id) = window_id {
                self.last_focused_window_id = Some(id);
            }
            return;
        }
        self.focused_window_id = window_id;
        for window in self.windows.values_mut() {
            window.focused = Some(window.id) == window_id;
        }
        if let Some(id) = window_id {
            self.last_focused_window_id = Some(id);
        }
        events.push(TabWindowEvent::WindowFocusChanged {
            window_id: window_id.unwrap_or(WINDOW_ID_NONE),
        });
    }

    /// Remove a window and its tabs/groups without focus
    /// fallback; callers add focus handling. Returns removed
    /// tab IDs in index order.
    fn remove_window_inner(
        &mut self,
        window_id: i64,
        events: &mut Vec<TabWindowEvent>,
    ) -> Vec<i64> {
        let tab_ids: Vec<i64> = self
            .tabs_in_window(window_id)
            .iter()
            .map(|t| t.id)
            .collect();
        for tab_id in &tab_ids {
            self.tabs.remove(tab_id);
            events.push(TabWindowEvent::TabRemoved {
                tab_id: *tab_id,
                window_id,
                is_window_closing: true,
            });
        }
        let group_ids: Vec<i64> = self
            .groups
            .values()
            .filter(|g| g.window_id == window_id)
            .map(|g| g.id)
            .collect();
        for group_id in group_ids {
            if let Some(group) = self.groups.remove(&group_id) {
                events.push(TabWindowEvent::GroupRemoved(group));
            }
        }
        self.windows.remove(&window_id);
        if self.focused_window_id == Some(window_id) {
            self.focused_window_id = None;
        }
        if self.last_focused_window_id == Some(window_id) {
            self.last_focused_window_id = None;
        }
        events.push(TabWindowEvent::WindowRemoved { window_id });
        tab_ids
    }

    fn focus_fallback(&mut self, events: &mut Vec<TabWindowEvent>) {
        if self.focused_window_id.is_none() {
            if let Some(id) = self.windows.keys().next().copied() {
                self.set_focus(Some(id), events);
            }
        }
    }

    // ------------------------------------------------------------ seeding

    /// Replace the whole inventory with a shell-supplied
    /// snapshot, validated whole: caps, duplicate IDs, tab/
    /// group window references, incognito consistency,
    /// contiguous indices, pinned ordering, exactly one
    /// active (highlighted) tab per non-empty window, and
    /// group membership within one window. Next IDs advance
    /// past every seeded ID. This is how the shell adopts
    /// real windows and how tests seed the inventory.
    pub fn seed(
        &mut self,
        windows: Vec<ExtWindow>,
        tabs: Vec<ExtTab>,
        groups: Vec<ExtTabGroup>,
    ) -> Result<(), String> {
        let mut next = ExtensionTabs::new();
        if windows.len() > MAX_TAB_WINDOWS {
            return Err(format!("seed exceeds {MAX_TAB_WINDOWS} windows"));
        }
        if tabs.len() > MAX_INVENTORY_TABS {
            return Err(format!("seed exceeds {MAX_INVENTORY_TABS} tabs"));
        }
        if groups.len() > MAX_TAB_GROUPS {
            return Err(format!("seed exceeds {MAX_TAB_GROUPS} groups"));
        }
        for window in windows {
            if window.id <= 0 {
                return Err(format!("seed window id {} is not positive", window.id));
            }
            validate_bounds(
                Some(window.top),
                Some(window.left),
                Some(window.width.max(1)),
                Some(window.height.max(1)),
            )?;
            if next.windows.insert(window.id, window).is_some() {
                return Err("seed has a duplicate window id".into());
            }
        }
        for group in groups {
            if group.id <= 0 {
                return Err(format!("seed group id {} is not positive", group.id));
            }
            validate_title(&group.title, "group title")?;
            if !next.windows.contains_key(&group.window_id) {
                return Err(format!(
                    "seed group {} names missing window {}",
                    group.id, group.window_id
                ));
            }
            if next.groups.insert(group.id, group).is_some() {
                return Err("seed has a duplicate group id".into());
            }
        }
        for tab in tabs {
            if tab.id <= 0 {
                return Err(format!("seed tab id {} is not positive", tab.id));
            }
            validate_tab_url(&tab.url)?;
            if let Some(pending) = &tab.pending_url {
                validate_tab_url(pending)?;
            }
            validate_title(&tab.title, "tab title")?;
            let window = next.windows.get(&tab.window_id).ok_or_else(|| {
                format!("seed tab {} names missing window {}", tab.id, tab.window_id)
            })?;
            if tab.incognito != window.incognito {
                return Err(format!(
                    "seed tab {} incognito flag disagrees with its window",
                    tab.id
                ));
            }
            if tab.group_id != TAB_GROUP_ID_NONE {
                let group = next.groups.get(&tab.group_id).ok_or_else(|| {
                    format!("seed tab {} names missing group {}", tab.id, tab.group_id)
                })?;
                if group.window_id != tab.window_id {
                    return Err(format!("seed tab {} group is in another window", tab.id));
                }
                if tab.pinned {
                    return Err(format!("seed tab {} is pinned and grouped", tab.id));
                }
            }
            if !(0.0..=5.0).contains(&tab.zoom_factor) || tab.zoom_factor == 0.0 {
                return Err(format!("seed tab {} zoom factor out of range", tab.id));
            }
            if next.tabs.insert(tab.id, tab).is_some() {
                return Err("seed has a duplicate tab id".into());
            }
        }
        for window in next.windows.values() {
            let tabs = next.tabs_in_window(window.id);
            for (position, tab) in tabs.iter().enumerate() {
                if tab.index != position as i64 {
                    return Err(format!(
                        "seed window {} tab indices are not contiguous",
                        window.id
                    ));
                }
            }
            let pinned_count = tabs.iter().take_while(|t| t.pinned).count();
            if tabs[pinned_count..].iter().any(|t| t.pinned) {
                return Err(format!(
                    "seed window {} has a pinned tab after unpinned tabs",
                    window.id
                ));
            }
            let active: Vec<&ExtTab> = tabs.iter().filter(|t| t.active).collect();
            if !tabs.is_empty() && active.len() != 1 {
                return Err(format!(
                    "seed window {} must have exactly one active tab",
                    window.id
                ));
            }
            if active.iter().any(|t| !t.highlighted) {
                return Err(format!(
                    "seed window {} active tab is not highlighted",
                    window.id
                ));
            }
        }
        let focused: Vec<i64> = next
            .windows
            .values()
            .filter(|w| w.focused)
            .map(|w| w.id)
            .collect();
        if focused.len() > 1 {
            return Err("seed has more than one focused window".into());
        }
        next.focused_window_id = focused.first().copied();
        next.last_focused_window_id = next.focused_window_id;
        next.next_window_id = next.windows.keys().max().map(|id| id + 1).unwrap_or(1);
        next.next_tab_id = next.tabs.keys().max().map(|id| id + 1).unwrap_or(1);
        next.next_group_id = next.groups.keys().max().map(|id| id + 1).unwrap_or(1);
        *self = next;
        Ok(())
    }

    // ------------------------------------------------------------ windows

    pub fn create_window(
        &mut self,
        props: &CreateWindowProps,
        now_ms: u64,
    ) -> Result<TabsMutation<ExtWindow>, String> {
        if self.windows.len() >= MAX_TAB_WINDOWS {
            return Err(format!("window cap exceeded ({MAX_TAB_WINDOWS})"));
        }
        validate_bounds(props.top, props.left, props.width, props.height)?;
        for url in &props.urls {
            validate_tab_url(url)?;
        }
        if props.tab_id.is_some() && !props.urls.is_empty() {
            return Err("windows.create takes either tabId or url, not both".into());
        }
        let moved_tab = match props.tab_id {
            Some(tab_id) => Some(self.require_tab(tab_id)?.clone()),
            None => None,
        };
        if let Some(tab) = &moved_tab {
            if tab.incognito != props.incognito {
                return Err(
                    "windows.create cannot move a tab between incognito and normal windows".into(),
                );
            }
        }
        let new_tab_count = if moved_tab.is_some() {
            0
        } else if props.urls.is_empty() {
            1
        } else {
            props.urls.len()
        };
        if self.tabs.len() + new_tab_count > MAX_INVENTORY_TABS {
            return Err(format!("tab cap exceeded ({MAX_INVENTORY_TABS})"));
        }
        let window_id = self.next_window_id;
        self.next_window_id += 1;
        let window = ExtWindow {
            id: window_id,
            focused: false,
            top: props.top.unwrap_or(0),
            left: props.left.unwrap_or(0),
            width: props.width.unwrap_or(1024),
            height: props.height.unwrap_or(768),
            incognito: props.incognito,
            window_type: props.window_type.unwrap_or(WindowType::Normal),
            state: props.state.unwrap_or(WindowState::Normal),
            always_on_top: false,
        };
        self.windows.insert(window_id, window.clone());
        let mut events = vec![TabWindowEvent::WindowCreated(window.clone())];
        if let Some(tab) = moved_tab {
            let old_window_id = tab.window_id;
            let old_position = tab.index;
            if let Some(stored) = self.tabs.get_mut(&tab.id) {
                stored.window_id = window_id;
                stored.index = 0;
                stored.group_id = TAB_GROUP_ID_NONE;
                if props.set_self_as_opener {
                    stored.opener_tab_id = None;
                }
            }
            events.push(TabWindowEvent::TabDetached {
                tab_id: tab.id,
                old_window_id,
                old_position,
            });
            events.push(TabWindowEvent::TabAttached {
                tab_id: tab.id,
                new_window_id: window_id,
                new_position: 0,
            });
            self.reindex(old_window_id);
            if self.tabs_in_window(old_window_id).is_empty() {
                self.remove_window_inner(old_window_id, &mut events);
            } else if let Some(activated) = self.ensure_active(old_window_id, None) {
                events.push(TabWindowEvent::TabActivated {
                    tab_id: activated,
                    window_id: old_window_id,
                });
            }
            self.ensure_active(window_id, Some(tab.id));
        } else {
            let urls: Vec<String> = if props.urls.is_empty() {
                vec!["about:blank".into()]
            } else {
                props.urls.clone()
            };
            for (position, url) in urls.iter().enumerate() {
                let tab_id = self.next_tab_id;
                self.next_tab_id += 1;
                let mut tab = ExtTab::blank(tab_id, window_id, props.incognito, now_ms);
                tab.index = position as i64;
                tab.active = position == 0;
                tab.highlighted = position == 0;
                if url != "about:blank" {
                    tab.pending_url = Some(url.clone());
                    tab.url = url.clone();
                    tab.status = TabStatus::Loading;
                }
                self.tabs.insert(tab_id, tab.clone());
                events.push(TabWindowEvent::TabCreated(tab));
            }
        }
        if props.focused.unwrap_or(true) {
            self.set_focus(Some(window_id), &mut events);
        }
        let window = self.windows.get(&window_id).cloned().unwrap_or(window);
        Ok(TabsMutation {
            value: window,
            events,
        })
    }

    pub fn update_window(
        &mut self,
        window_id: i64,
        props: &UpdateWindowProps,
    ) -> Result<TabsMutation<ExtWindow>, String> {
        self.require_window(window_id)?;
        validate_bounds(props.top, props.left, props.width, props.height)?;
        let mut events = Vec::new();
        let bounds_changed = {
            let window = self.windows.get_mut(&window_id).expect("checked");
            let before = (
                window.top,
                window.left,
                window.width,
                window.height,
                window.state,
            );
            if let Some(top) = props.top {
                window.top = top;
            }
            if let Some(left) = props.left {
                window.left = left;
            }
            if let Some(width) = props.width {
                window.width = width;
            }
            if let Some(height) = props.height {
                window.height = height;
            }
            if let Some(state) = props.state {
                window.state = state;
            }
            before
                != (
                    window.top,
                    window.left,
                    window.width,
                    window.height,
                    window.state,
                )
        };
        // drawAttention is a shell flash with no inventory
        // state; focused=false on the focused window drops
        // focus to WINDOW_ID_NONE, as Chrome reports.
        match props.focused {
            Some(true) => self.set_focus(Some(window_id), &mut events),
            Some(false) if self.focused_window_id == Some(window_id) => {
                self.set_focus(None, &mut events)
            }
            _ => {}
        }
        let window = self.windows.get(&window_id).cloned().expect("checked");
        if bounds_changed {
            events.push(TabWindowEvent::WindowBoundsChanged(window.clone()));
        }
        Ok(TabsMutation {
            value: window,
            events,
        })
    }

    pub fn remove_window(&mut self, window_id: i64) -> Result<TabsMutation<Vec<i64>>, String> {
        self.require_window(window_id)?;
        let was_focused = self.focused_window_id == Some(window_id);
        let mut events = Vec::new();
        let removed = self.remove_window_inner(window_id, &mut events);
        if was_focused {
            events.push(TabWindowEvent::WindowFocusChanged {
                window_id: WINDOW_ID_NONE,
            });
            self.focus_fallback(&mut events);
        }
        Ok(TabsMutation {
            value: removed,
            events,
        })
    }

    /// Shell feed: the real window gained/lost focus.
    pub fn shell_focus_window(
        &mut self,
        window_id: Option<i64>,
    ) -> Result<Vec<TabWindowEvent>, String> {
        if let Some(id) = window_id {
            self.require_window(id)?;
        }
        let mut events = Vec::new();
        self.set_focus(window_id, &mut events);
        Ok(events)
    }

    /// Shell feed: real window bounds/state changed.
    pub fn shell_window_bounds(
        &mut self,
        window_id: i64,
        top: i64,
        left: i64,
        width: i64,
        height: i64,
        state: WindowState,
    ) -> Result<Vec<TabWindowEvent>, String> {
        self.require_window(window_id)?;
        validate_bounds(Some(top), Some(left), Some(width), Some(height))?;
        let window = self.windows.get_mut(&window_id).expect("checked");
        if (
            window.top,
            window.left,
            window.width,
            window.height,
            window.state,
        ) == (top, left, width, height, state)
        {
            return Ok(Vec::new());
        }
        window.top = top;
        window.left = left;
        window.width = width;
        window.height = height;
        window.state = state;
        Ok(vec![TabWindowEvent::WindowBoundsChanged(window.clone())])
    }

    // ------------------------------------------------------------ tabs

    pub fn create_tab(
        &mut self,
        props: &CreateTabProps,
        now_ms: u64,
    ) -> Result<TabsMutation<ExtTab>, String> {
        if self.tabs.len() >= MAX_INVENTORY_TABS {
            return Err(format!("tab cap exceeded ({MAX_INVENTORY_TABS})"));
        }
        if let Some(url) = &props.url {
            validate_tab_url(url)?;
        }
        if let Some(opener) = props.opener_tab_id {
            self.require_tab(opener)?;
        }
        let mut events = Vec::new();
        let window_id = match props.window_id {
            Some(id) => {
                self.require_window(id)?;
                id
            }
            None => match self
                .focused_window_id
                .or_else(|| self.last_focused_window_id())
                .or_else(|| {
                    self.windows
                        .values()
                        .find(|w| !w.incognito && w.window_type == WindowType::Normal)
                        .map(|w| w.id)
                }) {
                Some(id) => id,
                None => {
                    let created = self.create_window(&CreateWindowProps::default(), now_ms)?;
                    events.extend(created.events);
                    // The implicit window's blank tab is the
                    // created tab when no URL was asked for;
                    // otherwise it stays as the first tab.
                    created.value.id
                }
            },
        };
        let window = self.require_window(window_id)?.clone();
        let existing = self.tabs_in_window(window_id);
        let pinned_count = existing.iter().filter(|t| t.pinned).count() as i64;
        let wanted = props.index.unwrap_or(existing.len() as i64);
        let index = if props.pinned {
            wanted.clamp(0, pinned_count)
        } else {
            wanted.clamp(pinned_count, existing.len() as i64)
        };
        // Shift tabs at/after the insertion point.
        for tab in self.tabs.values_mut().filter(|t| t.window_id == window_id) {
            if tab.index >= index {
                tab.index += 1;
            }
        }
        let tab_id = self.next_tab_id;
        self.next_tab_id += 1;
        let mut tab = ExtTab::blank(tab_id, window_id, window.incognito, now_ms);
        tab.index = index;
        tab.pinned = props.pinned;
        tab.opener_tab_id = props.opener_tab_id;
        if let Some(url) = &props.url {
            if url != "about:blank" {
                tab.url = url.clone();
                tab.pending_url = Some(url.clone());
                tab.status = TabStatus::Loading;
            }
        }
        let active = props.active.unwrap_or(true);
        tab.active = active;
        tab.highlighted = active;
        self.tabs.insert(tab_id, tab);
        self.reindex(window_id);
        let tab = self.tabs.get(&tab_id).cloned().expect("inserted");
        events.push(TabWindowEvent::TabCreated(tab.clone()));
        if active {
            if let Some(activated) = self.ensure_active(window_id, Some(tab_id)) {
                let _ = activated;
            }
            events.push(TabWindowEvent::TabActivated { tab_id, window_id });
        } else {
            self.ensure_active(window_id, None);
        }
        let tab = self.tabs.get(&tab_id).cloned().expect("inserted");
        Ok(TabsMutation { value: tab, events })
    }

    pub fn update_tab(
        &mut self,
        tab_id: i64,
        props: &UpdateTabProps,
        now_ms: u64,
    ) -> Result<TabsMutation<ExtTab>, String> {
        let before = self.require_tab(tab_id)?.clone();
        if let Some(url) = &props.url {
            validate_tab_url(url)?;
        }
        if let Some(Some(opener)) = props.opener_tab_id {
            if opener == tab_id {
                return Err("a tab cannot be its own opener".into());
            }
            self.require_tab(opener)?;
        }
        let mut change = TabChangeInfo::default();
        let mut events = Vec::new();
        {
            let tab = self.tabs.get_mut(&tab_id).expect("checked");
            if let Some(url) = &props.url {
                if *url != tab.url {
                    let old = std::mem::replace(&mut tab.url, url.clone());
                    tab.back_stack.push(old);
                    if tab.back_stack.len() > MAX_TAB_NAV_STACK {
                        tab.back_stack.remove(0);
                    }
                    tab.forward_stack.clear();
                    tab.pending_url = Some(url.clone());
                    tab.status = TabStatus::Loading;
                    tab.discarded = false;
                    change.url = Some(url.clone());
                    change.status = Some(TabStatus::Loading);
                }
            }
            if let Some(pinned) = props.pinned {
                if pinned != tab.pinned {
                    tab.pinned = pinned;
                    if pinned {
                        tab.group_id = TAB_GROUP_ID_NONE;
                    }
                    change.pinned = Some(pinned);
                }
            }
            if let Some(muted) = props.muted {
                if muted != tab.muted_info.muted {
                    tab.muted_info = MutedInfo {
                        muted,
                        reason: Some("extension".into()),
                        extension_id: None,
                    };
                    change.muted_info = Some(tab.muted_info.clone());
                }
            }
            if let Some(opener) = props.opener_tab_id {
                tab.opener_tab_id = opener;
            }
            if let Some(auto) = props.auto_discardable {
                if auto != tab.auto_discardable {
                    tab.auto_discardable = auto;
                    change.auto_discardable = Some(auto);
                }
            }
            if let Some(highlighted) = props.highlighted {
                // The active tab is always highlighted.
                tab.highlighted = highlighted || tab.active;
            }
            tab.last_accessed_ms = now_ms;
        }
        if props.pinned.is_some() && props.pinned != Some(before.pinned) {
            // Move to the end of the pinned region / start of
            // the unpinned region, then reindex.
            let window_id = before.window_id;
            let pinned_count = self
                .tabs_in_window(window_id)
                .iter()
                .filter(|t| t.pinned && t.id != tab_id)
                .count() as i64;
            if let Some(tab) = self.tabs.get_mut(&tab_id) {
                tab.index = if tab.pinned {
                    pinned_count
                } else {
                    pinned_count + 1
                };
            }
            // Nudge neighbours so reindex ordering is stable.
            for tab in self
                .tabs
                .values_mut()
                .filter(|t| t.window_id == window_id && t.id != tab_id)
            {
                if tab.index >= pinned_count {
                    tab.index += 1;
                }
            }
            self.reindex(window_id);
        }
        if props.active == Some(true) && !before.active {
            self.ensure_active(before.window_id, Some(tab_id));
            events.push(TabWindowEvent::TabActivated {
                tab_id,
                window_id: before.window_id,
            });
        }
        let tab = self.tabs.get(&tab_id).cloned().expect("checked");
        if !change.is_empty() {
            events.insert(
                0,
                TabWindowEvent::TabUpdated {
                    tab_id,
                    change,
                    tab: tab.clone(),
                },
            );
        }
        Ok(TabsMutation { value: tab, events })
    }

    pub fn remove_tabs(&mut self, tab_ids: &[i64]) -> Result<TabsMutation<Vec<i64>>, String> {
        if tab_ids.is_empty() {
            return Err("tabs.remove needs at least one tab id".into());
        }
        let mut unique = Vec::new();
        for tab_id in tab_ids {
            self.require_tab(*tab_id)?;
            if !unique.contains(tab_id) {
                unique.push(*tab_id);
            }
        }
        // Neighbour activation targets, computed before
        // removal: next surviving tab, else previous.
        let mut events = Vec::new();
        let affected_windows: BTreeSet<i64> = unique
            .iter()
            .filter_map(|id| self.tabs.get(id).map(|t| t.window_id))
            .collect();
        let mut activation: BTreeMap<i64, i64> = BTreeMap::new();
        for window_id in &affected_windows {
            let tabs = self.tabs_in_window(*window_id);
            if let Some(active) = tabs.iter().find(|t| t.active) {
                if unique.contains(&active.id) {
                    let survivors: Vec<&ExtTab> =
                        tabs.iter().filter(|t| !unique.contains(&t.id)).collect();
                    let target = survivors
                        .iter()
                        .find(|t| t.index > active.index)
                        .or_else(|| survivors.last())
                        .map(|t| t.id);
                    if let Some(target) = target {
                        activation.insert(*window_id, target);
                    }
                }
            }
        }
        let mut removed = Vec::new();
        for tab_id in &unique {
            let tab = self.tabs.remove(tab_id).expect("checked");
            removed.push(*tab_id);
            let closing = self.tabs_in_window(tab.window_id).is_empty();
            events.push(TabWindowEvent::TabRemoved {
                tab_id: *tab_id,
                window_id: tab.window_id,
                is_window_closing: closing,
            });
            if closing && self.windows.contains_key(&tab.window_id) {
                let was_focused = self.focused_window_id == Some(tab.window_id);
                self.remove_window_inner(tab.window_id, &mut events);
                if was_focused {
                    events.push(TabWindowEvent::WindowFocusChanged {
                        window_id: WINDOW_ID_NONE,
                    });
                    self.focus_fallback(&mut events);
                }
            }
        }
        for window_id in affected_windows {
            if self.windows.contains_key(&window_id) {
                self.reindex(window_id);
                if let Some(activated) =
                    self.ensure_active(window_id, activation.get(&window_id).copied())
                {
                    events.push(TabWindowEvent::TabActivated {
                        tab_id: activated,
                        window_id,
                    });
                }
                // Prune groups left empty in this window.
                let empty_groups: Vec<i64> = self
                    .groups
                    .values()
                    .filter(|g| g.window_id == window_id)
                    .filter(|g| !self.tabs.values().any(|t| t.group_id == g.id))
                    .map(|g| g.id)
                    .collect();
                for group_id in empty_groups {
                    if let Some(group) = self.groups.remove(&group_id) {
                        events.push(TabWindowEvent::GroupRemoved(group));
                    }
                }
            }
        }
        Ok(TabsMutation {
            value: removed,
            events,
        })
    }

    pub fn move_tabs(
        &mut self,
        tab_ids: &[i64],
        window_id: Option<i64>,
        index: i64,
    ) -> Result<TabsMutation<Vec<ExtTab>>, String> {
        if tab_ids.is_empty() {
            return Err("tabs.move needs at least one tab id".into());
        }
        let mut moving = Vec::new();
        for tab_id in tab_ids {
            let tab = self.require_tab(*tab_id)?.clone();
            if !moving.iter().any(|t: &ExtTab| t.id == tab.id) {
                moving.push(tab);
            }
        }
        let destination_id = match window_id {
            Some(id) => {
                self.require_window(id)?;
                id
            }
            None => moving[0].window_id,
        };
        let destination = self.require_window(destination_id)?.clone();
        for tab in &moving {
            if tab.incognito != destination.incognito {
                return Err(
                    "tabs.move cannot move a tab between incognito and normal windows".into(),
                );
            }
        }
        let mut events = Vec::new();
        let source_windows: BTreeSet<i64> = moving.iter().map(|t| t.window_id).collect();
        // Detach: park moving tabs at the end of the
        // destination in request order, then place the block
        // at the clamped index within its pinned region.
        let dest_existing: Vec<ExtTab> = self
            .tabs_in_window(destination_id)
            .into_iter()
            .filter(|t| !tab_ids.contains(&t.id))
            .collect();
        let pinned_existing = dest_existing.iter().filter(|t| t.pinned).count() as i64;
        let all_pinned = moving.iter().all(|t| t.pinned);
        let any_pinned = moving.iter().any(|t| t.pinned);
        let insert_at = if all_pinned {
            index.clamp(0, pinned_existing)
        } else if any_pinned {
            // Mixed block: pinned members lead; the block
            // starts at the pinned boundary at the earliest.
            index.clamp(0, dest_existing.len() as i64)
        } else {
            index.clamp(pinned_existing, dest_existing.len() as i64)
        };
        // Rebuild destination order.
        let mut order: Vec<i64> = dest_existing.iter().map(|t| t.id).collect();
        let insert_pos = (insert_at as usize).min(order.len());
        for (offset, tab) in moving.iter().enumerate() {
            order.insert(insert_pos + offset, tab.id);
        }
        for tab in &moving {
            let stored = self.tabs.get_mut(&tab.id).expect("checked");
            stored.window_id = destination_id;
            if tab.window_id != destination_id {
                stored.group_id = TAB_GROUP_ID_NONE;
            }
        }
        for (position, tab_id) in order.iter().enumerate() {
            if let Some(tab) = self.tabs.get_mut(tab_id) {
                tab.index = position as i64;
            }
        }
        self.reindex(destination_id);
        for tab in &moving {
            let now = self.tabs.get(&tab.id).cloned().expect("checked");
            if tab.window_id != destination_id {
                events.push(TabWindowEvent::TabDetached {
                    tab_id: tab.id,
                    old_window_id: tab.window_id,
                    old_position: tab.index,
                });
                events.push(TabWindowEvent::TabAttached {
                    tab_id: tab.id,
                    new_window_id: destination_id,
                    new_position: now.index,
                });
            } else if now.index != tab.index {
                events.push(TabWindowEvent::TabMoved {
                    tab_id: tab.id,
                    window_id: destination_id,
                    from_index: tab.index,
                    to_index: now.index,
                });
            }
        }
        for source_id in source_windows {
            if source_id == destination_id {
                continue;
            }
            if self.tabs_in_window(source_id).is_empty() {
                if self.windows.contains_key(&source_id) {
                    let was_focused = self.focused_window_id == Some(source_id);
                    self.remove_window_inner(source_id, &mut events);
                    if was_focused {
                        events.push(TabWindowEvent::WindowFocusChanged {
                            window_id: WINDOW_ID_NONE,
                        });
                        self.focus_fallback(&mut events);
                    }
                }
            } else {
                self.reindex(source_id);
                if let Some(activated) = self.ensure_active(source_id, None) {
                    events.push(TabWindowEvent::TabActivated {
                        tab_id: activated,
                        window_id: source_id,
                    });
                }
            }
        }
        self.ensure_active(destination_id, None);
        let moved: Vec<ExtTab> = moving
            .iter()
            .filter_map(|t| self.tabs.get(&t.id).cloned())
            .collect();
        Ok(TabsMutation {
            value: moved,
            events,
        })
    }

    pub fn duplicate_tab(
        &mut self,
        tab_id: i64,
        now_ms: u64,
    ) -> Result<TabsMutation<ExtTab>, String> {
        let source = self.require_tab(tab_id)?.clone();
        if self.tabs.len() >= MAX_INVENTORY_TABS {
            return Err(format!("tab cap exceeded ({MAX_INVENTORY_TABS})"));
        }
        for tab in self
            .tabs
            .values_mut()
            .filter(|t| t.window_id == source.window_id)
        {
            if tab.index > source.index {
                tab.index += 1;
            }
        }
        let new_id = self.next_tab_id;
        self.next_tab_id += 1;
        let mut copy = source.clone();
        copy.id = new_id;
        copy.index = source.index + 1;
        copy.active = true;
        copy.highlighted = true;
        copy.opener_tab_id = Some(tab_id);
        copy.last_accessed_ms = now_ms;
        copy.reload_count = 0;
        if copy.url != "about:blank" {
            copy.pending_url = Some(copy.url.clone());
            copy.status = TabStatus::Loading;
        }
        self.tabs.insert(new_id, copy);
        self.reindex(source.window_id);
        self.ensure_active(source.window_id, Some(new_id));
        let tab = self.tabs.get(&new_id).cloned().expect("inserted");
        Ok(TabsMutation {
            value: tab.clone(),
            events: vec![
                TabWindowEvent::TabCreated(tab),
                TabWindowEvent::TabActivated {
                    tab_id: new_id,
                    window_id: source.window_id,
                },
            ],
        })
    }

    pub fn reload_tab(
        &mut self,
        tab_id: i64,
        _bypass_cache: bool,
    ) -> Result<TabsMutation<ExtTab>, String> {
        self.require_tab(tab_id)?;
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        tab.reload_count += 1;
        tab.discarded = false;
        tab.pending_url = Some(tab.url.clone());
        tab.status = TabStatus::Loading;
        let tab = tab.clone();
        Ok(TabsMutation {
            value: tab.clone(),
            events: vec![TabWindowEvent::TabUpdated {
                tab_id,
                change: TabChangeInfo {
                    status: Some(TabStatus::Loading),
                    ..TabChangeInfo::default()
                },
                tab,
            }],
        })
    }

    /// `tabs.discard`: an explicit tab, or (Chrome's
    /// no-argument form) the least-recently-accessed
    /// discardable tab. The active tab cannot be discarded.
    pub fn discard_tab(
        &mut self,
        tab_id: Option<i64>,
    ) -> Result<TabsMutation<Option<ExtTab>>, String> {
        let target = match tab_id {
            Some(id) => {
                let tab = self.require_tab(id)?;
                if tab.active {
                    return Err("tabs.discard cannot discard the active tab".into());
                }
                Some(id)
            }
            None => self
                .tabs
                .values()
                .filter(|t| !t.active && !t.discarded && t.auto_discardable)
                .min_by_key(|t| t.last_accessed_ms)
                .map(|t| t.id),
        };
        let Some(target) = target else {
            return Ok(TabsMutation {
                value: None,
                events: Vec::new(),
            });
        };
        let tab = self.tabs.get_mut(&target).expect("checked");
        if tab.discarded {
            return Ok(TabsMutation {
                value: Some(tab.clone()),
                events: Vec::new(),
            });
        }
        tab.discarded = true;
        tab.status = TabStatus::Complete;
        tab.pending_url = None;
        let tab = tab.clone();
        Ok(TabsMutation {
            value: Some(tab.clone()),
            events: vec![TabWindowEvent::TabUpdated {
                tab_id: target,
                change: TabChangeInfo {
                    discarded: Some(true),
                    ..TabChangeInfo::default()
                },
                tab,
            }],
        })
    }

    pub fn highlight_tabs(
        &mut self,
        window_id: i64,
        tab_ids: &[i64],
    ) -> Result<TabsMutation<ExtWindow>, String> {
        self.require_window(window_id)?;
        if tab_ids.is_empty() {
            return Err("tabs.highlight needs at least one tab id".into());
        }
        for tab_id in tab_ids {
            let tab = self.require_tab(*tab_id)?;
            if tab.window_id != window_id {
                return Err(format!(
                    "tabs.highlight tab {tab_id} is not in window {window_id}"
                ));
            }
        }
        let mut events = Vec::new();
        for tab in self.tabs.values_mut().filter(|t| t.window_id == window_id) {
            tab.highlighted = tab_ids.contains(&tab.id);
        }
        if let Some(activated) = self.ensure_active(window_id, Some(tab_ids[0])) {
            events.push(TabWindowEvent::TabActivated {
                tab_id: activated,
                window_id,
            });
        }
        events.push(TabWindowEvent::TabHighlighted {
            window_id,
            tab_ids: tab_ids.to_vec(),
        });
        Ok(TabsMutation {
            value: self.windows.get(&window_id).cloned().expect("checked"),
            events,
        })
    }

    pub fn query_tabs(&self, query: &TabQuery, current_window_id: Option<i64>) -> Vec<ExtTab> {
        let current = current_window_id
            .filter(|id| self.windows.contains_key(id))
            .or(self.focused_window_id)
            .or_else(|| self.last_focused_window_id());
        self.tabs()
            .into_iter()
            .filter(|tab| {
                let window = self.windows.get(&tab.window_id);
                if query.active.is_some_and(|v| v != tab.active) {
                    return false;
                }
                if query.pinned.is_some_and(|v| v != tab.pinned) {
                    return false;
                }
                if query.highlighted.is_some_and(|v| v != tab.highlighted) {
                    return false;
                }
                if query.discarded.is_some_and(|v| v != tab.discarded) {
                    return false;
                }
                if query
                    .auto_discardable
                    .is_some_and(|v| v != tab.auto_discardable)
                {
                    return false;
                }
                if query.muted.is_some_and(|v| v != tab.muted_info.muted) {
                    return false;
                }
                if query.audible.is_some_and(|v| v != tab.audible) {
                    return false;
                }
                if query.status.is_some_and(|v| v != tab.status) {
                    return false;
                }
                if let Some(title) = &query.title {
                    if !glob_match(&title.to_ascii_lowercase(), &tab.title.to_ascii_lowercase()) {
                        return false;
                    }
                }
                if !query.urls.is_empty()
                    && !query.urls.iter().any(|p| tab_url_matches(p, &tab.url))
                {
                    return false;
                }
                if let Some(window_id) = query.window_id {
                    let wanted = if window_id == WINDOW_ID_CURRENT {
                        current
                    } else {
                        Some(window_id)
                    };
                    if wanted != Some(tab.window_id) {
                        return false;
                    }
                }
                if query.current_window && current != Some(tab.window_id) {
                    return false;
                }
                if query.last_focused_window && self.last_focused_window_id() != Some(tab.window_id)
                {
                    return false;
                }
                if let Some(window_type) = query.window_type {
                    if window.map(|w| w.window_type) != Some(window_type) {
                        return false;
                    }
                }
                if query.index.is_some_and(|v| v != tab.index) {
                    return false;
                }
                if query.group_id.is_some_and(|v| v != tab.group_id) {
                    return false;
                }
                true
            })
            .collect()
    }

    // ------------------------------------------------------------ groups

    pub fn group_tabs(
        &mut self,
        tab_ids: &[i64],
        group_id: Option<i64>,
        create_window_id: Option<i64>,
    ) -> Result<TabsMutation<ExtTabGroup>, String> {
        if tab_ids.is_empty() {
            return Err("tabs.group needs at least one tab id".into());
        }
        let mut tabs = Vec::new();
        for tab_id in tab_ids {
            let tab = self.require_tab(*tab_id)?.clone();
            if tab.pinned {
                return Err(format!("tabs.group cannot group pinned tab {tab_id}"));
            }
            if !tabs.iter().any(|t: &ExtTab| t.id == tab.id) {
                tabs.push(tab);
            }
        }
        let mut events = Vec::new();
        let group = match group_id {
            Some(id) => {
                let group = self
                    .groups
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| format!("No group with id: {id}."))?;
                for tab in &tabs {
                    if tab.window_id != group.window_id {
                        return Err(
                            "tabs.group cannot add a tab from another window to a group".into()
                        );
                    }
                }
                group
            }
            None => {
                if self.groups.len() >= MAX_TAB_GROUPS {
                    return Err(format!("tab group cap exceeded ({MAX_TAB_GROUPS})"));
                }
                let window_id = create_window_id.unwrap_or(tabs[0].window_id);
                self.require_window(window_id)?;
                for tab in &tabs {
                    if tab.window_id != window_id {
                        return Err("tabs.group tabs must share the createProperties window".into());
                    }
                }
                let id = self.next_group_id;
                self.next_group_id += 1;
                let group = ExtTabGroup {
                    id,
                    window_id,
                    title: String::new(),
                    color: GroupColor::Grey,
                    collapsed: false,
                };
                self.groups.insert(id, group.clone());
                events.push(TabWindowEvent::GroupCreated(group.clone()));
                group
            }
        };
        for tab in &tabs {
            if let Some(stored) = self.tabs.get_mut(&tab.id) {
                stored.group_id = group.id;
            }
        }
        // Group members sit contiguously: move the block to
        // the first member's position.
        let first_index = tabs.iter().map(|t| t.index).min().unwrap_or(0);
        let ids: Vec<i64> = tabs.iter().map(|t| t.id).collect();
        let moved = self.move_tabs(&ids, Some(group.window_id), first_index)?;
        events.extend(moved.events);
        for tab in &tabs {
            let now = self.tabs.get(&tab.id).cloned().expect("checked");
            events.push(TabWindowEvent::TabUpdated {
                tab_id: tab.id,
                change: TabChangeInfo {
                    group_id: Some(group.id),
                    ..TabChangeInfo::default()
                },
                tab: now,
            });
        }
        if group_id.is_some() {
            events.push(TabWindowEvent::GroupUpdated(group.clone()));
        }
        Ok(TabsMutation {
            value: group,
            events,
        })
    }

    pub fn ungroup_tabs(&mut self, tab_ids: &[i64]) -> Result<TabsMutation<Vec<i64>>, String> {
        if tab_ids.is_empty() {
            return Err("tabs.ungroup needs at least one tab id".into());
        }
        for tab_id in tab_ids {
            self.require_tab(*tab_id)?;
        }
        let mut events = Vec::new();
        let mut affected_groups = BTreeSet::new();
        for tab_id in tab_ids {
            let tab = self.tabs.get_mut(tab_id).expect("checked");
            if tab.group_id != TAB_GROUP_ID_NONE {
                affected_groups.insert(tab.group_id);
                tab.group_id = TAB_GROUP_ID_NONE;
                let now = tab.clone();
                events.push(TabWindowEvent::TabUpdated {
                    tab_id: *tab_id,
                    change: TabChangeInfo {
                        group_id: Some(TAB_GROUP_ID_NONE),
                        ..TabChangeInfo::default()
                    },
                    tab: now,
                });
            }
        }
        for group_id in affected_groups {
            if !self.tabs.values().any(|t| t.group_id == group_id) {
                if let Some(group) = self.groups.remove(&group_id) {
                    events.push(TabWindowEvent::GroupRemoved(group));
                }
            } else if let Some(group) = self.groups.get(&group_id).cloned() {
                events.push(TabWindowEvent::GroupUpdated(group));
            }
        }
        Ok(TabsMutation {
            value: tab_ids.to_vec(),
            events,
        })
    }

    pub fn update_group(
        &mut self,
        group_id: i64,
        title: Option<&str>,
        color: Option<GroupColor>,
        collapsed: Option<bool>,
    ) -> Result<TabsMutation<ExtTabGroup>, String> {
        if let Some(title) = title {
            validate_title(title, "group title")?;
        }
        let group = self
            .groups
            .get_mut(&group_id)
            .ok_or_else(|| format!("No group with id: {group_id}."))?;
        if let Some(title) = title {
            group.title = title.to_string();
        }
        if let Some(color) = color {
            group.color = color;
        }
        if let Some(collapsed) = collapsed {
            group.collapsed = collapsed;
        }
        let group = group.clone();
        Ok(TabsMutation {
            value: group.clone(),
            events: vec![TabWindowEvent::GroupUpdated(group)],
        })
    }

    pub fn move_group(
        &mut self,
        group_id: i64,
        window_id: Option<i64>,
        index: i64,
    ) -> Result<TabsMutation<ExtTabGroup>, String> {
        let group = self
            .groups
            .get(&group_id)
            .cloned()
            .ok_or_else(|| format!("No group with id: {group_id}."))?;
        let destination_id = window_id.unwrap_or(group.window_id);
        let destination = self.require_window(destination_id)?.clone();
        let source = self.require_window(group.window_id)?.clone();
        if destination.incognito != source.incognito {
            return Err(
                "tabGroups.move cannot move a group between incognito and normal windows".into(),
            );
        }
        let member_ids: Vec<i64> = self
            .tabs_in_window(group.window_id)
            .iter()
            .filter(|t| t.group_id == group_id)
            .map(|t| t.id)
            .collect();
        if member_ids.is_empty() {
            return Err(format!("group {group_id} has no tabs"));
        }
        let mut events = Vec::new();
        // move_tabs clears group membership cross-window;
        // restore it after the move.
        let moved = self.move_tabs(&member_ids, Some(destination_id), index)?;
        events.extend(moved.events);
        for tab_id in &member_ids {
            if let Some(tab) = self.tabs.get_mut(tab_id) {
                tab.group_id = group_id;
            }
        }
        if let Some(stored) = self.groups.get_mut(&group_id) {
            stored.window_id = destination_id;
        }
        let group = self.groups.get(&group_id).cloned().expect("checked");
        events.push(TabWindowEvent::GroupMoved(group.clone()));
        Ok(TabsMutation {
            value: group,
            events,
        })
    }

    pub fn query_groups(&self, query: &GroupQuery) -> Vec<ExtTabGroup> {
        self.groups()
            .into_iter()
            .filter(|group| {
                if query.window_id.is_some_and(|v| v != group.window_id) {
                    return false;
                }
                if let Some(title) = &query.title {
                    if !glob_match(
                        &title.to_ascii_lowercase(),
                        &group.title.to_ascii_lowercase(),
                    ) {
                        return false;
                    }
                }
                if query.color.is_some_and(|v| v != group.color) {
                    return false;
                }
                if query.collapsed.is_some_and(|v| v != group.collapsed) {
                    return false;
                }
                true
            })
            .collect()
    }

    // ------------------------------------------------------------ zoom / nav

    pub fn get_zoom(&self, tab_id: i64) -> Result<f64, String> {
        Ok(self.require_tab(tab_id)?.zoom_factor)
    }

    pub fn set_zoom(&mut self, tab_id: i64, zoom_factor: f64) -> Result<TabsMutation<f64>, String> {
        self.require_tab(tab_id)?;
        if !zoom_factor.is_finite() || !(0.0..=5.0).contains(&zoom_factor) {
            return Err(format!("zoom factor {zoom_factor} is out of range"));
        }
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        if tab.zoom_settings.mode == "disabled" {
            return Err("tabs.setZoom is refused: zoom mode is disabled for this tab".into());
        }
        let old = tab.zoom_factor;
        let new = if zoom_factor == 0.0 {
            tab.zoom_settings.default_zoom_factor
        } else {
            zoom_factor
        };
        tab.zoom_factor = new;
        let settings = tab.zoom_settings.clone();
        let events = if (old - new).abs() > f64::EPSILON {
            vec![TabWindowEvent::TabZoomChange {
                tab_id,
                old_zoom_factor: old,
                new_zoom_factor: new,
                zoom_settings: settings,
            }]
        } else {
            Vec::new()
        };
        Ok(TabsMutation { value: new, events })
    }

    pub fn get_zoom_settings(&self, tab_id: i64) -> Result<ZoomSettings, String> {
        Ok(self.require_tab(tab_id)?.zoom_settings.clone())
    }

    pub fn set_zoom_settings(
        &mut self,
        tab_id: i64,
        settings: ZoomSettings,
    ) -> Result<TabsMutation<ZoomSettings>, String> {
        self.require_tab(tab_id)?;
        if !matches!(settings.mode.as_str(), "automatic" | "manual" | "disabled") {
            return Err(format!("unknown zoom mode \"{}\"", settings.mode));
        }
        if !matches!(settings.scope.as_str(), "per-origin" | "per-tab") {
            return Err(format!("unknown zoom scope \"{}\"", settings.scope));
        }
        if !settings.default_zoom_factor.is_finite()
            || !(0.0..=5.0).contains(&settings.default_zoom_factor)
            || settings.default_zoom_factor == 0.0
        {
            return Err("default zoom factor is out of range".into());
        }
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        tab.zoom_settings = settings.clone();
        Ok(TabsMutation {
            value: settings,
            events: Vec::new(),
        })
    }

    pub fn go_back(&mut self, tab_id: i64) -> Result<TabsMutation<ExtTab>, String> {
        self.require_tab(tab_id)?;
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        let Some(url) = tab.back_stack.pop() else {
            return Err("tabs.goBack: no earlier page in this tab".into());
        };
        let current = std::mem::replace(&mut tab.url, url.clone());
        tab.forward_stack.push(current);
        tab.pending_url = Some(url.clone());
        tab.status = TabStatus::Loading;
        tab.discarded = false;
        let tab = tab.clone();
        Ok(TabsMutation {
            value: tab.clone(),
            events: vec![TabWindowEvent::TabUpdated {
                tab_id,
                change: TabChangeInfo {
                    url: Some(url),
                    status: Some(TabStatus::Loading),
                    ..TabChangeInfo::default()
                },
                tab,
            }],
        })
    }

    pub fn go_forward(&mut self, tab_id: i64) -> Result<TabsMutation<ExtTab>, String> {
        self.require_tab(tab_id)?;
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        let Some(url) = tab.forward_stack.pop() else {
            return Err("tabs.goForward: no later page in this tab".into());
        };
        let current = std::mem::replace(&mut tab.url, url.clone());
        tab.back_stack.push(current);
        tab.pending_url = Some(url.clone());
        tab.status = TabStatus::Loading;
        tab.discarded = false;
        let tab = tab.clone();
        Ok(TabsMutation {
            value: tab.clone(),
            events: vec![TabWindowEvent::TabUpdated {
                tab_id,
                change: TabChangeInfo {
                    url: Some(url),
                    status: Some(TabStatus::Loading),
                    ..TabChangeInfo::default()
                },
                tab,
            }],
        })
    }

    /// `tabs.onReplaced`: the shell swapped a tab's ID
    /// (prerender/instant swap). The replacement ID must be
    /// unused; opener/group references follow.
    pub fn replace_tab(
        &mut self,
        removed_tab_id: i64,
        added_tab_id: i64,
    ) -> Result<Vec<TabWindowEvent>, String> {
        self.require_tab(removed_tab_id)?;
        if added_tab_id <= 0 {
            return Err("replacement tab id must be positive".into());
        }
        if self.tabs.contains_key(&added_tab_id) {
            return Err(format!("tab id {added_tab_id} is already in use"));
        }
        let mut tab = self.tabs.remove(&removed_tab_id).expect("checked");
        tab.id = added_tab_id;
        self.tabs.insert(added_tab_id, tab);
        for other in self.tabs.values_mut() {
            if other.opener_tab_id == Some(removed_tab_id) {
                other.opener_tab_id = Some(added_tab_id);
            }
        }
        if added_tab_id >= self.next_tab_id {
            self.next_tab_id = added_tab_id + 1;
        }
        Ok(vec![TabWindowEvent::TabReplaced {
            added_tab_id,
            removed_tab_id,
        }])
    }

    // ------------------------------------------------------------ shell feed

    /// Shell feed: navigation finished in a tab.
    pub fn mark_tab_loaded(
        &mut self,
        tab_id: i64,
        title: Option<&str>,
        fav_icon_url: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<TabWindowEvent>, String> {
        self.require_tab(tab_id)?;
        if let Some(title) = title {
            validate_title(title, "tab title")?;
        }
        if let Some(favicon) = fav_icon_url {
            validate_tab_url(favicon)?;
        }
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        let mut change = TabChangeInfo::default();
        if tab.status != TabStatus::Complete {
            tab.status = TabStatus::Complete;
            change.status = Some(TabStatus::Complete);
        }
        tab.pending_url = None;
        if let Some(title) = title {
            if tab.title != title {
                tab.title = title.to_string();
                change.title = Some(title.to_string());
            }
        }
        if let Some(favicon) = fav_icon_url {
            if tab.fav_icon_url.as_deref() != Some(favicon) {
                tab.fav_icon_url = Some(favicon.to_string());
                change.fav_icon_url = Some(favicon.to_string());
            }
        }
        tab.last_accessed_ms = now_ms;
        if change.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![TabWindowEvent::TabUpdated {
            tab_id,
            change,
            tab: tab.clone(),
        }])
    }

    /// Shell feed: audible/title/url/status drift from the
    /// real tab (media start/stop, redirect, rename).
    pub fn shell_update_tab(
        &mut self,
        tab_id: i64,
        audible: Option<bool>,
        title: Option<&str>,
        url: Option<&str>,
        status: Option<TabStatus>,
    ) -> Result<Vec<TabWindowEvent>, String> {
        self.require_tab(tab_id)?;
        if let Some(title) = title {
            validate_title(title, "tab title")?;
        }
        if let Some(url) = url {
            validate_tab_url(url)?;
        }
        let tab = self.tabs.get_mut(&tab_id).expect("checked");
        let mut change = TabChangeInfo::default();
        if let Some(audible) = audible {
            if tab.audible != audible {
                tab.audible = audible;
                change.audible = Some(audible);
            }
        }
        if let Some(title) = title {
            if tab.title != title {
                tab.title = title.to_string();
                change.title = Some(title.to_string());
            }
        }
        if let Some(url) = url {
            if tab.url != url {
                tab.url = url.to_string();
                change.url = Some(url.to_string());
            }
        }
        if let Some(status) = status {
            if tab.status != status {
                tab.status = status;
                change.status = Some(status);
            }
        }
        if change.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![TabWindowEvent::TabUpdated {
            tab_id,
            change,
            tab: tab.clone(),
        }])
    }

    /// Browser restart: incognito windows die with the
    /// session; normal inventory stays for session restore
    /// planning. Returns the removal events.
    pub fn browser_restart(&mut self) -> Vec<TabWindowEvent> {
        let incognito: Vec<i64> = self
            .windows
            .values()
            .filter(|w| w.incognito)
            .map(|w| w.id)
            .collect();
        let mut events = Vec::new();
        for window_id in incognito {
            self.remove_window_inner(window_id, &mut events);
        }
        events
    }

    // ------------------------------------------------------------ persistence

    /// Serialize the normal (non-incognito) inventory.
    /// Length-prefixed fields, re-validated whole on load.
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-extension-tabs-v1\n");
        let field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        let windows: Vec<&ExtWindow> = self.windows.values().filter(|w| !w.incognito).collect();
        field(&mut out, &self.next_window_id.to_string());
        field(&mut out, &self.next_tab_id.to_string());
        field(&mut out, &self.next_group_id.to_string());
        field(
            &mut out,
            &self
                .focused_window_id
                .filter(|id| windows.iter().any(|w| w.id == *id))
                .map(|id| id.to_string())
                .unwrap_or_default(),
        );
        field(&mut out, &windows.len().to_string());
        for window in &windows {
            field(&mut out, &window.id.to_string());
            field(&mut out, window.window_type.label());
            field(&mut out, window.state.label());
            field(&mut out, &window.top.to_string());
            field(&mut out, &window.left.to_string());
            field(&mut out, &window.width.to_string());
            field(&mut out, &window.height.to_string());
            field(&mut out, if window.always_on_top { "1" } else { "0" });
        }
        let groups: Vec<&ExtTabGroup> = self
            .groups
            .values()
            .filter(|g| windows.iter().any(|w| w.id == g.window_id))
            .collect();
        field(&mut out, &groups.len().to_string());
        for group in &groups {
            field(&mut out, &group.id.to_string());
            field(&mut out, &group.window_id.to_string());
            field(&mut out, &group.title);
            field(&mut out, group.color.label());
            field(&mut out, if group.collapsed { "1" } else { "0" });
        }
        let tabs: Vec<ExtTab> = self.tabs().into_iter().filter(|t| !t.incognito).collect();
        field(&mut out, &tabs.len().to_string());
        for tab in &tabs {
            field(&mut out, &tab.id.to_string());
            field(&mut out, &tab.window_id.to_string());
            field(&mut out, &tab.index.to_string());
            field(&mut out, &tab.url);
            field(&mut out, &tab.title);
            field(&mut out, tab.fav_icon_url.as_deref().unwrap_or_default());
            field(&mut out, tab.status.label());
            field(
                &mut out,
                &format!(
                    "{}{}{}{}{}",
                    tab.active as u8,
                    tab.highlighted as u8,
                    tab.pinned as u8,
                    tab.discarded as u8,
                    tab.auto_discardable as u8
                ),
            );
            field(&mut out, &tab.group_id.to_string());
            field(
                &mut out,
                &tab.opener_tab_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            );
            field(&mut out, &tab.last_accessed_ms.to_string());
            field(&mut out, &tab.zoom_factor.to_string());
        }
        out
    }

    pub fn deserialize(text: &str) -> Result<ExtensionTabs, String> {
        if text.len() > MAX_TABS_STATE_BYTES {
            return Err("extension tabs state exceeds its size cap".into());
        }
        let mut reader = StateReader { rest: text };
        if reader.line()? != "crabby-extension-tabs-v1" {
            return Err("unrecognized extension tabs state header".into());
        }
        let parse_i64 = |raw: String, what: &str| -> Result<i64, String> {
            raw.parse()
                .map_err(|_| format!("invalid {what} in extension tabs state"))
        };
        let next_window_id = parse_i64(reader.field()?, "next window id")?;
        let next_tab_id = parse_i64(reader.field()?, "next tab id")?;
        let next_group_id = parse_i64(reader.field()?, "next group id")?;
        let focused_raw = reader.field()?;
        let window_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid window count in extension tabs state".to_string())?;
        if window_count > MAX_TAB_WINDOWS {
            return Err("window count past cap in extension tabs state".into());
        }
        let mut windows = Vec::new();
        for _ in 0..window_count {
            let id = parse_i64(reader.field()?, "window id")?;
            let window_type = WindowType::parse(&reader.field()?)
                .ok_or("invalid window type in extension tabs state")?;
            let state = WindowState::parse(&reader.field()?)
                .ok_or("invalid window state in extension tabs state")?;
            let top = parse_i64(reader.field()?, "window top")?;
            let left = parse_i64(reader.field()?, "window left")?;
            let width = parse_i64(reader.field()?, "window width")?;
            let height = parse_i64(reader.field()?, "window height")?;
            let always_on_top = match reader.field()?.as_str() {
                "1" => true,
                "0" => false,
                _ => return Err("invalid always-on-top flag in extension tabs state".into()),
            };
            windows.push(ExtWindow {
                id,
                focused: false,
                top,
                left,
                width,
                height,
                incognito: false,
                window_type,
                state,
                always_on_top,
            });
        }
        let group_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid group count in extension tabs state".to_string())?;
        if group_count > MAX_TAB_GROUPS {
            return Err("group count past cap in extension tabs state".into());
        }
        let mut groups = Vec::new();
        for _ in 0..group_count {
            let id = parse_i64(reader.field()?, "group id")?;
            let window_id = parse_i64(reader.field()?, "group window id")?;
            let title = reader.field()?;
            let color = GroupColor::parse(&reader.field()?)
                .ok_or("invalid group color in extension tabs state")?;
            let collapsed = match reader.field()?.as_str() {
                "1" => true,
                "0" => false,
                _ => return Err("invalid collapsed flag in extension tabs state".into()),
            };
            groups.push(ExtTabGroup {
                id,
                window_id,
                title,
                color,
                collapsed,
            });
        }
        let tab_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid tab count in extension tabs state".to_string())?;
        if tab_count > MAX_INVENTORY_TABS {
            return Err("tab count past cap in extension tabs state".into());
        }
        let mut tabs = Vec::new();
        for _ in 0..tab_count {
            let id = parse_i64(reader.field()?, "tab id")?;
            let window_id = parse_i64(reader.field()?, "tab window id")?;
            let index = parse_i64(reader.field()?, "tab index")?;
            let url = reader.field()?;
            let title = reader.field()?;
            let favicon = reader.field()?;
            let status = TabStatus::parse(&reader.field()?)
                .ok_or("invalid tab status in extension tabs state")?;
            let flags = reader.field()?;
            let flag_bytes = flags.as_bytes();
            if flag_bytes.len() != 5 || flag_bytes.iter().any(|b| !matches!(b, b'0' | b'1')) {
                return Err("invalid tab flags in extension tabs state".into());
            }
            let group_id = parse_i64(reader.field()?, "tab group id")?;
            let opener_raw = reader.field()?;
            let opener_tab_id = if opener_raw.is_empty() {
                None
            } else {
                Some(parse_i64(opener_raw, "opener tab id")?)
            };
            let last_accessed_ms: u64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid last-accessed in extension tabs state".to_string())?;
            let zoom_factor: f64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid zoom factor in extension tabs state".to_string())?;
            let mut tab = ExtTab::blank(id, window_id, false, last_accessed_ms);
            tab.index = index;
            tab.url = url;
            tab.title = title;
            tab.fav_icon_url = if favicon.is_empty() {
                None
            } else {
                Some(favicon)
            };
            tab.status = status;
            tab.active = flag_bytes[0] == b'1';
            tab.highlighted = flag_bytes[1] == b'1';
            tab.pinned = flag_bytes[2] == b'1';
            tab.discarded = flag_bytes[3] == b'1';
            tab.auto_discardable = flag_bytes[4] == b'1';
            tab.group_id = group_id;
            tab.opener_tab_id = opener_tab_id;
            tab.zoom_factor = zoom_factor;
            tabs.push(tab);
        }
        if !reader.rest.is_empty() {
            return Err("trailing data in extension tabs state".into());
        }
        // Focused window must be one of the persisted windows.
        let focused_id = if focused_raw.is_empty() {
            None
        } else {
            Some(parse_i64(focused_raw, "focused window id")?)
        };
        if let Some(id) = focused_id {
            let Some(window) = windows.iter_mut().find(|w| w.id == id) else {
                return Err("focused window missing in extension tabs state".into());
            };
            window.focused = true;
        }
        // Opener references must resolve or be absent.
        let tab_ids: BTreeSet<i64> = tabs.iter().map(|t| t.id).collect();
        for tab in &mut tabs {
            if let Some(opener) = tab.opener_tab_id {
                if !tab_ids.contains(&opener) {
                    tab.opener_tab_id = None;
                }
            }
        }
        let mut store = ExtensionTabs::new();
        store.seed(windows, tabs, groups)?;
        if next_window_id <= store.windows.keys().max().copied().unwrap_or(0)
            || next_tab_id <= store.tabs.keys().max().copied().unwrap_or(0)
            || next_group_id <= store.groups.keys().max().copied().unwrap_or(0)
            || next_window_id < 1
            || next_tab_id < 1
            || next_group_id < 1
        {
            return Err("next-id counters regress in extension tabs state".into());
        }
        store.next_window_id = next_window_id;
        store.next_tab_id = next_tab_id;
        store.next_group_id = next_group_id;
        Ok(store)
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
            .ok_or_else(|| "truncated extension tabs state".to_string())?;
        self.rest = rest;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "invalid field length in extension tabs state".to_string())?;
        if len > self.rest.len() {
            return Err("truncated extension tabs state".into());
        }
        let (value, rest) = self.rest.split_at(len);
        let rest = rest
            .strip_prefix('\n')
            .ok_or_else(|| "malformed extension tabs state field".to_string())?;
        self.rest = rest;
        Ok(value.to_string())
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> ExtensionTabs {
        let mut store = ExtensionTabs::new();
        let window = ExtWindow {
            id: 10,
            focused: true,
            top: 0,
            left: 0,
            width: 1200,
            height: 800,
            incognito: false,
            window_type: WindowType::Normal,
            state: WindowState::Normal,
            always_on_top: false,
        };
        let incognito = ExtWindow {
            id: 11,
            focused: false,
            incognito: true,
            ..window.clone()
        };
        let mk = |id: i64, window_id: i64, index: i64, url: &str, title: &str| {
            let mut tab = ExtTab::blank(id, window_id, window_id == 11, 1_000 + id as u64);
            tab.index = index;
            tab.url = url.into();
            tab.title = title.into();
            tab
        };
        let mut pinned = mk(100, 10, 0, "https://mail.example.com/", "Mail");
        pinned.pinned = true;
        let mut active = mk(101, 10, 1, "https://example.com/docs", "Docs");
        active.active = true;
        active.highlighted = true;
        active.audible = true;
        let third = mk(102, 10, 2, "https://news.example.org/", "News");
        let mut secret = mk(103, 11, 0, "https://example.com/private", "Private");
        secret.active = true;
        secret.highlighted = true;
        store
            .seed(
                vec![window, incognito],
                vec![pinned, active, third, secret],
                Vec::new(),
            )
            .unwrap();
        store
    }

    #[test]
    fn seeded_query_filters_and_url_patterns() {
        let store = seeded();
        assert_eq!(store.tab_count(), 4);
        assert_eq!(store.focused_window_id(), Some(10));
        let active = store.query_tabs(
            &TabQuery {
                active: Some(true),
                ..TabQuery::default()
            },
            None,
        );
        assert_eq!(
            active.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![101, 103]
        );
        let by_url = store.query_tabs(
            &TabQuery {
                urls: vec!["*://*.example.com/*".into()],
                ..TabQuery::default()
            },
            None,
        );
        assert_eq!(
            by_url.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![100, 101, 103]
        );
        let by_title = store.query_tabs(
            &TabQuery {
                title: Some("doc*".into()),
                current_window: true,
                ..TabQuery::default()
            },
            None,
        );
        assert_eq!(by_title.len(), 1);
        assert_eq!(by_title[0].id, 101);
        assert!(tab_url_matches("<all_urls>", "file:///tmp/x"));
        assert!(!tab_url_matches(
            "https://example.com/*",
            "http://example.com/"
        ));
    }

    #[test]
    fn create_update_move_remove_lifecycle_with_events() {
        let mut store = seeded();
        let created = store
            .create_tab(
                &CreateTabProps {
                    url: Some("https://example.com/new".into()),
                    opener_tab_id: Some(101),
                    ..CreateTabProps::default()
                },
                2_000,
            )
            .unwrap();
        assert_eq!(created.value.window_id, 10);
        assert!(created.value.active);
        assert_eq!(created.value.status, TabStatus::Loading);
        assert!(created.events.iter().any(|e| e.label() == "tabs.onCreated"));
        assert!(created
            .events
            .iter()
            .any(|e| e.label() == "tabs.onActivated"));
        let new_id = created.value.id;
        // Previously active tab deactivated; indices contiguous.
        assert!(!store.get_tab(101).unwrap().active);
        let indices: Vec<i64> = store.tabs_in_window(10).iter().map(|t| t.index).collect();
        assert_eq!(indices, vec![0, 1, 2, 3]);

        // Navigation stacks behind goBack/goForward.
        store
            .update_tab(
                new_id,
                &UpdateTabProps {
                    url: Some("https://example.com/newer".into()),
                    ..UpdateTabProps::default()
                },
                2_100,
            )
            .unwrap();
        let back = store.go_back(new_id).unwrap();
        assert_eq!(back.value.url, "https://example.com/new");
        let forward = store.go_forward(new_id).unwrap();
        assert_eq!(forward.value.url, "https://example.com/newer");
        assert!(store.go_forward(new_id).is_err());

        // Move within the window, then refuse incognito move.
        let moved = store.move_tabs(&[102], None, 1).unwrap();
        assert_eq!(moved.value[0].index, 1);
        assert!(store.move_tabs(&[102], Some(11), 0).is_err());
        assert!(store
            .create_tab(
                &CreateTabProps {
                    url: Some("javascript:alert(1)".into()),
                    ..CreateTabProps::default()
                },
                2_200,
            )
            .is_err());
        assert!(store
            .create_tab(
                &CreateTabProps {
                    url: Some("https://user:pass@example.com/".into()),
                    ..CreateTabProps::default()
                },
                2_200,
            )
            .is_err());

        // Removing the active tab activates a neighbour;
        // removing a window's last tab closes the window.
        let removed = store.remove_tabs(&[new_id]).unwrap();
        assert_eq!(removed.value, vec![new_id]);
        assert_eq!(
            store.tabs_in_window(10).iter().filter(|t| t.active).count(),
            1
        );
        let closed = store.remove_tabs(&[103]).unwrap();
        assert!(closed
            .events
            .iter()
            .any(|e| e.label() == "windows.onRemoved"));
        assert!(store.get_window(11).is_none());
        // Atomicity: one bad id refuses the whole remove.
        assert!(store.remove_tabs(&[100, 999]).is_err());
        assert!(store.get_tab(100).is_some());
    }

    #[test]
    fn windows_focus_bounds_and_tab_migration() {
        let mut store = seeded();
        let created = store
            .create_window(
                &CreateWindowProps {
                    urls: vec![
                        "https://a.example.com/".into(),
                        "https://b.example.com/".into(),
                    ],
                    window_type: Some(WindowType::Popup),
                    width: Some(800),
                    height: Some(600),
                    ..CreateWindowProps::default()
                },
                3_000,
            )
            .unwrap();
        assert!(created.value.focused);
        assert_eq!(store.tabs_in_window(created.value.id).len(), 2);
        assert_eq!(store.last_focused_window_id(), Some(created.value.id));
        let updated = store
            .update_window(
                created.value.id,
                &UpdateWindowProps {
                    state: Some(WindowState::Maximized),
                    focused: Some(false),
                    ..UpdateWindowProps::default()
                },
            )
            .unwrap();
        assert_eq!(updated.value.state, WindowState::Maximized);
        assert_eq!(store.focused_window_id(), None);
        assert_eq!(store.last_focused_window_id(), Some(created.value.id));
        assert!(updated
            .events
            .iter()
            .any(|e| e.label() == "windows.onBoundsChanged"));
        // Migrate a tab into a fresh window.
        let migrated = store
            .create_window(
                &CreateWindowProps {
                    tab_id: Some(102),
                    ..CreateWindowProps::default()
                },
                3_100,
            )
            .unwrap();
        assert_eq!(store.get_tab(102).unwrap().window_id, migrated.value.id);
        assert!(migrated
            .events
            .iter()
            .any(|e| e.label() == "tabs.onDetached"));
        let removed = store.remove_window(migrated.value.id).unwrap();
        assert_eq!(removed.value, vec![102]);
        assert!(store.get_tab(102).is_none());
    }

    #[test]
    fn groups_zoom_discard_duplicate_highlight() {
        let mut store = seeded();
        assert!(store.group_tabs(&[100, 101], None, None).is_err(), "pinned");
        let group = store.group_tabs(&[101, 102], None, None).unwrap();
        assert_eq!(store.get_tab(101).unwrap().group_id, group.value.id);
        let updated = store
            .update_group(
                group.value.id,
                Some("Work"),
                Some(GroupColor::Blue),
                Some(true),
            )
            .unwrap();
        assert_eq!(updated.value.title, "Work");
        assert_eq!(
            store
                .query_groups(&GroupQuery {
                    color: Some(GroupColor::Blue),
                    ..GroupQuery::default()
                })
                .len(),
            1
        );
        store.ungroup_tabs(&[102]).unwrap();
        assert_eq!(store.get_tab(102).unwrap().group_id, TAB_GROUP_ID_NONE);
        store.ungroup_tabs(&[101]).unwrap();
        assert!(
            store.get_group(group.value.id).is_none(),
            "empty group pruned"
        );

        let zoom = store.set_zoom(101, 1.5).unwrap();
        assert_eq!(zoom.value, 1.5);
        assert!(zoom.events.iter().any(|e| e.label() == "tabs.onZoomChange"));
        assert_eq!(store.set_zoom(101, 0.0).unwrap().value, 1.0);
        assert!(store.set_zoom(101, 99.0).is_err());

        assert!(store.discard_tab(Some(101)).is_err(), "active tab");
        let discarded = store.discard_tab(Some(102)).unwrap();
        assert!(discarded.value.unwrap().discarded);
        let dup = store.duplicate_tab(102, 4_000).unwrap();
        assert!(dup.value.active);
        assert_eq!(dup.value.opener_tab_id, Some(102));
        let highlighted = store.highlight_tabs(10, &[101, 102]).unwrap();
        assert!(highlighted
            .events
            .iter()
            .any(|e| e.label() == "tabs.onHighlighted"));
        assert!(store.get_tab(101).unwrap().active);
        assert!(store.get_tab(102).unwrap().highlighted);
    }

    #[test]
    fn persistence_round_trip_incognito_never_written_hostile_refused() {
        let store = seeded();
        let text = store.serialize();
        assert!(!text.contains("private"), "incognito URL leaked: {text}");
        let restored = ExtensionTabs::deserialize(&text).unwrap();
        assert_eq!(restored.window_count(), 1);
        assert_eq!(restored.tab_count(), 3);
        assert_eq!(restored.focused_window_id(), Some(10));
        assert!(restored.get_tab(100).unwrap().pinned);
        // Next IDs stay monotonic past seeded IDs.
        let mut restored = restored;
        let created = restored
            .create_tab(&CreateTabProps::default(), 5_000)
            .unwrap();
        assert!(created.value.id > 103);
        // Hostile states refuse whole.
        assert!(ExtensionTabs::deserialize("garbage").is_err());
        assert!(ExtensionTabs::deserialize(&format!("{text}extra")).is_err());
        let tampered = text.replacen("https://example.com/docs", "javascript:alert(1)", 1);
        assert!(ExtensionTabs::deserialize(&tampered).is_err());
        assert!(ExtensionTabs::deserialize(&"x".repeat(MAX_TABS_STATE_BYTES + 1)).is_err());
    }

    #[test]
    fn seed_validation_and_restart() {
        let mut store = ExtensionTabs::new();
        // Two active tabs in one window refuse whole.
        let window = ExtWindow {
            id: 1,
            focused: true,
            top: 0,
            left: 0,
            width: 800,
            height: 600,
            incognito: false,
            window_type: WindowType::Normal,
            state: WindowState::Normal,
            always_on_top: false,
        };
        let mut a = ExtTab::blank(1, 1, false, 0);
        a.active = true;
        a.highlighted = true;
        let mut b = ExtTab::blank(2, 1, false, 0);
        b.index = 1;
        b.active = true;
        b.highlighted = true;
        assert!(store
            .seed(vec![window.clone()], vec![a, b], Vec::new())
            .is_err());
        assert_eq!(store.tab_count(), 0, "failed seed changed nothing");

        let mut store = seeded();
        let events = store.browser_restart();
        assert!(store.get_window(11).is_none(), "incognito dies on restart");
        assert!(store.get_window(10).is_some());
        assert!(!events.is_empty());
        // Shell feed plans onUpdated only on real change.
        let events = store
            .mark_tab_loaded(
                101,
                Some("Docs v2"),
                Some("https://example.com/f.ico"),
                6_000,
            )
            .unwrap();
        assert_eq!(events.len(), 1);
        assert!(store
            .mark_tab_loaded(
                101,
                Some("Docs v2"),
                Some("https://example.com/f.ico"),
                6_100
            )
            .unwrap()
            .is_empty());
        // Replacement keeps references.
        store.replace_tab(102, 500).unwrap();
        assert!(store.get_tab(500).is_some());
        assert!(store.replace_tab(500, 101).is_err());
    }
}
