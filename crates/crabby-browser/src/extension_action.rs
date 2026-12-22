//! Extension action / popup / options / side-panel UI state:
//! the model layer behind `chrome.action` (MV3),
//! `chrome.browserAction` / `chrome.pageAction` (MV2),
//! `chrome.runtime.openOptionsPage` and `chrome.sidePanel`.
//!
//! This closes the "options/popup/action UI" item in
//! GAPS.md. It sits beside the manifest model
//! ([`crate::extensions`]), the installed-extension registry
//! ([`crate::extension_registry`]), the storage model
//! ([`crate::extension_storage`]) and the update-check model
//! ([`crate::extension_update`]): the registry decides what
//! is installed and granted; this model is provisioned per
//! installed extension from its manifest and then answers
//! the toolbar-UI state questions a future `chrome.*` /
//! `browser.*` runtime and the shell would ask.
//!
//! Semantics modeled on Chrome:
//! - Global defaults come from the manifest (`action` /
//!   `browser_action` / `page_action`, `options_page` /
//!   `options_ui`, `side_panel.default_path`). Runtime
//!   setters (`setTitle`, `setPopup`, `setIcon`,
//!   `enable`/`disable`, `setBadgeText`,
//!   `setBadgeBackgroundColor`, `setBadgeTextColor`) write
//!   either the global override or a per-tab override; a
//!   per-tab value wins over the global one, which wins over
//!   the manifest default. An explicitly empty popup is a
//!   real state ("no popup, fire `onClicked`"), distinct
//!   from "never set".
//! - Per-tab action state resets when the tab navigates
//!   (Chrome's rule); side-panel per-tab options survive
//!   navigation and die with the tab. Closing a tab drops
//!   every extension's state for it and closes popup /
//!   panel / options sessions bound to it.
//! - A toolbar click resolves in Chrome's order: hidden
//!   page action and disabled action do nothing, an
//!   `openPanelOnActionClick` side-panel behavior opens the
//!   panel, a non-empty popup opens the popup, otherwise
//!   `onClicked` fires (queued here for the runtime to
//!   dispatch; nothing is executed by this model).
//! - One popup at a time, sized within Chrome's popup
//!   bounds (25x25 minimum, 800x600 maximum), closed by
//!   focus loss, navigation, tab close, or another popup.
//! - Options pages open embedded or in a tab per
//!   `options_ui.open_in_tab` (legacy `options_page` is a
//!   full tab); re-opening focuses the existing instance
//!   instead of duplicating it.
//! - Side panels need the `sidePanel` permission: default
//!   and per-tab path/enabled options, the
//!   `openPanelOnActionClick` behavior, and one panel
//!   session per window whose content follows the active
//!   tab's options.
//! - Toolbar pinning/order is user state and persists;
//!   badge/title/popup runtime state does not survive a
//!   restart in Chrome and is not persisted here either.
//!   Persistence is bounded and re-validated whole on load.
//!
//! Honest scope: this is the state/decision model only.
//! There is still no extension runtime, no `chrome.*` JS
//! dispatch into it, and no shell rendering of toolbar
//! buttons, popups, options pages or side panels yet (see
//! GAPS.md). Icon image bytes are never held here, only
//! validated package-relative paths; the manifest model's
//! `default_icon` size map loses its sizes, so manifest
//! icons enter with unknown size (labeled where it matters).

use std::collections::{BTreeMap, VecDeque};

use crate::extension_package::is_valid_extension_id;
use crate::extensions::{validate_resource_path, ExtensionManifest};

/// Extensions that may hold UI state at once (matches the
/// registry's installed-extension cap).
pub const MAX_ACTION_EXTENSIONS: usize = 256;
/// Tabs one extension may hold per-tab overrides for
/// (labeled subset cap; Chrome bounds this only by tab
/// count, so a hostile caller cannot grow state unbounded).
pub const MAX_ACTION_TABS_PER_EXTENSION: usize = 512;
/// Longest action title accepted, in chars (labeled subset
/// cap; Chrome truncates visually instead).
pub const MAX_ACTION_TITLE_CHARS: usize = 256;
/// Longest badge text accepted, in chars (labeled subset
/// cap; Chrome displays roughly four characters and
/// truncates the rest visually).
pub const MAX_BADGE_TEXT_CHARS: usize = 32;
/// Most icon sizes in one icon set.
pub const MAX_ICON_SIZES: usize = 16;
/// Largest icon size key accepted, in pixels.
pub const MAX_ICON_SIZE_PX: u32 = 512;
/// Chrome popup minimum width/height, in CSS pixels.
pub const POPUP_MIN_PX: u32 = 25;
/// Chrome popup maximum width, in CSS pixels.
pub const POPUP_MAX_WIDTH_PX: u32 = 800;
/// Chrome popup maximum height, in CSS pixels.
pub const POPUP_MAX_HEIGHT_PX: u32 = 600;
/// Queued `onClicked` events kept for the runtime; older
/// events drop past this (labeled subset cap).
pub const MAX_QUEUED_CLICK_EVENTS: usize = 256;
/// Change records kept before the oldest drop (labeled
/// subset cap, mirroring the storage model's bounded
/// `onChanged` reporting).
pub const MAX_ACTION_CHANGE_RECORDS: usize = 1_024;
/// Persisted toolbar state accepted by
/// [`ExtensionActionUi::apply_state`].
pub const MAX_ACTION_STATE_BYTES: usize = 1_048_576;

/// Default badge background when the extension never set
/// one. Chrome's exact default is not published as an API
/// constant; this neutral dark gray is a labeled model
/// choice, not a Chrome-exact claim.
pub const DEFAULT_BADGE_BACKGROUND: BadgeColor = BadgeColor([0x5f, 0x63, 0x68, 0xff]);
/// Default badge text color (white, as in Chrome).
pub const DEFAULT_BADGE_TEXT_COLOR: BadgeColor = BadgeColor([0xff, 0xff, 0xff, 0xff]);

// ---------------------------------------------------------------- colors

/// An RGBA badge color, Chrome's `ColorArray` form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadgeColor(pub [u8; 4]);

impl BadgeColor {
    pub fn from_rgba(rgba: [u8; 4]) -> Self {
        BadgeColor(rgba)
    }

    /// Parse Chrome's string color form: `#RGB`, `#RGBA`,
    /// `#RRGGBB`, `#RRGGBBAA`, or a basic CSS color name.
    /// Anything else is refused by name rather than guessed.
    pub fn parse(text: &str) -> Result<Self, String> {
        let named: [(&str, [u8; 4]); 16] = [
            ("black", [0, 0, 0, 255]),
            ("silver", [192, 192, 192, 255]),
            ("gray", [128, 128, 128, 255]),
            ("grey", [128, 128, 128, 255]),
            ("white", [255, 255, 255, 255]),
            ("maroon", [128, 0, 0, 255]),
            ("red", [255, 0, 0, 255]),
            ("purple", [128, 0, 128, 255]),
            ("fuchsia", [255, 0, 255, 255]),
            ("green", [0, 128, 0, 255]),
            ("lime", [0, 255, 0, 255]),
            ("olive", [128, 128, 0, 255]),
            ("yellow", [255, 255, 0, 255]),
            ("navy", [0, 0, 128, 255]),
            ("blue", [0, 0, 255, 255]),
            ("teal", [0, 128, 128, 255]),
        ];
        let lower = text.trim().to_ascii_lowercase();
        if let Some((_, rgba)) = named.iter().find(|(name, _)| *name == lower) {
            return Ok(BadgeColor(*rgba));
        }
        let hex = lower
            .strip_prefix('#')
            .ok_or_else(|| format!("badge color \"{text}\" is not a hex or named color"))?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("badge color \"{text}\" has non-hex digits"));
        }
        let nibble = |b: u8| -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => 0,
            }
        };
        let bytes = hex.as_bytes();
        let pair = |i: usize| nibble(bytes[i]) * 16 + nibble(bytes[i + 1]);
        let rgba = match bytes.len() {
            3 => [
                nibble(bytes[0]) * 17,
                nibble(bytes[1]) * 17,
                nibble(bytes[2]) * 17,
                255,
            ],
            4 => [
                nibble(bytes[0]) * 17,
                nibble(bytes[1]) * 17,
                nibble(bytes[2]) * 17,
                nibble(bytes[3]) * 17,
            ],
            6 => [pair(0), pair(2), pair(4), 255],
            8 => [pair(0), pair(2), pair(4), pair(6)],
            _ => {
                return Err(format!(
                    "badge color \"{text}\" must be #RGB, #RGBA, #RRGGBB or #RRGGBBAA"
                ))
            }
        };
        Ok(BadgeColor(rgba))
    }

    /// `#rrggbbaa` canonical form.
    pub fn to_hex(&self) -> String {
        let [r, g, b, a] = self.0;
        format!("#{r:02x}{g:02x}{b:02x}{a:02x}")
    }
}

// ---------------------------------------------------------------- icons

/// A validated set of package-relative icon paths keyed by
/// pixel size; size 0 means "unknown" (the manifest model's
/// `default_icon` size map loses its sizes, so manifest
/// icons enter that way).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IconSet {
    /// `(size_px, path)` sorted by size, unknown (0) first.
    pub paths: Vec<(u32, String)>,
}

impl IconSet {
    /// Build from a `setIcon` size map. Every path must be a
    /// contained package-relative image path; duplicate
    /// sizes and oversized sets are refused whole.
    pub fn from_size_map(entries: &[(u32, &str)]) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("icon set is empty".into());
        }
        if entries.len() > MAX_ICON_SIZES {
            return Err(format!(
                "icon set has {} sizes, past the cap of {MAX_ICON_SIZES}",
                entries.len()
            ));
        }
        let mut paths: Vec<(u32, String)> = Vec::new();
        for (size, raw) in entries {
            if *size == 0 || *size > MAX_ICON_SIZE_PX {
                return Err(format!(
                    "icon size {size} is outside 1..={MAX_ICON_SIZE_PX}"
                ));
            }
            if paths.iter().any(|(seen, _)| seen == size) {
                return Err(format!("icon set repeats size {size}"));
            }
            paths.push((*size, validate_icon_path(raw)?));
        }
        paths.sort_by_key(|(size, _)| *size);
        Ok(IconSet { paths })
    }

    /// The path to paint at `size_px`: the smallest icon at
    /// least that large, else the largest available, else
    /// an unknown-size manifest icon.
    pub fn pick(&self, size_px: u32) -> Option<&str> {
        let sized: Vec<&(u32, String)> = self.paths.iter().filter(|(s, _)| *s > 0).collect();
        if let Some((_, path)) = sized.iter().find(|(s, _)| *s >= size_px) {
            return Some(path);
        }
        if let Some((_, path)) = sized.last() {
            return Some(path);
        }
        self.paths.first().map(|(_, path)| path.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

fn validate_icon_path(raw: &str) -> Result<String, String> {
    let cleaned = validate_resource_path(raw)?;
    let lower = cleaned.to_ascii_lowercase();
    const IMAGE_EXTS: [&str; 8] = [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico",
    ];
    if !IMAGE_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return Err(format!(
            "icon path \"{cleaned}\" does not end in an image extension ({})",
            IMAGE_EXTS.join("/")
        ));
    }
    Ok(cleaned)
}

/// Validate a popup / side-panel page path: a contained
/// package-relative HTML path, optionally carrying a query
/// string (Chrome allows `popup.html?state=1`). Fragments
/// and absolute URLs are refused.
fn validate_page_path(raw: &str, what: &str) -> Result<String, String> {
    if raw.contains('#') {
        return Err(format!("{what} path \"{raw}\" carries a fragment"));
    }
    let (path, query) = match raw.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (raw, None),
    };
    let cleaned = validate_resource_path(path).map_err(|e| format!("{what} {e}"))?;
    let lower = cleaned.to_ascii_lowercase();
    if !lower.ends_with(".html") && !lower.ends_with(".htm") {
        return Err(format!("{what} path \"{cleaned}\" is not an HTML page"));
    }
    match query {
        Some(query) => {
            if query.is_empty()
                || query
                    .chars()
                    .any(|c| (c as u32) < 0x20 || c == '\u{7f}' || c == ' ')
            {
                return Err(format!("{what} path \"{raw}\" has an invalid query string"));
            }
            Ok(format!("{cleaned}?{query}"))
        }
        None => Ok(cleaned),
    }
}

fn validate_title(raw: &str) -> Result<String, String> {
    if raw.chars().count() > MAX_ACTION_TITLE_CHARS {
        return Err(format!(
            "action title past the {MAX_ACTION_TITLE_CHARS}-char cap"
        ));
    }
    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err("action title contains control characters".into());
    }
    Ok(raw.to_string())
}

fn validate_badge_text(raw: &str) -> Result<String, String> {
    if raw.chars().count() > MAX_BADGE_TEXT_CHARS {
        return Err(format!(
            "badge text past the {MAX_BADGE_TEXT_CHARS}-char cap"
        ));
    }
    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err("badge text contains control characters".into());
    }
    Ok(raw.to_string())
}

fn check_tab(tab: Option<i64>) -> Result<(), String> {
    match tab {
        Some(tab) if tab < 0 => Err(format!("tab id {tab} is not a real tab")),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- types

/// Which toolbar action an extension declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    /// MV3 `action`.
    Action,
    /// MV2 `browser_action` (always visible).
    BrowserAction,
    /// MV2 `page_action` (hidden until shown per tab).
    PageAction,
}

impl ActionKind {
    pub fn manifest_key(&self) -> &'static str {
        match self {
            ActionKind::Action => "action",
            ActionKind::BrowserAction => "browser_action",
            ActionKind::PageAction => "page_action",
        }
    }
}

/// The resolved toolbar state for one extension, global or
/// for one tab: what the shell would paint right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionStateView {
    pub kind: ActionKind,
    pub title: String,
    /// `None` means no popup: a click fires `onClicked`.
    pub popup: Option<String>,
    pub icon: IconSet,
    pub enabled: bool,
    /// Empty means no badge.
    pub badge_text: String,
    pub badge_background: BadgeColor,
    pub badge_text_color: BadgeColor,
    /// Page actions start hidden; the others are always
    /// visible (disabled ones paint greyed, not hidden).
    pub visible: bool,
}

/// Side-panel options resolved for one tab (or globally).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidePanelView {
    pub path: Option<String>,
    pub enabled: bool,
}

/// One queued `chrome.action.onClicked` delivery. The model
/// queues; the future runtime dispatches. Nothing executes
/// here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionClickEvent {
    pub extension_id: String,
    pub tab: i64,
    pub window: i64,
}

/// What a toolbar click decided, in Chrome's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClickOutcome {
    /// Page action not shown on this tab; nothing happens.
    Hidden,
    /// Action disabled for this tab; nothing happens.
    Disabled,
    /// `openPanelOnActionClick` behavior: open the panel.
    OpenSidePanel(SidePanelSession),
    /// A popup page is set: open it.
    OpenPopup(PopupSession),
    /// No popup: `onClicked` was queued for the runtime.
    FireOnClicked(ActionClickEvent),
}

/// The one open popup, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopupSession {
    pub extension_id: String,
    pub tab: i64,
    pub window: i64,
    /// `chrome-extension://<id>/<path>` URL to load.
    pub url: String,
    pub width_px: u32,
    pub height_px: u32,
}

/// Why a popup closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopupCloseReason {
    FocusLost,
    Navigated,
    TabClosed,
    Replaced,
    ExtensionRemoved,
    Explicit,
}

/// What opening the options page decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionsOutcome {
    /// The extension declares no options page.
    NoOptionsPage,
    /// Open embedded (the `options_ui` default).
    OpenEmbedded { url: String },
    /// Open in a full tab (legacy page or `open_in_tab`).
    OpenTab { url: String },
    /// Already open embedded; focus it, do not duplicate.
    FocusEmbedded { url: String },
    /// Already open in this tab; focus it.
    FocusTab { tab: i64, url: String },
}

/// One window's open side panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidePanelSession {
    pub extension_id: String,
    pub window: i64,
    /// The tab the panel was opened for; content follows
    /// the active tab's options after that.
    pub tab: i64,
    /// `chrome-extension://<id>/<path>` URL to load.
    pub url: String,
}

/// Which field a change record describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionField {
    Title,
    Popup,
    Icon,
    Enabled,
    BadgeText,
    BadgeBackground,
    BadgeTextColor,
    Visibility,
    SidePanelOptions,
    SidePanelBehavior,
    Pinned,
}

/// A bounded change record, the shape a future
/// `chrome.action` change notification / shell repaint
/// would consume. Only actual changes record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionChange {
    pub extension_id: String,
    /// `None` for a global change.
    pub tab: Option<i64>,
    pub field: ActionField,
}

/// Counts-only health view (no titles, badges or paths).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActionUiUsage {
    pub extensions: usize,
    pub pinned: usize,
    pub tab_states: usize,
    pub popup_open: bool,
    pub panels_open: usize,
    pub queued_clicks: usize,
}

// ---------------------------------------------------------------- internals

/// Runtime overrides at one scope (global or one tab).
/// `title`/`popup` are double-options: outer `None` means
/// "never set at this scope", inner `None` means
/// "explicitly cleared at this scope".
#[derive(Clone, Debug, Default)]
struct Overrides {
    title: Option<Option<String>>,
    popup: Option<Option<String>>,
    icon: Option<IconSet>,
    enabled: Option<bool>,
    badge_text: Option<String>,
    badge_background: Option<BadgeColor>,
    badge_text_color: Option<BadgeColor>,
}

#[derive(Clone, Debug, Default)]
struct TabState {
    overrides: Overrides,
    page_action_visible: Option<bool>,
    side_panel_path: Option<Option<String>>,
    side_panel_enabled: Option<bool>,
}

#[derive(Clone, Debug)]
struct ExtensionUi {
    name: String,
    kind: Option<ActionKind>,
    default_title: Option<String>,
    default_popup: Option<String>,
    default_icon: IconSet,
    options_page: Option<String>,
    options_open_in_tab: bool,
    side_panel_default_path: Option<String>,
    has_side_panel_permission: bool,
    global: Overrides,
    tabs: BTreeMap<i64, TabState>,
    side_panel_global_path: Option<Option<String>>,
    side_panel_global_enabled: Option<bool>,
    open_panel_on_action_click: bool,
}

impl ExtensionUi {
    fn require_action(&self, id: &str) -> Result<ActionKind, String> {
        self.kind.ok_or_else(|| {
            format!("extension {id} declares no action, browser_action or page_action")
        })
    }
    fn require_side_panel(&self, id: &str) -> Result<(), String> {
        if self.has_side_panel_permission {
            Ok(())
        } else {
            Err(format!(
                "extension {id} does not hold the sidePanel permission"
            ))
        }
    }
    fn tab_state_mut(&mut self, tab: i64) -> Result<&mut TabState, String> {
        if !self.tabs.contains_key(&tab) && self.tabs.len() >= MAX_ACTION_TABS_PER_EXTENSION {
            return Err(format!(
                "per-tab action state past the {MAX_ACTION_TABS_PER_EXTENSION}-tab cap"
            ));
        }
        Ok(self.tabs.entry(tab).or_default())
    }
    fn overrides_mut(&mut self, tab: Option<i64>) -> Result<&mut Overrides, String> {
        match tab {
            None => Ok(&mut self.global),
            Some(tab) => Ok(&mut self.tab_state_mut(tab)?.overrides),
        }
    }
}

/// The extension toolbar-UI state model. Provision one
/// entry per installed extension from its manifest; every
/// operation is keyed by validated extension ID so one
/// extension can never read or mutate another's UI state.
#[derive(Default)]
pub struct ExtensionActionUi {
    extensions: BTreeMap<String, ExtensionUi>,
    /// Provision order, for unpinned toolbar ordering.
    provision_order: Vec<String>,
    /// Pinned extension IDs in toolbar order (user state).
    pinned: Vec<String>,
    popup: Option<PopupSession>,
    /// Window id -> open panel.
    panels: BTreeMap<i64, SidePanelSession>,
    /// Extension id -> options tab id (open-in-tab mode).
    options_tabs: BTreeMap<String, i64>,
    /// Extensions with an embedded options page open.
    options_embedded: Vec<String>,
    click_queue: VecDeque<ActionClickEvent>,
    changes: VecDeque<ActionChange>,
}

impl ExtensionActionUi {
    pub fn new() -> Self {
        Self::default()
    }

    fn record(&mut self, extension_id: &str, tab: Option<i64>, field: ActionField) {
        if self.changes.len() >= MAX_ACTION_CHANGE_RECORDS {
            self.changes.pop_front();
        }
        self.changes.push_back(ActionChange {
            extension_id: extension_id.to_string(),
            tab,
            field,
        });
    }

    /// Drain queued change records (oldest first).
    pub fn drain_changes(&mut self) -> Vec<ActionChange> {
        self.changes.drain(..).collect()
    }

    /// Drain queued `onClicked` events (oldest first).
    pub fn drain_click_events(&mut self) -> Vec<ActionClickEvent> {
        self.click_queue.drain(..).collect()
    }

    pub fn usage(&self) -> ActionUiUsage {
        ActionUiUsage {
            extensions: self.extensions.len(),
            pinned: self.pinned.len(),
            tab_states: self.extensions.values().map(|e| e.tabs.len()).sum(),
            popup_open: self.popup.is_some(),
            panels_open: self.panels.len(),
            queued_clicks: self.click_queue.len(),
        }
    }

    // ------------------------------------------------------------ provisioning

    /// Provision UI state for one installed extension from
    /// its validated manifest. Re-provisioning the same ID
    /// (an update) keeps pinning but resets runtime state,
    /// as a Chrome extension reload does.
    pub fn provision(
        &mut self,
        extension_id: &str,
        manifest: &ExtensionManifest,
    ) -> Result<(), String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("invalid extension ID \"{extension_id}\""));
        }
        if !self.extensions.contains_key(extension_id)
            && self.extensions.len() >= MAX_ACTION_EXTENSIONS
        {
            return Err(format!(
                "action UI state past the {MAX_ACTION_EXTENSIONS}-extension cap"
            ));
        }
        let (kind, default_title, default_popup, default_icon) = match &manifest.action {
            Some(action) => {
                let kind = match action.kind.as_str() {
                    "action" => ActionKind::Action,
                    "browser_action" => ActionKind::BrowserAction,
                    "page_action" => ActionKind::PageAction,
                    other => return Err(format!("unknown action kind \"{other}\"")),
                };
                // The manifest model drops default_icon sizes;
                // keep the paths at unknown size (0).
                let icon = IconSet {
                    paths: action
                        .default_icon
                        .iter()
                        .map(|path| (0, path.clone()))
                        .collect(),
                };
                (
                    Some(kind),
                    action.default_title.clone(),
                    action.default_popup.clone(),
                    icon,
                )
            }
            None => (None, None, None, IconSet::default()),
        };
        let has_side_panel_permission = manifest.permissions.iter().any(|p| p.name == "sidePanel");
        if !self.extensions.contains_key(extension_id) {
            self.provision_order.push(extension_id.to_string());
        }
        self.extensions.insert(
            extension_id.to_string(),
            ExtensionUi {
                name: manifest.name.clone(),
                kind,
                default_title,
                default_popup,
                default_icon,
                options_page: manifest.options_page.clone(),
                options_open_in_tab: manifest.options_open_in_tab,
                side_panel_default_path: manifest.side_panel_default_path.clone(),
                has_side_panel_permission,
                global: Overrides::default(),
                tabs: BTreeMap::new(),
                side_panel_global_path: None,
                side_panel_global_enabled: None,
                open_panel_on_action_click: false,
            },
        );
        Ok(())
    }

    /// Remove all UI state for an extension (uninstall):
    /// unpin, close its popup/panels/options, drop queued
    /// clicks for it. Returns whether it was provisioned.
    pub fn remove_extension(&mut self, extension_id: &str) -> bool {
        if self.extensions.remove(extension_id).is_none() {
            return false;
        }
        self.provision_order.retain(|id| id != extension_id);
        self.pinned.retain(|id| id != extension_id);
        if self
            .popup
            .as_ref()
            .is_some_and(|p| p.extension_id == extension_id)
        {
            self.popup = None;
        }
        self.panels.retain(|_, s| s.extension_id != extension_id);
        self.options_tabs.remove(extension_id);
        self.options_embedded.retain(|id| id != extension_id);
        self.click_queue.retain(|e| e.extension_id != extension_id);
        true
    }

    pub fn is_provisioned(&self, extension_id: &str) -> bool {
        self.extensions.contains_key(extension_id)
    }

    fn get(&self, extension_id: &str) -> Result<&ExtensionUi, String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("invalid extension ID \"{extension_id}\""));
        }
        self.extensions
            .get(extension_id)
            .ok_or_else(|| format!("extension {extension_id} is not provisioned"))
    }

    fn get_mut(&mut self, extension_id: &str) -> Result<&mut ExtensionUi, String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("invalid extension ID \"{extension_id}\""));
        }
        self.extensions
            .get_mut(extension_id)
            .ok_or_else(|| format!("extension {extension_id} is not provisioned"))
    }

    // ------------------------------------------------------------ resolved state

    /// The resolved toolbar state, global (`tab: None`) or
    /// for one tab. Errors when the extension declares no
    /// action at all.
    pub fn state(&self, extension_id: &str, tab: Option<i64>) -> Result<ActionStateView, String> {
        check_tab(tab)?;
        let ext = self.get(extension_id)?;
        let kind = ext.require_action(extension_id)?;
        let tab_state = tab.and_then(|t| ext.tabs.get(&t));
        let tab_over = tab_state.map(|t| &t.overrides);
        let pick =
            |tab_value: Option<&String>, global: Option<&String>| tab_value.or(global).cloned();
        let title = match tab_over.and_then(|o| o.title.as_ref()) {
            Some(title) => title.clone(),
            None => match &ext.global.title {
                Some(title) => title.clone(),
                None => ext.default_title.clone(),
            },
        }
        .unwrap_or_else(|| ext.name.clone());
        let popup = match tab_over.and_then(|o| o.popup.as_ref()) {
            Some(popup) => popup.clone(),
            None => match &ext.global.popup {
                Some(popup) => popup.clone(),
                None => ext.default_popup.clone(),
            },
        };
        let icon = tab_over
            .and_then(|o| o.icon.clone())
            .or_else(|| ext.global.icon.clone())
            .unwrap_or_else(|| ext.default_icon.clone());
        let enabled = tab_over
            .and_then(|o| o.enabled)
            .or(ext.global.enabled)
            .unwrap_or(true);
        let badge_text = pick(
            tab_over.and_then(|o| o.badge_text.as_ref()),
            ext.global.badge_text.as_ref(),
        )
        .unwrap_or_default();
        let badge_background = tab_over
            .and_then(|o| o.badge_background)
            .or(ext.global.badge_background)
            .unwrap_or(DEFAULT_BADGE_BACKGROUND);
        let badge_text_color = tab_over
            .and_then(|o| o.badge_text_color)
            .or(ext.global.badge_text_color)
            .unwrap_or(DEFAULT_BADGE_TEXT_COLOR);
        let visible = match kind {
            ActionKind::PageAction => tab_state
                .and_then(|t| t.page_action_visible)
                .unwrap_or(false),
            _ => true,
        };
        Ok(ActionStateView {
            kind,
            title,
            popup,
            icon,
            enabled,
            badge_text,
            badge_background,
            badge_text_color,
            visible,
        })
    }

    // ------------------------------------------------------------ setters

    /// `setTitle`: `Some("")`/`None` clears to the manifest
    /// default at this scope (Chrome resets on empty).
    pub fn set_title(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        title: Option<&str>,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let value = match title {
            Some(text) if !text.is_empty() => Some(validate_title(text)?),
            _ => None,
        };
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        // Unlike popup, title has no explicit-empty state in
        // Chrome: clearing removes this scope's override so
        // resolution falls back to global, then manifest.
        let slot = &mut ext.overrides_mut(tab)?.title;
        let next = value.map(Some);
        if *slot != next {
            *slot = next;
            self.record(extension_id, tab, ActionField::Title);
        }
        Ok(())
    }

    /// `setPopup`: `Some("")`/`None` explicitly clears the
    /// popup at this scope so clicks fire `onClicked`
    /// instead of opening the manifest popup.
    pub fn set_popup(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        popup: Option<&str>,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let value = match popup {
            Some(text) if !text.is_empty() => Some(validate_page_path(text, "popup")?),
            _ => None,
        };
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        let slot = &mut ext.overrides_mut(tab)?.popup;
        if *slot != Some(value.clone()) {
            *slot = Some(value);
            self.record(extension_id, tab, ActionField::Popup);
        }
        Ok(())
    }

    /// `setIcon` with a size map of package-relative paths.
    /// Image bytes (`imageData`) are the runtime's concern;
    /// this model holds validated paths only.
    pub fn set_icon(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        entries: &[(u32, &str)],
    ) -> Result<(), String> {
        check_tab(tab)?;
        let icon = IconSet::from_size_map(entries)?;
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        let slot = &mut ext.overrides_mut(tab)?.icon;
        if slot.as_ref() != Some(&icon) {
            *slot = Some(icon);
            self.record(extension_id, tab, ActionField::Icon);
        }
        Ok(())
    }

    /// `enable` / `disable` at global or per-tab scope.
    pub fn set_enabled(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        enabled: bool,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        let slot = &mut ext.overrides_mut(tab)?.enabled;
        if *slot != Some(enabled) {
            *slot = Some(enabled);
            self.record(extension_id, tab, ActionField::Enabled);
        }
        Ok(())
    }

    /// `setBadgeText`: empty text clears the badge.
    pub fn set_badge_text(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        text: &str,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let value = validate_badge_text(text)?;
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        let slot = &mut ext.overrides_mut(tab)?.badge_text;
        if slot.as_deref() != Some(value.as_str()) {
            *slot = Some(value);
            self.record(extension_id, tab, ActionField::BadgeText);
        }
        Ok(())
    }

    pub fn set_badge_background_color(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        color: BadgeColor,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        let slot = &mut ext.overrides_mut(tab)?.badge_background;
        if *slot != Some(color) {
            *slot = Some(color);
            self.record(extension_id, tab, ActionField::BadgeBackground);
        }
        Ok(())
    }

    pub fn set_badge_text_color(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        color: BadgeColor,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let ext = self.get_mut(extension_id)?;
        ext.require_action(extension_id)?;
        let slot = &mut ext.overrides_mut(tab)?.badge_text_color;
        if *slot != Some(color) {
            *slot = Some(color);
            self.record(extension_id, tab, ActionField::BadgeTextColor);
        }
        Ok(())
    }

    /// MV2 `pageAction.show` / `hide` for one tab. Refused
    /// for `action`/`browser_action`, which are always
    /// visible in Chrome.
    pub fn set_page_action_visible(
        &mut self,
        extension_id: &str,
        tab: i64,
        visible: bool,
    ) -> Result<(), String> {
        check_tab(Some(tab))?;
        let ext = self.get_mut(extension_id)?;
        match ext.require_action(extension_id)? {
            ActionKind::PageAction => {}
            kind => {
                return Err(format!(
                    "{} actions are always visible; show/hide is page_action only",
                    kind.manifest_key()
                ))
            }
        }
        let slot = &mut ext.tab_state_mut(tab)?.page_action_visible;
        if *slot != Some(visible) {
            *slot = Some(visible);
            self.record(extension_id, Some(tab), ActionField::Visibility);
        }
        Ok(())
    }

    // ------------------------------------------------------------ tab lifecycle

    /// The tab navigated: per-tab action overrides and
    /// page-action visibility reset for every extension
    /// (Chrome's rule), an open popup bound to the tab
    /// closes, and side-panel per-tab options survive.
    /// Returns how many extensions held state for the tab.
    pub fn tab_navigated(&mut self, tab: i64) -> usize {
        let mut touched = 0;
        for ext in self.extensions.values_mut() {
            if let Some(state) = ext.tabs.get_mut(&tab) {
                if state.overrides.title.is_some()
                    || state.overrides.popup.is_some()
                    || state.overrides.icon.is_some()
                    || state.overrides.enabled.is_some()
                    || state.overrides.badge_text.is_some()
                    || state.overrides.badge_background.is_some()
                    || state.overrides.badge_text_color.is_some()
                    || state.page_action_visible.is_some()
                {
                    touched += 1;
                }
                state.overrides = Overrides::default();
                state.page_action_visible = None;
            }
        }
        if self.popup.as_ref().is_some_and(|p| p.tab == tab) {
            self.popup = None;
        }
        touched
    }

    /// The tab closed: drop every extension's state for it
    /// and close popup/panel/options sessions bound to it.
    pub fn tab_closed(&mut self, tab: i64) {
        for ext in self.extensions.values_mut() {
            ext.tabs.remove(&tab);
        }
        if self.popup.as_ref().is_some_and(|p| p.tab == tab) {
            self.popup = None;
        }
        self.panels.retain(|_, s| s.tab != tab);
        self.options_tabs.retain(|_, t| *t != tab);
    }

    // ------------------------------------------------------------ click + popup

    fn extension_url(extension_id: &str, path: &str) -> String {
        format!("chrome-extension://{extension_id}/{path}")
    }

    /// Resolve a toolbar click in Chrome's order (see the
    /// module docs). Opening a popup replaces any open one;
    /// `onClicked` is queued, never executed here.
    pub fn click_action(
        &mut self,
        extension_id: &str,
        tab: i64,
        window: i64,
    ) -> Result<ClickOutcome, String> {
        check_tab(Some(tab))?;
        if window < 0 {
            return Err(format!("window id {window} is not a real window"));
        }
        let view = self.state(extension_id, Some(tab))?;
        if !view.visible {
            return Ok(ClickOutcome::Hidden);
        }
        if !view.enabled {
            return Ok(ClickOutcome::Disabled);
        }
        let ext = self.get(extension_id)?;
        if ext.open_panel_on_action_click {
            let panel = self.side_panel(extension_id, Some(tab))?;
            if panel.enabled {
                if let Some(path) = panel.path {
                    let session = SidePanelSession {
                        extension_id: extension_id.to_string(),
                        window,
                        tab,
                        url: Self::extension_url(extension_id, &path),
                    };
                    self.panels.insert(window, session.clone());
                    return Ok(ClickOutcome::OpenSidePanel(session));
                }
            }
        }
        if let Some(popup) = view.popup {
            let session = PopupSession {
                extension_id: extension_id.to_string(),
                tab,
                window,
                url: Self::extension_url(extension_id, &popup),
                width_px: 320,
                height_px: 400,
            };
            self.popup = Some(session.clone());
            return Ok(ClickOutcome::OpenPopup(session));
        }
        let event = ActionClickEvent {
            extension_id: extension_id.to_string(),
            tab,
            window,
        };
        if self.click_queue.len() >= MAX_QUEUED_CLICK_EVENTS {
            self.click_queue.pop_front();
        }
        self.click_queue.push_back(event.clone());
        Ok(ClickOutcome::FireOnClicked(event))
    }

    pub fn open_popup(&self) -> Option<&PopupSession> {
        self.popup.as_ref()
    }

    /// Resize the open popup to the page's requested size,
    /// clamped to Chrome's popup bounds. Returns the actual
    /// size and whether clamping changed the request.
    pub fn resize_popup(
        &mut self,
        width_px: u32,
        height_px: u32,
    ) -> Result<(u32, u32, bool), String> {
        let popup = self
            .popup
            .as_mut()
            .ok_or_else(|| "no popup is open".to_string())?;
        if width_px == 0 || height_px == 0 {
            return Err("popup size must be non-zero".into());
        }
        let width = width_px.clamp(POPUP_MIN_PX, POPUP_MAX_WIDTH_PX);
        let height = height_px.clamp(POPUP_MIN_PX, POPUP_MAX_HEIGHT_PX);
        popup.width_px = width;
        popup.height_px = height;
        Ok((width, height, width != width_px || height != height_px))
    }

    /// Close the open popup, if any. Returns what closed.
    pub fn close_popup(&mut self, _reason: PopupCloseReason) -> Option<PopupSession> {
        self.popup.take()
    }

    // ------------------------------------------------------------ options page

    /// `runtime.openOptionsPage`: decide embedded vs tab
    /// and focus an existing instance instead of opening a
    /// duplicate. The host reports the opened tab back via
    /// [`Self::note_options_tab_opened`].
    pub fn open_options(&mut self, extension_id: &str) -> Result<OptionsOutcome, String> {
        let ext = self.get(extension_id)?;
        let Some(page) = ext.options_page.clone() else {
            return Ok(OptionsOutcome::NoOptionsPage);
        };
        let url = Self::extension_url(extension_id, &page);
        if ext.options_open_in_tab {
            if let Some(tab) = self.options_tabs.get(extension_id) {
                return Ok(OptionsOutcome::FocusTab { tab: *tab, url });
            }
            Ok(OptionsOutcome::OpenTab { url })
        } else if self.options_embedded.iter().any(|id| id == extension_id) {
            Ok(OptionsOutcome::FocusEmbedded { url })
        } else {
            self.options_embedded.push(extension_id.to_string());
            Ok(OptionsOutcome::OpenEmbedded { url })
        }
    }

    /// The host opened the options page in this tab; later
    /// `open_options` calls focus it until it closes.
    pub fn note_options_tab_opened(&mut self, extension_id: &str, tab: i64) -> Result<(), String> {
        check_tab(Some(tab))?;
        self.get(extension_id)?;
        self.options_tabs.insert(extension_id.to_string(), tab);
        Ok(())
    }

    /// The options instance closed (embedded sheet dismissed
    /// or its tab closed; tab close also clears via
    /// [`Self::tab_closed`]).
    pub fn options_closed(&mut self, extension_id: &str) {
        self.options_tabs.remove(extension_id);
        self.options_embedded.retain(|id| id != extension_id);
    }

    // ------------------------------------------------------------ side panel

    /// Resolved side-panel options, global or per tab.
    /// Requires the `sidePanel` permission, as Chrome's
    /// `sidePanel.getOptions` does.
    pub fn side_panel(
        &self,
        extension_id: &str,
        tab: Option<i64>,
    ) -> Result<SidePanelView, String> {
        check_tab(tab)?;
        let ext = self.get(extension_id)?;
        ext.require_side_panel(extension_id)?;
        let tab_state = tab.and_then(|t| ext.tabs.get(&t));
        let path = match tab_state.and_then(|t| t.side_panel_path.as_ref()) {
            Some(path) => path.clone(),
            None => match &ext.side_panel_global_path {
                Some(path) => path.clone(),
                None => ext.side_panel_default_path.clone(),
            },
        };
        let enabled = tab_state
            .and_then(|t| t.side_panel_enabled)
            .or(ext.side_panel_global_enabled)
            .unwrap_or(true);
        Ok(SidePanelView { path, enabled })
    }

    /// `sidePanel.setOptions`: either field may be left
    /// untouched (`None`); `path: Some(None)` clears the
    /// path at this scope.
    pub fn set_side_panel_options(
        &mut self,
        extension_id: &str,
        tab: Option<i64>,
        path: Option<Option<&str>>,
        enabled: Option<bool>,
    ) -> Result<(), String> {
        check_tab(tab)?;
        let path = match path {
            Some(Some(text)) if !text.is_empty() => {
                Some(Some(validate_page_path(text, "side panel")?))
            }
            Some(_) => Some(None),
            None => None,
        };
        let ext = self.get_mut(extension_id)?;
        ext.require_side_panel(extension_id)?;
        let changed = match tab {
            None => {
                let mut changed = false;
                if let Some(path) = path {
                    if ext.side_panel_global_path != Some(path.clone()) {
                        ext.side_panel_global_path = Some(path);
                        changed = true;
                    }
                }
                if let Some(enabled) = enabled {
                    if ext.side_panel_global_enabled != Some(enabled) {
                        ext.side_panel_global_enabled = Some(enabled);
                        changed = true;
                    }
                }
                changed
            }
            Some(tab) => {
                let state = ext.tab_state_mut(tab)?;
                let mut changed = false;
                if let Some(path) = path {
                    if state.side_panel_path != Some(path.clone()) {
                        state.side_panel_path = Some(path);
                        changed = true;
                    }
                }
                if let Some(enabled) = enabled {
                    if state.side_panel_enabled != Some(enabled) {
                        state.side_panel_enabled = Some(enabled);
                        changed = true;
                    }
                }
                changed
            }
        };
        if changed {
            self.record(extension_id, tab, ActionField::SidePanelOptions);
        }
        Ok(())
    }

    /// `sidePanel.setPanelBehavior({openPanelOnActionClick})`.
    pub fn set_panel_behavior(
        &mut self,
        extension_id: &str,
        open_on_action_click: bool,
    ) -> Result<(), String> {
        let ext = self.get_mut(extension_id)?;
        ext.require_side_panel(extension_id)?;
        if ext.open_panel_on_action_click != open_on_action_click {
            ext.open_panel_on_action_click = open_on_action_click;
            self.record(extension_id, None, ActionField::SidePanelBehavior);
        }
        Ok(())
    }

    pub fn panel_behavior(&self, extension_id: &str) -> Result<bool, String> {
        let ext = self.get(extension_id)?;
        ext.require_side_panel(extension_id)?;
        Ok(ext.open_panel_on_action_click)
    }

    /// `sidePanel.open` for a tab/window. One panel per
    /// window; opening another extension's panel there
    /// replaces it. A disabled or path-less panel refuses.
    pub fn open_side_panel(
        &mut self,
        extension_id: &str,
        tab: i64,
        window: i64,
    ) -> Result<SidePanelSession, String> {
        check_tab(Some(tab))?;
        if window < 0 {
            return Err(format!("window id {window} is not a real window"));
        }
        let view = self.side_panel(extension_id, Some(tab))?;
        if !view.enabled {
            return Err(format!(
                "side panel for extension {extension_id} is disabled on tab {tab}"
            ));
        }
        let path = view.path.ok_or_else(|| {
            format!("extension {extension_id} has no side panel path for tab {tab}")
        })?;
        let session = SidePanelSession {
            extension_id: extension_id.to_string(),
            window,
            tab,
            url: Self::extension_url(extension_id, &path),
        };
        self.panels.insert(window, session.clone());
        Ok(session)
    }

    pub fn close_side_panel(&mut self, window: i64) -> Option<SidePanelSession> {
        self.panels.remove(&window)
    }

    /// The panel session for a window, with its URL
    /// re-resolved against the now-active tab's options:
    /// `None` when no panel is open there or the open
    /// extension's panel is disabled/path-less for that tab
    /// (Chrome hides the panel content in that case).
    pub fn panel_for_tab(&self, window: i64, tab: i64) -> Option<SidePanelSession> {
        let session = self.panels.get(&window)?;
        let view = self.side_panel(&session.extension_id, Some(tab)).ok()?;
        if !view.enabled {
            return None;
        }
        let path = view.path?;
        Some(SidePanelSession {
            extension_id: session.extension_id.clone(),
            window,
            tab,
            url: Self::extension_url(&session.extension_id, &path),
        })
    }

    // ------------------------------------------------------------ toolbar pinning

    pub fn is_pinned(&self, extension_id: &str) -> bool {
        self.pinned.iter().any(|id| id == extension_id)
    }

    /// Pin/unpin an extension's toolbar button (user state;
    /// persists via [`Self::save_state`]).
    pub fn set_pinned(&mut self, extension_id: &str, pinned: bool) -> Result<(), String> {
        self.get(extension_id)?;
        let present = self.is_pinned(extension_id);
        if pinned && !present {
            self.pinned.push(extension_id.to_string());
            self.record(extension_id, None, ActionField::Pinned);
        } else if !pinned && present {
            self.pinned.retain(|id| id != extension_id);
            self.record(extension_id, None, ActionField::Pinned);
        }
        Ok(())
    }

    /// Move a pinned button to a new toolbar index
    /// (clamped to the pinned range).
    pub fn move_pinned(&mut self, extension_id: &str, index: usize) -> Result<(), String> {
        self.get(extension_id)?;
        let Some(from) = self.pinned.iter().position(|id| id == extension_id) else {
            return Err(format!("extension {extension_id} is not pinned"));
        };
        let to = index.min(self.pinned.len() - 1);
        if from != to {
            let id = self.pinned.remove(from);
            self.pinned.insert(to, id);
            self.record(extension_id, None, ActionField::Pinned);
        }
        Ok(())
    }

    /// Toolbar order: pinned buttons in pin order, then the
    /// rest in provision order. Extensions with no action
    /// still list (Chrome shows them in the extensions
    /// menu); the shell filters by `state()` if it wants
    /// buttons only.
    pub fn toolbar_order(&self) -> Vec<String> {
        let mut order = self.pinned.clone();
        for id in &self.provision_order {
            if !order.contains(id) {
                order.push(id.clone());
            }
        }
        order
    }

    // ------------------------------------------------------------ persistence

    /// Serialize the user state that survives a restart:
    /// pinned order and `openPanelOnActionClick` behavior.
    /// Runtime badge/title/popup state is excluded by
    /// design, as in Chrome. Length-prefixed fields in the
    /// registry/storage state format.
    pub fn save_state(&self) -> String {
        fn field(out: &mut String, value: &str) {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        }
        let mut out = String::from("CRABBY-EXTENSION-ACTION-UI 1\n");
        field(&mut out, &self.pinned.len().to_string());
        for id in &self.pinned {
            field(&mut out, id);
        }
        let behaviors: Vec<(&String, &ExtensionUi)> = self
            .extensions
            .iter()
            .filter(|(_, e)| e.open_panel_on_action_click)
            .collect();
        field(&mut out, &behaviors.len().to_string());
        for (id, _) in behaviors {
            field(&mut out, id);
        }
        out
    }

    /// Apply [`Self::save_state`] output onto the currently
    /// provisioned extensions. Atomic: any malformed field,
    /// invalid/unknown/duplicate ID, or trailing data
    /// refuses the whole state and changes nothing. IDs for
    /// extensions no longer installed refuse rather than
    /// silently resurrecting toolbar state.
    pub fn apply_state(&mut self, state: &str) -> Result<(), String> {
        if state.len() > MAX_ACTION_STATE_BYTES {
            return Err(format!(
                "action UI state of {} bytes exceeds the {MAX_ACTION_STATE_BYTES} cap",
                state.len()
            ));
        }
        let mut reader = StateReader {
            bytes: state.as_bytes(),
            pos: 0,
        };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-ACTION-UI 1" {
            return Err(format!("unrecognized action UI state header: {header}"));
        }
        let pinned_count = reader.count(MAX_ACTION_EXTENSIONS, "pinned count")?;
        let mut pinned: Vec<String> = Vec::new();
        for _ in 0..pinned_count {
            let id = reader.field()?.to_string();
            self.check_state_id(&id, &pinned, "pinned")?;
            pinned.push(id);
        }
        let behavior_count = reader.count(MAX_ACTION_EXTENSIONS, "behavior count")?;
        let mut behaviors: Vec<String> = Vec::new();
        for _ in 0..behavior_count {
            let id = reader.field()?.to_string();
            self.check_state_id(&id, &behaviors, "behavior")?;
            if !self.extensions[&id].has_side_panel_permission {
                return Err(format!(
                    "action UI state sets panel behavior for {id} without the sidePanel permission"
                ));
            }
            behaviors.push(id);
        }
        if reader.pos != reader.bytes.len() {
            return Err("trailing data after action UI state".into());
        }
        self.pinned = pinned;
        for (id, ext) in self.extensions.iter_mut() {
            ext.open_panel_on_action_click = behaviors.contains(id);
        }
        Ok(())
    }

    fn check_state_id(&self, id: &str, seen: &[String], what: &str) -> Result<(), String> {
        if !is_valid_extension_id(id) {
            return Err(format!(
                "action UI state carries invalid extension ID \"{id}\""
            ));
        }
        if !self.extensions.contains_key(id) {
            return Err(format!(
                "action UI state {what} entry {id} is not an installed extension"
            ));
        }
        if seen.iter().any(|s| s == id) {
            return Err(format!("action UI state repeats {what} entry {id}"));
        }
        Ok(())
    }
}

struct StateReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl StateReader<'_> {
    fn line(&mut self) -> Result<&str, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated action UI state".into());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "action UI state is not UTF-8".to_string())?;
        self.pos += 1;
        Ok(text)
    }
    fn field(&mut self) -> Result<&str, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "bad field length in action UI state".to_string())?;
        if self
            .pos
            .checked_add(len)
            .is_none_or(|end| end > self.bytes.len())
        {
            return Err("truncated field in action UI state".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + len])
            .map_err(|_| "action UI state field is not UTF-8".to_string())?;
        self.pos += len;
        if self.bytes.get(self.pos) != Some(&b'\n') {
            return Err("action UI state field missing its terminator".into());
        }
        self.pos += 1;
        Ok(text)
    }
    fn count(&mut self, cap: usize, what: &str) -> Result<usize, String> {
        let n: usize = self
            .field()?
            .parse()
            .map_err(|_| format!("bad {what} in action UI state"))?;
        if n > cap {
            return Err(format!("{what} {n} past the {cap} cap in action UI state"));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::parse_manifest;

    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ID_C: &str = "cccccccccccccccccccccccccccccccc";

    fn manifest(json: &str) -> ExtensionManifest {
        let report = parse_manifest(json);
        assert!(
            report.manifest.is_some(),
            "fixture manifest refused: {:?}",
            report.diagnostics
        );
        report.manifest.unwrap()
    }

    fn mv3_popup() -> ExtensionManifest {
        manifest(
            r#"{"manifest_version":3,"name":"Popup Ext","version":"1.0",
                "action":{"default_title":"Open Popup","default_popup":"popup.html",
                          "default_icon":{"16":"icon16.png","32":"icon32.png"}},
                "options_ui":{"page":"options.html"},
                "permissions":["sidePanel"],
                "side_panel":{"default_path":"panel.html"}}"#,
        )
    }

    fn mv3_no_popup() -> ExtensionManifest {
        manifest(
            r#"{"manifest_version":3,"name":"Click Ext","version":"1.0",
                "action":{"default_title":"Click Me"}}"#,
        )
    }

    fn mv2_page_action() -> ExtensionManifest {
        manifest(
            r#"{"manifest_version":2,"name":"Page Ext","version":"1.0",
                "page_action":{"default_title":"Page","default_popup":"page.html"},
                "options_page":"legacy-options.html"}"#,
        )
    }

    #[test]
    fn manifest_defaults_resolve_and_options_side_panel_fields_retained() {
        let m = mv3_popup();
        assert_eq!(m.options_page.as_deref(), Some("options.html"));
        assert!(!m.options_open_in_tab, "options_ui embeds by default");
        assert_eq!(m.side_panel_default_path.as_deref(), Some("panel.html"));
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &m).unwrap();
        let view = ui.state(ID_A, None).unwrap();
        assert_eq!(view.kind, ActionKind::Action);
        assert_eq!(view.title, "Open Popup");
        assert_eq!(view.popup.as_deref(), Some("popup.html"));
        assert!(view.enabled && view.visible);
        assert_eq!(view.badge_text, "");
        assert_eq!(view.badge_background, DEFAULT_BADGE_BACKGROUND);
        assert_eq!(view.icon.paths.len(), 2);
        // Manifest icon sizes are lost in the manifest model;
        // unknown-size pick still answers.
        assert_eq!(
            view.icon.pick(16),
            view.icon.paths.first().map(|(_, p)| p.as_str())
        );
        let legacy = mv2_page_action();
        assert!(
            legacy.options_open_in_tab,
            "legacy options_page is a full tab"
        );
        assert_eq!(legacy.side_panel_default_path, None);
    }

    #[test]
    fn per_tab_overrides_beat_global_beat_manifest_and_clearing_is_explicit() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.set_title(ID_A, None, Some("Global")).unwrap();
        ui.set_title(ID_A, Some(7), Some("Tab Seven")).unwrap();
        ui.set_badge_text(ID_A, None, "3").unwrap();
        ui.set_badge_text(ID_A, Some(7), "9").unwrap();
        assert_eq!(ui.state(ID_A, Some(7)).unwrap().title, "Tab Seven");
        assert_eq!(ui.state(ID_A, Some(8)).unwrap().title, "Global");
        assert_eq!(ui.state(ID_A, None).unwrap().badge_text, "3");
        // Explicitly clearing the popup per tab means clicks
        // there fire onClicked, not the manifest popup.
        ui.set_popup(ID_A, Some(7), Some("")).unwrap();
        assert_eq!(ui.state(ID_A, Some(7)).unwrap().popup, None);
        assert_eq!(
            ui.state(ID_A, Some(8)).unwrap().popup.as_deref(),
            Some("popup.html")
        );
        // Clearing the title falls back to the manifest title.
        ui.set_title(ID_A, Some(7), None).unwrap();
        assert_eq!(ui.state(ID_A, Some(7)).unwrap().title, "Global");
        ui.set_title(ID_A, None, Some("")).unwrap();
        assert_eq!(ui.state(ID_A, None).unwrap().title, "Open Popup");
        // Query-string popup paths are accepted and kept.
        ui.set_popup(ID_A, None, Some("popup.html?state=1"))
            .unwrap();
        assert_eq!(
            ui.state(ID_A, None).unwrap().popup.as_deref(),
            Some("popup.html?state=1")
        );
    }

    #[test]
    fn hostile_setter_input_is_refused_by_name() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        for bad in [
            "../escape.html",
            "/abs.html",
            "https://evil.example/x.html",
            "popup.txt",
            "popup.html#frag",
            "a\\b.html",
        ] {
            assert!(ui.set_popup(ID_A, None, Some(bad)).is_err(), "{bad}");
        }
        assert!(ui.set_title(ID_A, None, Some("bad\ntitle")).is_err());
        assert!(ui.set_title(ID_A, None, Some(&"x".repeat(300))).is_err());
        assert!(ui.set_badge_text(ID_A, None, &"x".repeat(33)).is_err());
        assert!(ui.set_badge_text(ID_A, Some(-1), "1").is_err());
        assert!(ui.set_icon(ID_A, None, &[(16, "icon.txt")]).is_err());
        assert!(ui.set_icon(ID_A, None, &[(0, "icon.png")]).is_err());
        assert!(ui
            .set_icon(ID_A, None, &[(16, "a.png"), (16, "b.png")])
            .is_err());
        assert!(ui.set_title("not-an-id", None, Some("x")).is_err());
        assert!(
            ui.set_title(ID_B, None, Some("x")).is_err(),
            "not provisioned"
        );
        // Nothing above mutated state.
        assert_eq!(
            ui.state(ID_A, None).unwrap().popup.as_deref(),
            Some("popup.html")
        );
    }

    #[test]
    fn badge_colors_parse_hex_and_named_forms() {
        assert_eq!(
            BadgeColor::parse("#f00").unwrap(),
            BadgeColor([255, 0, 0, 255])
        );
        assert_eq!(
            BadgeColor::parse("#FF000080").unwrap(),
            BadgeColor([255, 0, 0, 128])
        );
        assert_eq!(
            BadgeColor::parse("teal").unwrap(),
            BadgeColor([0, 128, 128, 255])
        );
        assert_eq!(BadgeColor::parse("#0f08").unwrap().to_hex(), "#00ff0088");
        for bad in ["#ff", "#gggggg", "rgb(1,2,3)", "transparentish", ""] {
            assert!(BadgeColor::parse(bad).is_err(), "{bad}");
        }
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.set_badge_background_color(ID_A, Some(1), BadgeColor::parse("#123456").unwrap())
            .unwrap();
        assert_eq!(
            ui.state(ID_A, Some(1)).unwrap().badge_background,
            BadgeColor([0x12, 0x34, 0x56, 255])
        );
        assert_eq!(
            ui.state(ID_A, Some(2)).unwrap().badge_background,
            DEFAULT_BADGE_BACKGROUND
        );
    }

    #[test]
    fn icon_pick_prefers_smallest_sufficient_size() {
        let icons =
            IconSet::from_size_map(&[(32, "i32.png"), (16, "i16.png"), (48, "i48.png")]).unwrap();
        assert_eq!(icons.pick(16), Some("i16.png"));
        assert_eq!(icons.pick(24), Some("i32.png"));
        assert_eq!(icons.pick(128), Some("i48.png"));
        assert_eq!(IconSet::default().pick(16), None);
    }

    #[test]
    fn click_order_popup_onclicked_disabled_hidden() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.provision(ID_B, &mv3_no_popup()).unwrap();
        ui.provision(ID_C, &mv2_page_action()).unwrap();
        match ui.click_action(ID_A, 1, 1).unwrap() {
            ClickOutcome::OpenPopup(session) => {
                assert_eq!(session.url, format!("chrome-extension://{ID_A}/popup.html"));
                assert_eq!(ui.open_popup(), Some(&session));
            }
            other => panic!("expected popup, got {other:?}"),
        }
        match ui.click_action(ID_B, 1, 1).unwrap() {
            ClickOutcome::FireOnClicked(event) => assert_eq!(event.extension_id, ID_B),
            other => panic!("expected onClicked, got {other:?}"),
        }
        assert_eq!(ui.drain_click_events().len(), 1);
        assert!(ui.drain_click_events().is_empty());
        ui.set_enabled(ID_A, Some(2), false).unwrap();
        assert_eq!(ui.click_action(ID_A, 2, 1).unwrap(), ClickOutcome::Disabled);
        // Page action starts hidden, shows per tab only.
        assert_eq!(ui.click_action(ID_C, 1, 1).unwrap(), ClickOutcome::Hidden);
        ui.set_page_action_visible(ID_C, 1, true).unwrap();
        assert!(matches!(
            ui.click_action(ID_C, 1, 1).unwrap(),
            ClickOutcome::OpenPopup(_)
        ));
        assert_eq!(ui.click_action(ID_C, 2, 1).unwrap(), ClickOutcome::Hidden);
        assert!(ui.set_page_action_visible(ID_A, 1, true).is_err());
    }

    #[test]
    fn popup_session_bounds_replacement_and_focus_loss() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.provision(ID_B, &mv3_popup()).unwrap();
        ui.click_action(ID_A, 1, 1).unwrap();
        assert_eq!(ui.resize_popup(10, 5000).unwrap(), (25, 600, true));
        assert_eq!(ui.resize_popup(400, 300).unwrap(), (400, 300, false));
        assert!(ui.resize_popup(0, 300).is_err());
        // Another popup replaces the open one.
        ui.click_action(ID_B, 1, 1).unwrap();
        assert_eq!(ui.open_popup().unwrap().extension_id, ID_B);
        let closed = ui.close_popup(PopupCloseReason::FocusLost).unwrap();
        assert_eq!(closed.extension_id, ID_B);
        assert!(ui.close_popup(PopupCloseReason::Explicit).is_none());
        assert!(ui.resize_popup(100, 100).is_err());
    }

    #[test]
    fn navigation_resets_tab_action_state_but_keeps_panel_options() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.set_badge_text(ID_A, Some(5), "7").unwrap();
        ui.set_side_panel_options(ID_A, Some(5), Some(Some("tab-panel.html")), None)
            .unwrap();
        ui.click_action(ID_A, 5, 1).unwrap();
        assert!(ui.open_popup().is_some());
        assert_eq!(ui.tab_navigated(5), 1);
        assert_eq!(ui.state(ID_A, Some(5)).unwrap().badge_text, "");
        assert!(ui.open_popup().is_none(), "navigation closes the popup");
        assert_eq!(
            ui.side_panel(ID_A, Some(5)).unwrap().path.as_deref(),
            Some("tab-panel.html"),
            "per-tab panel options survive navigation"
        );
        ui.tab_closed(5);
        assert_eq!(
            ui.side_panel(ID_A, Some(5)).unwrap().path.as_deref(),
            Some("panel.html"),
            "tab close drops per-tab panel options"
        );
    }

    #[test]
    fn options_embedded_tab_and_focus_existing() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.provision(ID_C, &mv2_page_action()).unwrap();
        ui.provision(ID_B, &mv3_no_popup()).unwrap();
        assert_eq!(
            ui.open_options(ID_A).unwrap(),
            OptionsOutcome::OpenEmbedded {
                url: format!("chrome-extension://{ID_A}/options.html")
            }
        );
        assert!(matches!(
            ui.open_options(ID_A).unwrap(),
            OptionsOutcome::FocusEmbedded { .. }
        ));
        ui.options_closed(ID_A);
        assert!(matches!(
            ui.open_options(ID_A).unwrap(),
            OptionsOutcome::OpenEmbedded { .. }
        ));
        assert!(matches!(
            ui.open_options(ID_C).unwrap(),
            OptionsOutcome::OpenTab { .. }
        ));
        ui.note_options_tab_opened(ID_C, 42).unwrap();
        assert_eq!(
            ui.open_options(ID_C).unwrap(),
            OptionsOutcome::FocusTab {
                tab: 42,
                url: format!("chrome-extension://{ID_C}/legacy-options.html")
            }
        );
        ui.tab_closed(42);
        assert!(matches!(
            ui.open_options(ID_C).unwrap(),
            OptionsOutcome::OpenTab { .. }
        ));
        assert_eq!(
            ui.open_options(ID_B).unwrap(),
            OptionsOutcome::NoOptionsPage
        );
    }

    #[test]
    fn side_panel_permission_options_behavior_and_window_session() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.provision(ID_B, &mv3_no_popup()).unwrap();
        // No sidePanel permission: every panel call refuses.
        assert!(ui.side_panel(ID_B, None).is_err());
        assert!(ui.set_panel_behavior(ID_B, true).is_err());
        assert!(ui.open_side_panel(ID_B, 1, 1).is_err());
        assert_eq!(
            ui.side_panel(ID_A, None).unwrap(),
            SidePanelView {
                path: Some("panel.html".into()),
                enabled: true
            }
        );
        ui.set_side_panel_options(ID_A, Some(3), None, Some(false))
            .unwrap();
        assert!(ui.open_side_panel(ID_A, 3, 1).is_err(), "disabled on tab 3");
        let session = ui.open_side_panel(ID_A, 4, 1).unwrap();
        assert_eq!(session.url, format!("chrome-extension://{ID_A}/panel.html"));
        assert!(ui.panel_for_tab(1, 4).is_some());
        assert!(ui.panel_for_tab(1, 3).is_none(), "hidden for disabled tab");
        // openPanelOnActionClick beats the popup.
        ui.set_panel_behavior(ID_A, true).unwrap();
        assert!(ui.panel_behavior(ID_A).unwrap());
        assert!(matches!(
            ui.click_action(ID_A, 4, 1).unwrap(),
            ClickOutcome::OpenSidePanel(_)
        ));
        assert!(ui.open_popup().is_none());
        // On the disabled tab the behavior falls through to
        // the popup instead of opening a disabled panel.
        assert!(matches!(
            ui.click_action(ID_A, 3, 1).unwrap(),
            ClickOutcome::OpenPopup(_)
        ));
        assert!(ui.close_side_panel(1).is_some());
        assert!(ui.panel_for_tab(1, 4).is_none());
    }

    #[test]
    fn toolbar_pinning_order_and_persistence_round_trip() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.provision(ID_B, &mv3_no_popup()).unwrap();
        ui.provision(ID_C, &mv2_page_action()).unwrap();
        assert_eq!(ui.toolbar_order(), vec![ID_A, ID_B, ID_C]);
        ui.set_pinned(ID_C, true).unwrap();
        ui.set_pinned(ID_A, true).unwrap();
        assert_eq!(ui.toolbar_order(), vec![ID_C, ID_A, ID_B]);
        ui.move_pinned(ID_A, 0).unwrap();
        assert_eq!(ui.toolbar_order(), vec![ID_A, ID_C, ID_B]);
        assert!(ui.move_pinned(ID_B, 0).is_err(), "not pinned");
        ui.set_panel_behavior(ID_A, true).unwrap();
        ui.set_badge_text(ID_A, None, "5").unwrap();
        let state = ui.save_state();
        let mut restored = ExtensionActionUi::new();
        restored.provision(ID_A, &mv3_popup()).unwrap();
        restored.provision(ID_B, &mv3_no_popup()).unwrap();
        restored.provision(ID_C, &mv2_page_action()).unwrap();
        restored.apply_state(&state).unwrap();
        assert_eq!(restored.toolbar_order(), vec![ID_A, ID_C, ID_B]);
        assert!(restored.panel_behavior(ID_A).unwrap());
        assert_eq!(
            restored.state(ID_A, None).unwrap().badge_text,
            "",
            "runtime badge state is not persisted"
        );
    }

    #[test]
    fn persistence_tamper_refuses_whole_and_changes_nothing() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.set_pinned(ID_A, true).unwrap();
        let good = ui.save_state();
        for bad in [
            good.replace(
                "CRABBY-EXTENSION-ACTION-UI 1",
                "CRABBY-EXTENSION-ACTION-UI 2",
            ),
            format!("{good}junk"),
            good[..good.len() - 3].to_string(),
            // Pinned ID that is not installed.
            good.replace(ID_A, ID_B),
            // Duplicate pinned entry.
            "CRABBY-EXTENSION-ACTION-UI 1\n1\n2\n32\n".to_string()
                + ID_A
                + "\n32\n"
                + ID_A
                + "\n1\n0\n",
        ] {
            let mut target = ExtensionActionUi::new();
            target.provision(ID_A, &mv3_popup()).unwrap();
            assert!(target.apply_state(&bad).is_err(), "{bad:?}");
            assert!(!target.is_pinned(ID_A), "refusal changed state");
        }
    }

    #[test]
    fn remove_extension_cleans_sessions_queue_and_pin() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.provision(ID_B, &mv3_no_popup()).unwrap();
        ui.set_pinned(ID_B, true).unwrap();
        ui.click_action(ID_B, 1, 1).unwrap();
        ui.click_action(ID_A, 1, 1).unwrap();
        assert!(ui.remove_extension(ID_A));
        assert!(ui.open_popup().is_none());
        assert!(!ui.is_provisioned(ID_A));
        assert!(ui.remove_extension(ID_B));
        assert!(ui.drain_click_events().is_empty());
        assert_eq!(ui.usage(), ActionUiUsage::default());
        assert!(!ui.remove_extension(ID_B));
    }

    #[test]
    fn change_records_only_on_actual_change_and_bounded() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        ui.set_badge_text(ID_A, None, "1").unwrap();
        ui.set_badge_text(ID_A, None, "1").unwrap();
        ui.set_enabled(ID_A, None, true).unwrap();
        let changes = ui.drain_changes();
        assert_eq!(changes.len(), 2, "{changes:?}");
        assert_eq!(changes[0].field, ActionField::BadgeText);
        assert_eq!(changes[1].field, ActionField::Enabled);
        for n in 0..(MAX_ACTION_CHANGE_RECORDS + 10) {
            ui.set_badge_text(ID_A, None, &format!("{}", n % 10))
                .unwrap();
        }
        assert_eq!(ui.drain_changes().len(), MAX_ACTION_CHANGE_RECORDS);
    }

    #[test]
    fn no_action_extension_refuses_action_calls_but_options_work() {
        let m = manifest(
            r#"{"manifest_version":3,"name":"Headless","version":"1.0",
                "options_ui":{"page":"opts.html","open_in_tab":true}}"#,
        );
        assert!(m.options_open_in_tab);
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &m).unwrap();
        assert!(ui.state(ID_A, None).is_err());
        assert!(ui.set_badge_text(ID_A, None, "1").is_err());
        assert!(ui.click_action(ID_A, 1, 1).is_err());
        assert!(matches!(
            ui.open_options(ID_A).unwrap(),
            OptionsOutcome::OpenTab { .. }
        ));
        assert_eq!(ui.toolbar_order(), vec![ID_A]);
    }

    #[test]
    fn per_tab_state_cap_is_enforced() {
        let mut ui = ExtensionActionUi::new();
        ui.provision(ID_A, &mv3_popup()).unwrap();
        for tab in 0..MAX_ACTION_TABS_PER_EXTENSION as i64 {
            ui.set_badge_text(ID_A, Some(tab), "1").unwrap();
        }
        assert!(ui
            .set_badge_text(ID_A, Some(MAX_ACTION_TABS_PER_EXTENSION as i64), "1")
            .is_err());
        // Existing tabs still update at the cap.
        ui.set_badge_text(ID_A, Some(0), "2").unwrap();
        assert_eq!(ui.usage().tab_states, MAX_ACTION_TABS_PER_EXTENSION);
    }
}
