//! Extension context-menu + keyboard-command backing model:
//! the registry/decision layer behind `chrome.contextMenus`
//! and `chrome.commands` that the shell renders and the
//! runtime dispatches into.
//!
//! This closes the "context-menu/command surfaces" item in
//! GAPS.md (still owed on the action surface, with
//! `contextMenus` refusing by name in
//! [`crate::extension_api`]). Semantics modeled on Chrome:
//! - Per-extension menu registry: `create` / `update` /
//!   `remove` / `removeAll`, `normal` / `checkbox` / `radio`
//!   / `separator` types, parent trees with cycle and depth
//!   refusal, contexts (`page`, `frame`, `selection`, `link`,
//!   `editable`, `image`, `video`, `audio`, `launcher`,
//!   `browser_action`, `page_action`, `action`, plus the
//!   Firefox `tab` context kept as a labeled extra),
//!   `documentUrlPatterns` / `targetUrlPatterns` match-pattern
//!   filtering, `visible` / `enabled` / `checked`, `%s`
//!   selection title substitution, radio-group exclusivity
//!   among siblings and checkbox toggling on click, and the
//!   MV2 `onclick` handler vs MV3 `contextMenus.onClicked`
//!   distinction (an MV3 `onclick` refuses, as in Chrome).
//! - A deterministic render plan for one right-click: context
//!   + URL-pattern + visibility filtering, creation ordering,
//!   separator collapsing, and Chrome's grouping rule (one
//!   top-level item from an extension shows inline; more than
//!   one collapses under a submenu named for the extension).
//! - Click dispatch planning with full `OnClickData`
//!   construction (media/link/src/page/frame URLs, capped
//!   selection text, `editable`, `wasChecked` / `checked`).
//! - Manifest `commands` retained in full by
//!   [`crate::extensions`] (description, per-platform
//!   `suggested_key`, `global`); here: shortcut
//!   parsing/normalization/validation (per-platform modifier
//!   rules, reserved browser shortcuts, media keys, the
//!   reserved `_execute_action` / `_execute_browser_action` /
//!   `_execute_page_action` / `_execute_side_panel` names),
//!   Chrome's cap of four suggested shortcuts per extension,
//!   cross-extension conflict detection (first registration
//!   wins, later ones stay unassigned with a diagnostic),
//!   user remap assignment, `commands.getAll` shaping, and
//!   `onCommand` dispatch planning (global commands fire
//!   while the browser is unfocused, others do not).
//! - Bounded persistence for menu items, registered command
//!   definitions, and user remaps, re-validated whole on
//!   load: a tampered file that any `create` / registration
//!   path would refuse is refused entire, never partially
//!   applied.
//!
//! Honest scope: this is the model only. No native menu is
//! drawn, no key listener is installed, and no extension
//! code executes; the shell renders [`MenuRenderEntry`] plans
//! and the runtime delivers [`MenuClickDispatch`] /
//! [`CommandDispatch`] values. Caps below are labeled subset
//! limits where they differ from Chrome.

use std::collections::{BTreeMap, BTreeSet};

use crate::extension_package::is_valid_extension_id;
use crate::extensions::{parse_match_pattern, ManifestCommand, MatchPattern};

/// Menu items per extension (labeled subset cap; Chrome has
/// no documented count cap).
pub const MAX_MENU_ITEMS_PER_EXTENSION: usize = 512;
/// Extensions holding menu/command state (labeled cap).
pub const MAX_MENU_EXTENSIONS: usize = 256;
/// Menu tree depth, top level = 1 (labeled subset cap).
pub const MAX_MENU_DEPTH: usize = 8;
/// Title length in characters (labeled subset cap).
pub const MAX_MENU_TITLE_CHARS: usize = 256;
/// Item ID length in characters (labeled subset cap).
pub const MAX_MENU_ID_CHARS: usize = 128;
/// URL patterns per item per list (labeled subset cap).
pub const MAX_MENU_URL_PATTERNS: usize = 64;
/// Selection text carried in `OnClickData` / `%s` titles,
/// in characters (labeled subset cap; Chrome truncates the
/// menu title display, we cap the carried text itself).
pub const MAX_SELECTION_TEXT_CHARS: usize = 1_024;
/// Suggested shortcuts Chrome will auto-assign per extension.
pub const MAX_SUGGESTED_SHORTCUTS: usize = 4;
/// Persisted menu/command state size cap.
pub const MAX_MENU_STATE_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------- contexts

/// A `chrome.contextMenus` context. `All` is the create-time
/// wildcard; a right-click always carries one concrete
/// context. `Tab` is Firefox's extra context, kept labeled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MenuContext {
    All,
    Page,
    Frame,
    Selection,
    Link,
    Editable,
    Image,
    Video,
    Audio,
    Launcher,
    BrowserAction,
    PageAction,
    Action,
    Tab,
}

impl MenuContext {
    pub fn parse(raw: &str) -> Option<MenuContext> {
        Some(match raw {
            "all" => MenuContext::All,
            "page" => MenuContext::Page,
            "frame" => MenuContext::Frame,
            "selection" => MenuContext::Selection,
            "link" => MenuContext::Link,
            "editable" => MenuContext::Editable,
            "image" => MenuContext::Image,
            "video" => MenuContext::Video,
            "audio" => MenuContext::Audio,
            "launcher" => MenuContext::Launcher,
            "browser_action" => MenuContext::BrowserAction,
            "page_action" => MenuContext::PageAction,
            "action" => MenuContext::Action,
            "tab" => MenuContext::Tab,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            MenuContext::All => "all",
            MenuContext::Page => "page",
            MenuContext::Frame => "frame",
            MenuContext::Selection => "selection",
            MenuContext::Link => "link",
            MenuContext::Editable => "editable",
            MenuContext::Image => "image",
            MenuContext::Video => "video",
            MenuContext::Audio => "audio",
            MenuContext::Launcher => "launcher",
            MenuContext::BrowserAction => "browser_action",
            MenuContext::PageAction => "page_action",
            MenuContext::Action => "action",
            MenuContext::Tab => "tab",
        }
    }

    /// Does an item declared for `self` show in a right-click
    /// whose concrete context is `click`? Chrome's `all`
    /// covers the in-page contexts only, never the toolbar
    /// action, launcher, or tab strip.
    pub fn covers(self, click: MenuContext) -> bool {
        if self == click {
            return true;
        }
        self == MenuContext::All
            && matches!(
                click,
                MenuContext::Page
                    | MenuContext::Frame
                    | MenuContext::Selection
                    | MenuContext::Link
                    | MenuContext::Editable
                    | MenuContext::Image
                    | MenuContext::Video
                    | MenuContext::Audio
            )
    }

    fn is_concrete(self) -> bool {
        self != MenuContext::All
    }
}

/// `chrome.contextMenus.ItemType`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MenuItemType {
    #[default]
    Normal,
    Checkbox,
    Radio,
    Separator,
}

impl MenuItemType {
    pub fn parse(raw: &str) -> Option<MenuItemType> {
        Some(match raw {
            "normal" => MenuItemType::Normal,
            "checkbox" => MenuItemType::Checkbox,
            "radio" => MenuItemType::Radio,
            "separator" => MenuItemType::Separator,
            _ => return None,
        })
    }
    pub fn label(self) -> &'static str {
        match self {
            MenuItemType::Normal => "normal",
            MenuItemType::Checkbox => "checkbox",
            MenuItemType::Radio => "radio",
            MenuItemType::Separator => "separator",
        }
    }
    fn checkable(self) -> bool {
        matches!(self, MenuItemType::Checkbox | MenuItemType::Radio)
    }
}

// ---------------------------------------------------------------- menu items

/// `chrome.contextMenus.create` properties, already decoded
/// from the caller's JSON by the dispatch layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MenuCreate {
    pub id: Option<String>,
    pub title: Option<String>,
    pub item_type: MenuItemType,
    pub contexts: Option<Vec<MenuContext>>,
    pub parent_id: Option<String>,
    pub document_url_patterns: Vec<String>,
    pub target_url_patterns: Vec<String>,
    pub visible: Option<bool>,
    pub enabled: Option<bool>,
    pub checked: Option<bool>,
    /// An MV2 `onclick` handler was supplied. MV3 refuses
    /// this; MV2 clicks route to the handler instead of the
    /// `onClicked` event.
    pub has_onclick: bool,
}

/// `chrome.contextMenus.update` properties: every field
/// optional, `None` leaves the stored value. `parent_id`
/// uses the double option so an explicit move to top level
/// (`Some(None)`) is distinct from "unchanged".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MenuUpdate {
    pub title: Option<String>,
    pub item_type: Option<MenuItemType>,
    pub contexts: Option<Vec<MenuContext>>,
    pub parent_id: Option<Option<String>>,
    pub document_url_patterns: Option<Vec<String>>,
    pub target_url_patterns: Option<Vec<String>>,
    pub visible: Option<bool>,
    pub enabled: Option<bool>,
    pub checked: Option<bool>,
    pub has_onclick: Option<bool>,
}

/// One stored menu item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    pub id: String,
    pub title: String,
    pub item_type: MenuItemType,
    pub contexts: Vec<MenuContext>,
    pub parent_id: Option<String>,
    pub document_url_patterns: Vec<MatchPattern>,
    pub target_url_patterns: Vec<MatchPattern>,
    pub visible: bool,
    pub enabled: bool,
    pub checked: bool,
    pub has_onclick: bool,
    /// Creation sequence within the extension; render order.
    pub sequence: u64,
}

fn check_extension_id(extension_id: &str) -> Result<(), String> {
    if is_valid_extension_id(extension_id) {
        Ok(())
    } else {
        Err(format!("\"{extension_id}\" is not a valid extension ID"))
    }
}

fn validate_title(title: &str, item_type: MenuItemType) -> Result<String, String> {
    if item_type == MenuItemType::Separator {
        return Ok(String::new());
    }
    if title.is_empty() {
        return Err("menu item title must not be empty".into());
    }
    if title.chars().count() > MAX_MENU_TITLE_CHARS {
        return Err(format!(
            "menu item title past the {MAX_MENU_TITLE_CHARS}-character cap"
        ));
    }
    if title.chars().any(char::is_control) {
        return Err("menu item title carries control characters".into());
    }
    Ok(title.to_string())
}

fn validate_contexts(contexts: &[MenuContext]) -> Result<Vec<MenuContext>, String> {
    if contexts.is_empty() {
        return Err("menu item contexts must not be empty".into());
    }
    let mut out: Vec<MenuContext> = Vec::new();
    for context in contexts {
        if !out.contains(context) {
            out.push(*context);
        }
    }
    if out.len() > 1 && out.contains(&MenuContext::All) {
        // Chrome tolerates this; normalize to the wildcard so
        // render filtering stays deterministic.
        return Ok(vec![MenuContext::All]);
    }
    Ok(out)
}

fn parse_patterns(raw: &[String], what: &str) -> Result<Vec<MatchPattern>, String> {
    if raw.len() > MAX_MENU_URL_PATTERNS {
        return Err(format!(
            "{what} has {} patterns, past the cap of {MAX_MENU_URL_PATTERNS}",
            raw.len()
        ));
    }
    raw.iter()
        .map(|pattern| parse_match_pattern(pattern).map_err(|e| format!("{what}: {e}")))
        .collect()
}

fn validate_item_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.chars().count() > MAX_MENU_ID_CHARS {
        return Err(format!(
            "menu item id must be 1..={MAX_MENU_ID_CHARS} characters"
        ));
    }
    if id.chars().any(char::is_control) {
        return Err("menu item id carries control characters".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- registry

/// Per-extension menu items in creation order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MenuRegistry {
    items: BTreeMap<String, Vec<MenuItem>>,
    /// Manifest version per extension, for `onclick`
    /// validation and persistence re-validation.
    versions: BTreeMap<String, u8>,
    next_sequence: u64,
    next_auto_id: u64,
}

impl MenuRegistry {
    pub fn new() -> MenuRegistry {
        MenuRegistry::default()
    }

    pub fn item_count(&self, extension_id: &str) -> usize {
        self.items.get(extension_id).map_or(0, Vec::len)
    }

    pub fn extension_count(&self) -> usize {
        self.items.len()
    }

    pub fn get(&self, extension_id: &str, id: &str) -> Option<&MenuItem> {
        self.items
            .get(extension_id)?
            .iter()
            .find(|item| item.id == id)
    }

    pub fn items(&self, extension_id: &str) -> &[MenuItem] {
        self.items.get(extension_id).map_or(&[], Vec::as_slice)
    }

    fn depth_of(items: &[MenuItem], id: &str) -> usize {
        let mut depth = 1;
        let mut current = items.iter().find(|item| item.id == id);
        while let Some(parent) = current.and_then(|item| item.parent_id.as_deref()) {
            depth += 1;
            if depth > MAX_MENU_DEPTH + 1 {
                break;
            }
            current = items.iter().find(|item| item.id == parent);
        }
        depth
    }

    /// Height of the subtree rooted at `id` (1 = leaf).
    fn subtree_height(items: &[MenuItem], id: &str) -> usize {
        let mut height = 1;
        for child in items.iter().filter(|i| i.parent_id.as_deref() == Some(id)) {
            height = height.max(1 + Self::subtree_height(items, &child.id));
            if height > MAX_MENU_DEPTH {
                break;
            }
        }
        height
    }

    fn check_parent(
        items: &[MenuItem],
        item_id: Option<&str>,
        parent_id: Option<&str>,
    ) -> Result<(), String> {
        let Some(parent_id) = parent_id else {
            return Ok(());
        };
        if Some(parent_id) == item_id {
            return Err("menu item cannot be its own parent".into());
        }
        if !items.iter().any(|item| item.id == parent_id) {
            return Err(format!(
                "parent menu item \"{parent_id}\" does not exist for this extension"
            ));
        }
        // Cycle: walking up from the new parent must never
        // reach the item being moved.
        if let Some(item_id) = item_id {
            let mut cursor = Some(parent_id);
            let mut hops = 0;
            while let Some(current) = cursor {
                if current == item_id {
                    return Err("menu parent change would create a cycle".into());
                }
                hops += 1;
                if hops > items.len() + 1 {
                    return Err("menu parent chain is corrupt".into());
                }
                cursor = items
                    .iter()
                    .find(|item| item.id == current)
                    .and_then(|item| item.parent_id.as_deref());
            }
            let depth = Self::depth_of(items, parent_id) + Self::subtree_height(items, item_id);
            if depth > MAX_MENU_DEPTH {
                return Err(format!(
                    "menu tree would exceed the depth cap of {MAX_MENU_DEPTH}"
                ));
            }
        } else if Self::depth_of(items, parent_id) + 1 > MAX_MENU_DEPTH {
            return Err(format!(
                "menu tree would exceed the depth cap of {MAX_MENU_DEPTH}"
            ));
        }
        Ok(())
    }

    /// Radio exclusivity: checking one radio unchecks its
    /// radio siblings (same parent). Returns unchecked IDs.
    fn enforce_radio_group(items: &mut [MenuItem], checked_id: &str) -> Vec<String> {
        let Some(parent) = items
            .iter()
            .find(|item| item.id == checked_id)
            .map(|item| item.parent_id.clone())
        else {
            return Vec::new();
        };
        let mut unchecked = Vec::new();
        for item in items.iter_mut() {
            if item.id != checked_id
                && item.item_type == MenuItemType::Radio
                && item.parent_id == parent
                && item.checked
            {
                item.checked = false;
                unchecked.push(item.id.clone());
            }
        }
        unchecked
    }

    /// `chrome.contextMenus.create`. Returns the item ID
    /// (auto-generated when the caller supplied none, as in
    /// Chrome). `manifest_version` gates the MV2-only
    /// `onclick` handler.
    pub fn create(
        &mut self,
        extension_id: &str,
        manifest_version: u8,
        create: &MenuCreate,
    ) -> Result<String, String> {
        check_extension_id(extension_id)?;
        if create.has_onclick && manifest_version >= 3 {
            return Err(
                "onclick is not available in manifest version 3; use contextMenus.onClicked".into(),
            );
        }
        let title = match &create.title {
            Some(title) => validate_title(title, create.item_type)?,
            None if create.item_type == MenuItemType::Separator => String::new(),
            None => return Err("menu item title is required".into()),
        };
        let contexts =
            validate_contexts(create.contexts.as_deref().unwrap_or(&[MenuContext::Page]))?;
        let checked = create.checked.unwrap_or(false);
        if checked && !create.item_type.checkable() {
            return Err(format!(
                "checked applies only to checkbox/radio items, not {}",
                create.item_type.label()
            ));
        }
        if create.checked.is_some() && create.item_type == MenuItemType::Separator {
            return Err("separator items cannot carry checked".into());
        }
        let document_url_patterns =
            parse_patterns(&create.document_url_patterns, "documentUrlPatterns")?;
        let target_url_patterns = parse_patterns(&create.target_url_patterns, "targetUrlPatterns")?;
        if !self.items.contains_key(extension_id) && self.items.len() >= MAX_MENU_EXTENSIONS {
            return Err(format!(
                "menu extension cap exceeded ({MAX_MENU_EXTENSIONS})"
            ));
        }
        // Validate against the existing items before
        // inserting anything: a refused create must not
        // leave an empty per-extension entry behind (it
        // would not survive a persistence round-trip).
        let existing: &[MenuItem] = self.items.get(extension_id).map_or(&[], Vec::as_slice);
        if existing.len() >= MAX_MENU_ITEMS_PER_EXTENSION {
            return Err(format!(
                "menu item cap exceeded ({MAX_MENU_ITEMS_PER_EXTENSION} per extension)"
            ));
        }
        let id = match &create.id {
            Some(id) => {
                validate_item_id(id)?;
                if existing.iter().any(|item| &item.id == id) {
                    return Err(format!(
                        "menu item id \"{id}\" already exists for this extension"
                    ));
                }
                id.clone()
            }
            None => loop {
                self.next_auto_id += 1;
                let candidate = format!("crabby-menu-{}", self.next_auto_id);
                if !existing.iter().any(|item| item.id == candidate) {
                    break candidate;
                }
            },
        };
        Self::check_parent(existing, None, create.parent_id.as_deref())?;
        self.versions
            .insert(extension_id.to_string(), manifest_version);
        self.next_sequence += 1;
        let sequence = self.next_sequence;
        let items = self.items.entry(extension_id.to_string()).or_default();
        items.push(MenuItem {
            id: id.clone(),
            title,
            item_type: create.item_type,
            contexts,
            parent_id: create.parent_id.clone(),
            document_url_patterns,
            target_url_patterns,
            visible: create.visible.unwrap_or(true),
            enabled: create.enabled.unwrap_or(true),
            checked,
            has_onclick: create.has_onclick,
            sequence,
        });
        if checked && create.item_type == MenuItemType::Radio {
            Self::enforce_radio_group(items, &id);
        }
        Ok(id)
    }

    /// `chrome.contextMenus.update`. The whole update is
    /// validated before anything mutates.
    pub fn update(
        &mut self,
        extension_id: &str,
        manifest_version: u8,
        id: &str,
        update: &MenuUpdate,
    ) -> Result<(), String> {
        check_extension_id(extension_id)?;
        if update.has_onclick == Some(true) && manifest_version >= 3 {
            return Err(
                "onclick is not available in manifest version 3; use contextMenus.onClicked".into(),
            );
        }
        let items = self
            .items
            .get_mut(extension_id)
            .ok_or_else(|| format!("no menu items for extension {extension_id}"))?;
        let index = items
            .iter()
            .position(|item| item.id == id)
            .ok_or_else(|| format!("menu item \"{id}\" does not exist for this extension"))?;
        let new_type = update.item_type.unwrap_or(items[index].item_type);
        let new_title = match &update.title {
            Some(title) => Some(validate_title(title, new_type)?),
            None if new_type == MenuItemType::Separator => Some(String::new()),
            None => {
                if items[index].title.is_empty() && new_type != MenuItemType::Separator {
                    return Err("menu item title is required".into());
                }
                None
            }
        };
        let new_contexts = match &update.contexts {
            Some(contexts) => Some(validate_contexts(contexts)?),
            None => None,
        };
        let new_checked = update.checked.unwrap_or(items[index].checked);
        if new_checked && !new_type.checkable() {
            return Err(format!(
                "checked applies only to checkbox/radio items, not {}",
                new_type.label()
            ));
        }
        if update.checked.is_some() && new_type == MenuItemType::Separator {
            return Err("separator items cannot carry checked".into());
        }
        let new_document = match &update.document_url_patterns {
            Some(raw) => Some(parse_patterns(raw, "documentUrlPatterns")?),
            None => None,
        };
        let new_target = match &update.target_url_patterns {
            Some(raw) => Some(parse_patterns(raw, "targetUrlPatterns")?),
            None => None,
        };
        if let Some(parent) = &update.parent_id {
            Self::check_parent(items, Some(id), parent.as_deref())?;
        }
        let item = &mut items[index];
        if let Some(title) = new_title {
            item.title = title;
        }
        item.item_type = new_type;
        if let Some(contexts) = new_contexts {
            item.contexts = contexts;
        }
        if let Some(parent) = &update.parent_id {
            item.parent_id = parent.clone();
        }
        if let Some(patterns) = new_document {
            item.document_url_patterns = patterns;
        }
        if let Some(patterns) = new_target {
            item.target_url_patterns = patterns;
        }
        if let Some(visible) = update.visible {
            item.visible = visible;
        }
        if let Some(enabled) = update.enabled {
            item.enabled = enabled;
        }
        item.checked = new_checked;
        if let Some(has_onclick) = update.has_onclick {
            item.has_onclick = has_onclick;
        }
        if new_checked && new_type == MenuItemType::Radio {
            Self::enforce_radio_group(items, id);
        }
        Ok(())
    }

    /// `chrome.contextMenus.remove`: the item and its whole
    /// subtree. Returns how many items were removed.
    pub fn remove(&mut self, extension_id: &str, id: &str) -> Result<usize, String> {
        check_extension_id(extension_id)?;
        let items = self
            .items
            .get_mut(extension_id)
            .ok_or_else(|| format!("no menu items for extension {extension_id}"))?;
        if !items.iter().any(|item| item.id == id) {
            return Err(format!(
                "menu item \"{id}\" does not exist for this extension"
            ));
        }
        let mut doomed: BTreeSet<String> = BTreeSet::from([id.to_string()]);
        loop {
            let before = doomed.len();
            for item in items.iter() {
                if let Some(parent) = &item.parent_id {
                    if doomed.contains(parent) {
                        doomed.insert(item.id.clone());
                    }
                }
            }
            if doomed.len() == before {
                break;
            }
        }
        let removed = doomed.len();
        items.retain(|item| !doomed.contains(&item.id));
        if items.is_empty() {
            self.items.remove(extension_id);
            self.versions.remove(extension_id);
        }
        Ok(removed)
    }

    /// `chrome.contextMenus.removeAll`.
    pub fn remove_all(&mut self, extension_id: &str) -> usize {
        self.versions.remove(extension_id);
        self.items.remove(extension_id).map_or(0, |v| v.len())
    }

    /// Uninstall/disable cleanup.
    pub fn forget_extension(&mut self, extension_id: &str) {
        self.versions.remove(extension_id);
        self.items.remove(extension_id);
    }
}

// ---------------------------------------------------------------- render plan

/// What was right-clicked. The shell fills this from the
/// hit test; URLs are the raw strings Chrome would report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RightClick {
    pub context: MenuContext,
    pub page_url: Option<String>,
    pub frame_url: Option<String>,
    pub link_url: Option<String>,
    pub src_url: Option<String>,
    /// `image` / `video` / `audio` when media was clicked.
    pub media_type: Option<String>,
    pub selection_text: Option<String>,
    pub editable: bool,
    pub tab_id: Option<i64>,
    pub frame_id: Option<i64>,
}

impl Default for MenuContext {
    fn default() -> Self {
        MenuContext::Page
    }
}

/// One node of the deterministic menu the shell draws.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuRenderEntry {
    pub extension_id: String,
    /// `None` for the synthetic extension submenu group.
    pub item_id: Option<String>,
    pub title: String,
    pub item_type: MenuItemType,
    pub enabled: bool,
    pub checked: bool,
    pub children: Vec<MenuRenderEntry>,
}

fn cap_selection(text: &str) -> String {
    text.chars().take(MAX_SELECTION_TEXT_CHARS).collect()
}

/// Chrome's `%s` substitution: the (capped) selection text
/// replaces every `%s`; `%%` is a literal percent.
pub fn substitute_title(title: &str, selection: Option<&str>) -> String {
    let selection = selection.map(cap_selection).unwrap_or_default();
    let mut out = String::with_capacity(title.len() + selection.len());
    let mut chars = title.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek() {
                Some('s') => {
                    chars.next();
                    out.push_str(&selection);
                }
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                _ => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn item_shows(item: &MenuItem, click: &RightClick) -> bool {
    if !item.visible {
        return false;
    }
    if !item.contexts.iter().any(|c| c.covers(click.context)) {
        return false;
    }
    if !item.document_url_patterns.is_empty() {
        let document = click.frame_url.as_deref().or(click.page_url.as_deref());
        let Some(document) = document else {
            return false;
        };
        if !item
            .document_url_patterns
            .iter()
            .any(|pattern| pattern.matches_str(document))
        {
            return false;
        }
    }
    if !item.target_url_patterns.is_empty() {
        let target = click.link_url.as_deref().or(click.src_url.as_deref());
        let Some(target) = target else {
            return false;
        };
        if !item
            .target_url_patterns
            .iter()
            .any(|pattern| pattern.matches_str(target))
        {
            return false;
        }
    }
    true
}

impl MenuRegistry {
    fn render_children(
        &self,
        extension_id: &str,
        parent_id: Option<&str>,
        click: &RightClick,
        depth: usize,
    ) -> Vec<MenuRenderEntry> {
        if depth > MAX_MENU_DEPTH {
            return Vec::new();
        }
        let mut entries: Vec<MenuRenderEntry> = Vec::new();
        let mut ordered: Vec<&MenuItem> = self.items(extension_id).iter().collect();
        ordered.sort_by_key(|item| item.sequence);
        for item in ordered {
            if item.parent_id.as_deref() != parent_id || !item_shows(item, click) {
                continue;
            }
            let children = self.render_children(extension_id, Some(&item.id), click, depth + 1);
            // A parent whose children all filtered out still
            // shows if it is itself clickable; a pure submenu
            // parent (has children in the registry, none
            // showing) is dropped rather than drawn empty.
            let has_registered_children = self
                .items(extension_id)
                .iter()
                .any(|child| child.parent_id.as_deref() == Some(item.id.as_str()));
            if has_registered_children && children.is_empty() {
                continue;
            }
            entries.push(MenuRenderEntry {
                extension_id: extension_id.to_string(),
                item_id: Some(item.id.clone()),
                title: substitute_title(&item.title, click.selection_text.as_deref()),
                item_type: item.item_type,
                enabled: item.enabled,
                checked: item.checked,
                children,
            });
        }
        collapse_separators(entries)
    }

    /// The menu for one right-click, across extensions.
    /// `extensions` is `(id, display name)` in toolbar order;
    /// extensions with no showing items contribute nothing,
    /// one top-level item shows inline, more than one
    /// collapses under a submenu named for the extension
    /// (Chrome's grouping rule).
    pub fn render_plan(
        &self,
        extensions: &[(String, String)],
        click: &RightClick,
    ) -> Vec<MenuRenderEntry> {
        if !click.context.is_concrete() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (extension_id, name) in extensions {
            let top = self.render_children(extension_id, None, click, 1);
            match top.len() {
                0 => {}
                1 => out.extend(top),
                _ => out.push(MenuRenderEntry {
                    extension_id: extension_id.clone(),
                    item_id: None,
                    title: name.clone(),
                    item_type: MenuItemType::Normal,
                    enabled: true,
                    checked: false,
                    children: top,
                }),
            }
        }
        collapse_separators(out)
    }
}

/// Leading/trailing/consecutive separators never draw.
fn collapse_separators(entries: Vec<MenuRenderEntry>) -> Vec<MenuRenderEntry> {
    let mut out: Vec<MenuRenderEntry> = Vec::new();
    for entry in entries {
        if entry.item_type == MenuItemType::Separator
            && (out.is_empty()
                || out
                    .last()
                    .is_some_and(|last| last.item_type == MenuItemType::Separator))
        {
            continue;
        }
        out.push(entry);
    }
    while out
        .last()
        .is_some_and(|last| last.item_type == MenuItemType::Separator)
    {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------- click dispatch

/// `chrome.contextMenus.OnClickData`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnClickData {
    pub menu_item_id: String,
    pub parent_menu_item_id: Option<String>,
    pub media_type: Option<String>,
    pub link_url: Option<String>,
    pub src_url: Option<String>,
    pub page_url: Option<String>,
    pub frame_url: Option<String>,
    pub frame_id: Option<i64>,
    pub selection_text: Option<String>,
    pub editable: bool,
    pub was_checked: Option<bool>,
    pub checked: Option<bool>,
}

/// Where a click is delivered: MV3 (and MV2 without a
/// handler) fires `contextMenus.onClicked`; an MV2 item
/// with `onclick` routes to that handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuClickRoute {
    OnClickedEvent,
    OnclickHandler,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuClickDispatch {
    pub extension_id: String,
    pub route: MenuClickRoute,
    pub data: OnClickData,
    pub tab_id: Option<i64>,
    /// Radio siblings unchecked by this click.
    pub unchecked_siblings: Vec<String>,
}

impl MenuRegistry {
    /// Plan one menu click: validate the item could have
    /// been clicked in this context, apply checkbox/radio
    /// state transitions, and build the `OnClickData` the
    /// runtime delivers. Nothing is invoked here.
    pub fn click(
        &mut self,
        extension_id: &str,
        item_id: &str,
        click: &RightClick,
    ) -> Result<MenuClickDispatch, String> {
        check_extension_id(extension_id)?;
        let items = self
            .items
            .get_mut(extension_id)
            .ok_or_else(|| format!("no menu items for extension {extension_id}"))?;
        let index = items
            .iter()
            .position(|item| item.id == item_id)
            .ok_or_else(|| format!("menu item \"{item_id}\" does not exist for this extension"))?;
        {
            let item = &items[index];
            if item.item_type == MenuItemType::Separator {
                return Err("separator items cannot be clicked".into());
            }
            if !item.enabled {
                return Err(format!("menu item \"{item_id}\" is disabled"));
            }
            if !item_shows(item, click) {
                return Err(format!(
                    "menu item \"{item_id}\" does not show in this context"
                ));
            }
            // Every ancestor must also show, or the item was
            // unreachable in the rendered menu.
            let mut cursor = item.parent_id.clone();
            let mut hops = 0;
            while let Some(parent_id) = cursor {
                hops += 1;
                if hops > MAX_MENU_DEPTH {
                    return Err("menu parent chain is corrupt".into());
                }
                let parent = items
                    .iter()
                    .find(|candidate| candidate.id == parent_id)
                    .ok_or_else(|| "menu parent chain is corrupt".to_string())?;
                if !item_shows(parent, click) {
                    return Err(format!(
                        "menu item \"{item_id}\" does not show in this context"
                    ));
                }
                cursor = parent.parent_id.clone();
            }
        }
        let (was_checked, checked, unchecked_siblings) = {
            let item = &mut items[index];
            match item.item_type {
                MenuItemType::Checkbox => {
                    let was = item.checked;
                    item.checked = !was;
                    (Some(was), Some(item.checked), Vec::new())
                }
                MenuItemType::Radio => {
                    let was = item.checked;
                    item.checked = true;
                    (Some(was), Some(true), Vec::new())
                }
                _ => (None, None, Vec::new()),
            }
        };
        let unchecked_siblings = if items[index].item_type == MenuItemType::Radio {
            Self::enforce_radio_group(items, item_id)
        } else {
            unchecked_siblings
        };
        let item = &items[index];
        Ok(MenuClickDispatch {
            extension_id: extension_id.to_string(),
            route: if item.has_onclick {
                MenuClickRoute::OnclickHandler
            } else {
                MenuClickRoute::OnClickedEvent
            },
            data: OnClickData {
                menu_item_id: item.id.clone(),
                parent_menu_item_id: item.parent_id.clone(),
                media_type: click.media_type.clone(),
                link_url: click.link_url.clone(),
                src_url: click.src_url.clone(),
                page_url: click.page_url.clone(),
                frame_url: click.frame_url.clone(),
                frame_id: click.frame_id,
                selection_text: click.selection_text.as_deref().map(cap_selection),
                editable: click.editable,
                was_checked,
                checked,
            },
            tab_id: click.tab_id,
            unchecked_siblings,
        })
    }
}

// ---------------------------------------------------------------- shortcuts

/// Platform whose modifier rules and `suggested_key` slot
/// apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShortcutPlatform {
    Windows,
    Mac,
    Linux,
    ChromeOs,
}

impl ShortcutPlatform {
    pub fn host() -> ShortcutPlatform {
        if cfg!(target_os = "macos") {
            ShortcutPlatform::Mac
        } else if cfg!(target_os = "windows") {
            ShortcutPlatform::Windows
        } else {
            ShortcutPlatform::Linux
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ShortcutPlatform::Windows => "windows",
            ShortcutPlatform::Mac => "mac",
            ShortcutPlatform::Linux => "linux",
            ShortcutPlatform::ChromeOs => "chromeos",
        }
    }
}

/// One normalized keyboard shortcut. `command` is the macOS
/// Command modifier; on other platforms it never appears
/// (Chrome spells the primary modifier `Ctrl` there and
/// `Command` on Mac, and the two do not mix).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Shortcut {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub command: bool,
    /// Normalized key: `A`-`Z`, `0`-`9`, `F1`-`F12`, a
    /// punctuation key, a named navigation key, or a media
    /// key (`MediaNextTrack` etc.).
    pub key: String,
}

const MEDIA_KEYS: &[&str] = &[
    "MediaNextTrack",
    "MediaPlayPause",
    "MediaPrevTrack",
    "MediaStop",
];
const NAMED_KEYS: &[&str] = &[
    "Up", "Down", "Left", "Right", "Home", "End", "PageUp", "PageDown", "Insert", "Delete",
    "Space", "Tab",
];
const PUNCT_KEYS: &[&str] = &[",", ".", "/", "\\", ";", "'", "[", "]", "-", "=", "`"];

impl Shortcut {
    pub fn is_media(&self) -> bool {
        MEDIA_KEYS.contains(&self.key.as_str())
    }

    /// Chrome's canonical spelling: `Ctrl+Alt+Shift+Key`
    /// (`Command` first on Mac).
    pub fn display(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.command {
            parts.push("Command");
        }
        if self.ctrl {
            parts.push("Ctrl");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        parts.push(&self.key);
        parts.join("+")
    }

    /// Shortcuts the browser itself owns; Chrome never
    /// assigns these to extensions. Labeled subset of
    /// Chrome's reserved set (tab/window/history/find basics,
    /// per platform primary modifier).
    pub fn is_reserved_browser(&self, platform: ShortcutPlatform) -> bool {
        if self.is_media() {
            return false;
        }
        let primary = if platform == ShortcutPlatform::Mac {
            self.command && !self.ctrl && !self.alt
        } else {
            self.ctrl && !self.alt && !self.command
        };
        if !primary {
            return false;
        }
        match (self.shift, self.key.as_str()) {
            (
                false,
                "T" | "W" | "N" | "Tab" | "L" | "F" | "R" | "D" | "H" | "J" | "P" | "S" | "O",
            ) => true,
            (true, "N" | "T" | "W" | "Tab" | "I" | "J" | "Delete") => true,
            (false, key) if key.len() == 1 && key.as_bytes()[0].is_ascii_digit() => true,
            _ => false,
        }
    }
}

/// Parse and validate one shortcut string under Chrome's
/// rules: a primary modifier is required (`Ctrl` or `Alt`;
/// on Mac `Command` or `Ctrl`), `Shift` is optional, at most
/// one non-modifier key, media keys stand alone. Reserved
/// browser shortcuts parse but refuse at assignment time
/// ([`Shortcut::is_reserved_browser`]).
pub fn parse_shortcut(raw: &str, platform: ShortcutPlatform) -> Result<Shortcut, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("shortcut is empty".into());
    }
    if raw.chars().count() > 64 {
        return Err("shortcut past the length cap".into());
    }
    let mut shortcut = Shortcut {
        ctrl: false,
        alt: false,
        shift: false,
        command: false,
        key: String::new(),
    };
    for part in raw.split('+') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("shortcut \"{raw}\" has an empty component"));
        }
        match part {
            "Ctrl" | "Control" => {
                if shortcut.ctrl {
                    return Err(format!("shortcut \"{raw}\" repeats Ctrl"));
                }
                shortcut.ctrl = true;
            }
            "Alt" | "Option" => {
                if shortcut.alt {
                    return Err(format!("shortcut \"{raw}\" repeats Alt"));
                }
                shortcut.alt = true;
            }
            "Shift" => {
                if shortcut.shift {
                    return Err(format!("shortcut \"{raw}\" repeats Shift"));
                }
                shortcut.shift = true;
            }
            "Command" | "Cmd" | "Meta" | "MacCtrl" => {
                if platform != ShortcutPlatform::Mac {
                    return Err(format!(
                        "shortcut \"{raw}\" uses Command, which only exists on Mac"
                    ));
                }
                if part == "MacCtrl" {
                    if shortcut.ctrl {
                        return Err(format!("shortcut \"{raw}\" repeats Ctrl"));
                    }
                    shortcut.ctrl = true;
                } else {
                    if shortcut.command {
                        return Err(format!("shortcut \"{raw}\" repeats Command"));
                    }
                    shortcut.command = true;
                }
            }
            key => {
                if !shortcut.key.is_empty() {
                    return Err(format!(
                        "shortcut \"{raw}\" has more than one non-modifier key"
                    ));
                }
                shortcut.key = normalize_key(key)
                    .ok_or_else(|| format!("shortcut key \"{key}\" is not a supported key"))?;
            }
        }
    }
    if shortcut.key.is_empty() {
        return Err(format!("shortcut \"{raw}\" has no non-modifier key"));
    }
    if shortcut.is_media() {
        if shortcut.ctrl || shortcut.alt || shortcut.shift || shortcut.command {
            return Err(format!(
                "media key shortcut \"{raw}\" must stand alone without modifiers"
            ));
        }
        return Ok(shortcut);
    }
    // Chrome: Ctrl+Alt together is not permitted (it collides
    // with AltGr text input on many layouts).
    if shortcut.ctrl && shortcut.alt {
        return Err(format!(
            "shortcut \"{raw}\" combines Ctrl+Alt, which Chrome does not permit"
        ));
    }
    let has_primary = match platform {
        ShortcutPlatform::Mac => shortcut.command || shortcut.ctrl || shortcut.alt,
        _ => shortcut.ctrl || shortcut.alt,
    };
    if !has_primary {
        return Err(format!(
            "shortcut \"{raw}\" needs a primary modifier ({})",
            if platform == ShortcutPlatform::Mac {
                "Command, Ctrl, or Alt"
            } else {
                "Ctrl or Alt"
            }
        ));
    }
    Ok(shortcut)
}

fn normalize_key(key: &str) -> Option<String> {
    if key.len() == 1 {
        let ch = key.chars().next()?;
        if ch.is_ascii_alphabetic() {
            return Some(ch.to_ascii_uppercase().to_string());
        }
        if ch.is_ascii_digit() || PUNCT_KEYS.contains(&key) {
            return Some(key.to_string());
        }
        return None;
    }
    if let Some(rest) = key.strip_prefix('F') {
        if let Ok(n) = rest.parse::<u32>() {
            if (1..=12).contains(&n) && rest == n.to_string() {
                return Some(format!("F{n}"));
            }
        }
        return None;
    }
    if NAMED_KEYS.contains(&key) || MEDIA_KEYS.contains(&key) {
        return Some(key.to_string());
    }
    None
}

// ---------------------------------------------------------------- commands

/// `chrome.commands.Command` as `getAll` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandInfo {
    pub name: String,
    pub description: Option<String>,
    /// Assigned shortcut in canonical spelling, if any.
    pub shortcut: Option<String>,
    pub global: bool,
    /// Reserved `_execute_*` name: fires the built-in action
    /// instead of `commands.onCommand`.
    pub reserved_action: bool,
}

/// Why a suggested/remapped shortcut was not assigned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutDiagnostic {
    pub extension_id: String,
    pub command: String,
    pub shortcut: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredCommand {
    definition: ManifestCommand,
    /// User remap wins over the suggested key; `Some(None)`
    /// is an explicit user clear.
    remap: Option<Option<Shortcut>>,
    assigned: Option<Shortcut>,
}

/// All extensions' manifest commands plus shortcut
/// assignment state for one platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandRegistry {
    platform: ShortcutPlatform,
    /// Registration order decides conflict winners.
    order: Vec<String>,
    commands: BTreeMap<String, Vec<RegisteredCommand>>,
}

impl CommandRegistry {
    pub fn new(platform: ShortcutPlatform) -> CommandRegistry {
        CommandRegistry {
            platform,
            order: Vec::new(),
            commands: BTreeMap::new(),
        }
    }

    pub fn platform(&self) -> ShortcutPlatform {
        self.platform
    }

    /// Register (or re-register, on update) one extension's
    /// manifest commands. Existing user remaps for surviving
    /// command names are kept. Suggested keys are assigned
    /// in manifest order up to Chrome's four-per-extension
    /// cap; invalid, reserved, over-cap, and conflicting
    /// suggestions stay unassigned and are reported.
    pub fn register_extension(
        &mut self,
        extension_id: &str,
        definitions: &[ManifestCommand],
    ) -> Result<Vec<ShortcutDiagnostic>, String> {
        check_extension_id(extension_id)?;
        if definitions.len() > crate::extensions::MAX_COMMANDS {
            return Err(format!(
                "extension declares {} commands, past the cap of {}",
                definitions.len(),
                crate::extensions::MAX_COMMANDS
            ));
        }
        let mut seen = BTreeSet::new();
        for definition in definitions {
            if !seen.insert(definition.name.clone()) {
                return Err(format!("duplicate command \"{}\"", definition.name));
            }
        }
        if !self.commands.contains_key(extension_id) {
            if self.commands.len() >= MAX_MENU_EXTENSIONS {
                return Err(format!(
                    "command extension cap exceeded ({MAX_MENU_EXTENSIONS})"
                ));
            }
            self.order.push(extension_id.to_string());
        }
        let previous = self.commands.remove(extension_id).unwrap_or_default();
        let registered: Vec<RegisteredCommand> = definitions
            .iter()
            .map(|definition| RegisteredCommand {
                remap: previous
                    .iter()
                    .find(|old| old.definition.name == definition.name)
                    .and_then(|old| old.remap.clone()),
                definition: definition.clone(),
                assigned: None,
            })
            .collect();
        self.commands.insert(extension_id.to_string(), registered);
        Ok(self.reassign())
    }

    pub fn forget_extension(&mut self, extension_id: &str) {
        self.commands.remove(extension_id);
        self.order.retain(|id| id != extension_id);
        self.reassign();
    }

    pub fn is_registered(&self, extension_id: &str) -> bool {
        self.commands.contains_key(extension_id)
    }

    /// Recompute every assignment deterministically:
    /// registration order, then manifest order; user remaps
    /// are honoured in that same order and win over
    /// suggestions only for their own command (a remap that
    /// collides with an earlier assignment stays unassigned
    /// and is reported, never steals).
    fn reassign(&mut self) -> Vec<ShortcutDiagnostic> {
        let platform = self.platform;
        let mut taken: BTreeMap<Shortcut, (String, String)> = BTreeMap::new();
        let mut diagnostics = Vec::new();
        let order = self.order.clone();
        for extension_id in &order {
            let Some(commands) = self.commands.get_mut(extension_id) else {
                continue;
            };
            let mut suggested_used = 0usize;
            for command in commands.iter_mut() {
                command.assigned = None;
                let (candidate, is_suggested) = match &command.remap {
                    Some(remap) => (remap.clone(), false),
                    None => {
                        let definition = &command.definition;
                        let suggested = match platform {
                            ShortcutPlatform::Mac => definition.suggested_mac.as_deref(),
                            ShortcutPlatform::Windows => definition.suggested_windows.as_deref(),
                            ShortcutPlatform::Linux => definition.suggested_linux.as_deref(),
                            ShortcutPlatform::ChromeOs => definition.suggested_chromeos.as_deref(),
                        }
                        .or(definition.suggested_default.as_deref())
                        .map(str::to_string);
                        match suggested {
                            Some(raw) => {
                                if suggested_used >= MAX_SUGGESTED_SHORTCUTS {
                                    diagnostics.push(ShortcutDiagnostic {
                                        extension_id: extension_id.clone(),
                                        command: command.definition.name.clone(),
                                        shortcut: raw,
                                        reason: format!(
                                            "past Chrome's cap of {MAX_SUGGESTED_SHORTCUTS} suggested shortcuts per extension"
                                        ),
                                    });
                                    continue;
                                }
                                match parse_shortcut(&raw, platform) {
                                    Ok(shortcut) => {
                                        suggested_used += 1;
                                        (Some(shortcut), true)
                                    }
                                    Err(reason) => {
                                        diagnostics.push(ShortcutDiagnostic {
                                            extension_id: extension_id.clone(),
                                            command: command.definition.name.clone(),
                                            shortcut: raw,
                                            reason,
                                        });
                                        continue;
                                    }
                                }
                            }
                            None => (None, true),
                        }
                    }
                };
                let Some(shortcut) = candidate else {
                    continue;
                };
                if shortcut.is_reserved_browser(platform) {
                    diagnostics.push(ShortcutDiagnostic {
                        extension_id: extension_id.clone(),
                        command: command.definition.name.clone(),
                        shortcut: shortcut.display(),
                        reason: "reserved browser shortcut".into(),
                    });
                    continue;
                }
                if command.definition.global && !shortcut.is_media() {
                    // Chrome limits global shortcuts to
                    // Ctrl+Shift+0-9 (Command+Shift on Mac)
                    // or media keys.
                    let digit =
                        shortcut.key.len() == 1 && shortcut.key.as_bytes()[0].is_ascii_digit();
                    let primary = if platform == ShortcutPlatform::Mac {
                        shortcut.command
                    } else {
                        shortcut.ctrl
                    };
                    if !(digit && primary && shortcut.shift && !shortcut.alt) {
                        diagnostics.push(ShortcutDiagnostic {
                            extension_id: extension_id.clone(),
                            command: command.definition.name.clone(),
                            shortcut: shortcut.display(),
                            reason: "global shortcuts must be Ctrl+Shift+0-9 or a media key".into(),
                        });
                        continue;
                    }
                }
                if let Some((owner, owner_command)) = taken.get(&shortcut) {
                    diagnostics.push(ShortcutDiagnostic {
                        extension_id: extension_id.clone(),
                        command: command.definition.name.clone(),
                        shortcut: shortcut.display(),
                        reason: format!(
                            "already assigned to command \"{owner_command}\" of extension {owner}{}",
                            if is_suggested { " (suggested key)" } else { "" }
                        ),
                    });
                    continue;
                }
                taken.insert(
                    shortcut.clone(),
                    (extension_id.clone(), command.definition.name.clone()),
                );
                command.assigned = Some(shortcut);
            }
        }
        diagnostics
    }

    /// User remap from the shortcuts page. `None` clears the
    /// assignment explicitly. Invalid/reserved shortcuts
    /// refuse; a shortcut owned by another command refuses
    /// naming the owner (no silent stealing).
    pub fn remap(
        &mut self,
        extension_id: &str,
        command_name: &str,
        shortcut: Option<&str>,
    ) -> Result<Vec<ShortcutDiagnostic>, String> {
        check_extension_id(extension_id)?;
        let parsed = match shortcut {
            Some(raw) => {
                let parsed = parse_shortcut(raw, self.platform)?;
                if parsed.is_reserved_browser(self.platform) {
                    return Err(format!(
                        "\"{}\" is a reserved browser shortcut",
                        parsed.display()
                    ));
                }
                Some(parsed)
            }
            None => None,
        };
        if let Some(parsed) = &parsed {
            for (owner, commands) in &self.commands {
                for command in commands {
                    if command.assigned.as_ref() == Some(parsed)
                        && !(owner == extension_id && command.definition.name == command_name)
                    {
                        return Err(format!(
                            "\"{}\" is already assigned to command \"{}\" of extension {owner}",
                            parsed.display(),
                            command.definition.name
                        ));
                    }
                }
            }
        }
        let commands = self
            .commands
            .get_mut(extension_id)
            .ok_or_else(|| format!("no commands registered for extension {extension_id}"))?;
        let command = commands
            .iter_mut()
            .find(|command| command.definition.name == command_name)
            .ok_or_else(|| format!("extension {extension_id} has no command \"{command_name}\""))?;
        command.remap = Some(parsed);
        Ok(self.reassign())
    }

    /// Drop a user remap, returning to the suggested key.
    pub fn clear_remap(
        &mut self,
        extension_id: &str,
        command_name: &str,
    ) -> Result<Vec<ShortcutDiagnostic>, String> {
        let commands = self
            .commands
            .get_mut(extension_id)
            .ok_or_else(|| format!("no commands registered for extension {extension_id}"))?;
        let command = commands
            .iter_mut()
            .find(|command| command.definition.name == command_name)
            .ok_or_else(|| format!("extension {extension_id} has no command \"{command_name}\""))?;
        command.remap = None;
        Ok(self.reassign())
    }

    /// `chrome.commands.getAll` for one extension, manifest
    /// order.
    pub fn get_all(&self, extension_id: &str) -> Vec<CommandInfo> {
        self.commands
            .get(extension_id)
            .map(|commands| {
                commands
                    .iter()
                    .map(|command| CommandInfo {
                        name: command.definition.name.clone(),
                        description: command.definition.description.clone(),
                        shortcut: command.assigned.as_ref().map(Shortcut::display),
                        global: command.definition.global,
                        reserved_action: command.definition.is_reserved_action(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every current assignment conflict/invalid suggestion,
    /// recomputed without mutating (diagnostics from the
    /// last assignment pass, derived fresh).
    pub fn diagnostics(&mut self) -> Vec<ShortcutDiagnostic> {
        self.reassign()
    }
}

/// Where a fired command goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandRoute {
    /// `commands.onCommand(command, tab)`.
    OnCommand,
    /// A reserved `_execute_*` name: run the built-in
    /// action (`action` / `browser_action` / `page_action`
    /// click, or open the side panel).
    ExecuteAction { action: &'static str },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandDispatch {
    pub extension_id: String,
    pub command: String,
    pub shortcut: Shortcut,
    pub route: CommandRoute,
    pub tab_id: Option<i64>,
}

impl CommandRegistry {
    /// Plan one key press. Non-global commands fire only
    /// while the browser is focused; global ones also fire
    /// unfocused. Unassigned/reserved/unknown shortcuts
    /// dispatch nothing.
    pub fn dispatch_key(
        &self,
        shortcut: &Shortcut,
        browser_focused: bool,
        tab_id: Option<i64>,
    ) -> Option<CommandDispatch> {
        for extension_id in &self.order {
            let Some(commands) = self.commands.get(extension_id) else {
                continue;
            };
            for command in commands {
                if command.assigned.as_ref() != Some(shortcut) {
                    continue;
                }
                if !browser_focused && !command.definition.global {
                    return None;
                }
                let route = match command.definition.name.as_str() {
                    "_execute_action" => CommandRoute::ExecuteAction { action: "action" },
                    "_execute_browser_action" => CommandRoute::ExecuteAction {
                        action: "browser_action",
                    },
                    "_execute_page_action" => CommandRoute::ExecuteAction {
                        action: "page_action",
                    },
                    "_execute_side_panel" => CommandRoute::ExecuteAction {
                        action: "side_panel",
                    },
                    _ => CommandRoute::OnCommand,
                };
                return Some(CommandDispatch {
                    extension_id: extension_id.clone(),
                    command: command.definition.name.clone(),
                    shortcut: shortcut.clone(),
                    route,
                    tab_id,
                });
            }
        }
        None
    }
}

// ---------------------------------------------------------------- combined state + persistence

/// Menu registry + command registry as one profile-level
/// state, with bounded persistence re-validated whole on
/// load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionMenus {
    pub menus: MenuRegistry,
    pub commands: CommandRegistry,
}

impl ExtensionMenus {
    pub fn new(platform: ShortcutPlatform) -> ExtensionMenus {
        ExtensionMenus {
            menus: MenuRegistry::new(),
            commands: CommandRegistry::new(platform),
        }
    }

    pub fn forget_extension(&mut self, extension_id: &str) {
        self.menus.forget_extension(extension_id);
        self.commands.forget_extension(extension_id);
    }

    /// Length-prefixed fields; [`Self::from_state`]
    /// re-validates everything through the same create /
    /// register paths dispatch uses.
    pub fn save_state(&self) -> String {
        fn field(out: &mut String, value: &str) {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        }
        fn opt_field(out: &mut String, value: Option<&str>) {
            match value {
                Some(value) => {
                    field(out, "1");
                    field(out, value);
                }
                None => field(out, "0"),
            }
        }
        let mut out = String::from("CRABBY-EXTENSION-MENUS 1\n");
        field(&mut out, self.commands.platform.label());
        field(&mut out, &self.menus.next_auto_id.to_string());
        field(&mut out, &self.menus.items.len().to_string());
        for (extension_id, items) in &self.menus.items {
            field(&mut out, extension_id);
            field(
                &mut out,
                &self
                    .menus
                    .versions
                    .get(extension_id)
                    .copied()
                    .unwrap_or(3)
                    .to_string(),
            );
            field(&mut out, &items.len().to_string());
            // Parents before children (an update may have
            // reparented an older item under a newer one);
            // the stored sequence restores render order.
            let mut ordered: Vec<&MenuItem> = items.iter().collect();
            ordered.sort_by_key(|item| (MenuRegistry::depth_of(items, &item.id), item.sequence));
            for item in ordered {
                field(&mut out, &item.id);
                field(&mut out, &item.title);
                field(&mut out, item.item_type.label());
                field(
                    &mut out,
                    &item
                        .contexts
                        .iter()
                        .map(|c| c.label())
                        .collect::<Vec<_>>()
                        .join(","),
                );
                opt_field(&mut out, item.parent_id.as_deref());
                field(&mut out, &item.document_url_patterns.len().to_string());
                for pattern in &item.document_url_patterns {
                    field(&mut out, &pattern.raw);
                }
                field(&mut out, &item.target_url_patterns.len().to_string());
                for pattern in &item.target_url_patterns {
                    field(&mut out, &pattern.raw);
                }
                field(&mut out, if item.visible { "1" } else { "0" });
                field(&mut out, if item.enabled { "1" } else { "0" });
                field(&mut out, if item.checked { "1" } else { "0" });
                field(&mut out, if item.has_onclick { "1" } else { "0" });
                field(&mut out, &item.sequence.to_string());
            }
        }
        field(&mut out, &self.commands.order.len().to_string());
        for extension_id in &self.commands.order {
            let Some(commands) = self.commands.commands.get(extension_id) else {
                continue;
            };
            field(&mut out, extension_id);
            field(&mut out, &commands.len().to_string());
            for command in commands {
                let definition = &command.definition;
                field(&mut out, &definition.name);
                opt_field(&mut out, definition.description.as_deref());
                opt_field(&mut out, definition.suggested_default.as_deref());
                opt_field(&mut out, definition.suggested_mac.as_deref());
                opt_field(&mut out, definition.suggested_windows.as_deref());
                opt_field(&mut out, definition.suggested_linux.as_deref());
                opt_field(&mut out, definition.suggested_chromeos.as_deref());
                field(&mut out, if definition.global { "1" } else { "0" });
                match &command.remap {
                    None => field(&mut out, "0"),
                    Some(None) => field(&mut out, "1"),
                    Some(Some(shortcut)) => {
                        field(&mut out, "2");
                        field(&mut out, &shortcut.display());
                    }
                }
            }
        }
        out
    }

    pub fn from_state(state: &str) -> Result<ExtensionMenus, String> {
        if state.len() > MAX_MENU_STATE_BYTES {
            return Err(format!(
                "extension menu state exceeds {MAX_MENU_STATE_BYTES} bytes"
            ));
        }
        let mut reader = MenuStateReader { rest: state };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-MENUS 1" {
            return Err(format!("unknown extension menu state header \"{header}\""));
        }
        let platform = match reader.field()?.as_str() {
            "windows" => ShortcutPlatform::Windows,
            "mac" => ShortcutPlatform::Mac,
            "linux" => ShortcutPlatform::Linux,
            "chromeos" => ShortcutPlatform::ChromeOs,
            other => return Err(format!("unknown platform \"{other}\" in menu state")),
        };
        let mut menus = ExtensionMenus::new(platform);
        let next_auto_id: u64 = reader
            .field()?
            .parse()
            .map_err(|_| "invalid auto-id counter in menu state".to_string())?;
        let menu_extensions = reader.count(MAX_MENU_EXTENSIONS, "menu extensions")?;
        for _ in 0..menu_extensions {
            let extension_id = reader.field()?;
            check_extension_id(&extension_id)?;
            let manifest_version: u8 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid manifest version in menu state".to_string())?;
            if !(2..=3).contains(&manifest_version) {
                return Err("manifest version out of range in menu state".into());
            }
            let item_count = reader.count(MAX_MENU_ITEMS_PER_EXTENSION, "menu items")?;
            for _ in 0..item_count {
                let id = reader.field()?;
                let title = reader.field()?;
                let item_type = MenuItemType::parse(&reader.field()?)
                    .ok_or_else(|| "unknown menu item type in menu state".to_string())?;
                let contexts_raw = reader.field()?;
                let mut contexts = Vec::new();
                for label in contexts_raw.split(',') {
                    contexts.push(MenuContext::parse(label).ok_or_else(|| {
                        format!("unknown menu context \"{label}\" in menu state")
                    })?);
                }
                let parent_id = reader.opt_field()?;
                let document_count = reader.count(MAX_MENU_URL_PATTERNS, "document patterns")?;
                let mut document_url_patterns = Vec::new();
                for _ in 0..document_count {
                    document_url_patterns.push(reader.field()?);
                }
                let target_count = reader.count(MAX_MENU_URL_PATTERNS, "target patterns")?;
                let mut target_url_patterns = Vec::new();
                for _ in 0..target_count {
                    target_url_patterns.push(reader.field()?);
                }
                let visible = reader.flag()?;
                let enabled = reader.flag()?;
                let checked = reader.flag()?;
                let has_onclick = reader.flag()?;
                let sequence: u64 = reader
                    .field()?
                    .parse()
                    .map_err(|_| "invalid menu sequence in menu state".to_string())?;
                menus.menus.create(
                    &extension_id,
                    manifest_version,
                    &MenuCreate {
                        id: Some(id.clone()),
                        title: if item_type == MenuItemType::Separator {
                            None
                        } else {
                            Some(title)
                        },
                        item_type,
                        contexts: Some(contexts),
                        parent_id,
                        document_url_patterns,
                        target_url_patterns,
                        visible: Some(visible),
                        enabled: Some(enabled),
                        checked: Some(checked),
                        has_onclick,
                    },
                )?;
                if let Some(item) = menus
                    .menus
                    .items
                    .get_mut(&extension_id)
                    .and_then(|items| items.iter_mut().find(|item| item.id == id))
                {
                    item.sequence = sequence;
                }
                menus.menus.next_sequence = menus.menus.next_sequence.max(sequence);
            }
        }
        menus.menus.next_auto_id = next_auto_id;
        let command_extensions = reader.count(MAX_MENU_EXTENSIONS, "command extensions")?;
        let mut remaps: Vec<(String, String, Option<String>)> = Vec::new();
        for _ in 0..command_extensions {
            let extension_id = reader.field()?;
            check_extension_id(&extension_id)?;
            let command_count = reader.count(crate::extensions::MAX_COMMANDS, "commands")?;
            let mut definitions = Vec::new();
            for _ in 0..command_count {
                let name = reader.field()?;
                if name.is_empty()
                    || name.chars().count() > 128
                    || name.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(format!("invalid command name \"{name}\" in menu state"));
                }
                let definition = ManifestCommand {
                    name: name.clone(),
                    description: reader.opt_field()?,
                    suggested_default: reader.opt_field()?,
                    suggested_mac: reader.opt_field()?,
                    suggested_windows: reader.opt_field()?,
                    suggested_linux: reader.opt_field()?,
                    suggested_chromeos: reader.opt_field()?,
                    global: reader.flag()?,
                };
                match reader.field()?.as_str() {
                    "0" => {}
                    "1" => remaps.push((extension_id.clone(), name, None)),
                    "2" => {
                        let raw = reader.field()?;
                        // A stored remap that no longer parses
                        // is tampering, not a diagnostic.
                        parse_shortcut(&raw, platform)?;
                        remaps.push((extension_id.clone(), name, Some(raw)));
                    }
                    _ => return Err("invalid remap state in menu state".into()),
                }
                definitions.push(definition);
            }
            menus
                .commands
                .register_extension(&extension_id, &definitions)?;
        }
        for (extension_id, name, raw) in remaps {
            // Apply directly: conflict diagnostics are
            // legitimate state, assignment refusal is not
            // (the remap was accepted when the user made it).
            let parsed = match &raw {
                Some(raw) => Some(parse_shortcut(raw, platform)?),
                None => None,
            };
            let commands = menus
                .commands
                .commands
                .get_mut(&extension_id)
                .ok_or_else(|| "remap for unregistered extension in menu state".to_string())?;
            let command = commands
                .iter_mut()
                .find(|command| command.definition.name == name)
                .ok_or_else(|| "remap for unknown command in menu state".to_string())?;
            command.remap = Some(parsed);
        }
        menus.commands.reassign();
        if !reader.rest.is_empty() {
            return Err("trailing data in extension menu state".into());
        }
        Ok(menus)
    }
}

struct MenuStateReader<'a> {
    rest: &'a str,
}

impl<'a> MenuStateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let (line, rest) = self
            .rest
            .split_once('\n')
            .ok_or_else(|| "truncated extension menu state".to_string())?;
        self.rest = rest;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "invalid field length in extension menu state".to_string())?;
        if len > self.rest.len() {
            return Err("truncated extension menu state".into());
        }
        if !self.rest.is_char_boundary(len) {
            return Err("malformed extension menu state field".into());
        }
        let (value, rest) = self.rest.split_at(len);
        let rest = rest
            .strip_prefix('\n')
            .ok_or_else(|| "malformed extension menu state field".to_string())?;
        self.rest = rest;
        Ok(value.to_string())
    }
    fn opt_field(&mut self) -> Result<Option<String>, String> {
        match self.field()?.as_str() {
            "0" => Ok(None),
            "1" => Ok(Some(self.field()?)),
            _ => Err("invalid optional field in extension menu state".into()),
        }
    }
    fn flag(&mut self) -> Result<bool, String> {
        match self.field()?.as_str() {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => Err("invalid flag in extension menu state".into()),
        }
    }
    fn count(&mut self, cap: usize, what: &str) -> Result<usize, String> {
        let count: usize = self
            .field()?
            .parse()
            .map_err(|_| format!("invalid {what} count in menu state"))?;
        if count > cap {
            return Err(format!("{what} count past cap in menu state"));
        }
        Ok(count)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const EXT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const EXT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn create(id: &str, title: &str) -> MenuCreate {
        MenuCreate {
            id: Some(id.to_string()),
            title: Some(title.to_string()),
            ..MenuCreate::default()
        }
    }

    fn page_click() -> RightClick {
        RightClick {
            context: MenuContext::Page,
            page_url: Some("https://example.com/page".into()),
            tab_id: Some(7),
            frame_id: Some(0),
            ..RightClick::default()
        }
    }

    #[test]
    fn create_update_remove_tree_rules() {
        let mut menus = MenuRegistry::new();
        assert_eq!(
            menus.create(EXT_A, 3, &create("root", "Root")).unwrap(),
            "root"
        );
        let mut child = create("child", "Child");
        child.parent_id = Some("root".into());
        menus.create(EXT_A, 3, &child).unwrap();
        // Duplicate id, missing parent, missing title,
        // checked on normal, bad pattern, bad extension id.
        assert!(menus.create(EXT_A, 3, &create("root", "Again")).is_err());
        let mut orphan = create("orphan", "Orphan");
        orphan.parent_id = Some("nope".into());
        assert!(menus.create(EXT_A, 3, &orphan).is_err());
        assert!(menus
            .create(EXT_A, 3, &MenuCreate::default())
            .unwrap_err()
            .contains("title is required"));
        let mut checked = create("checked", "Checked");
        checked.checked = Some(true);
        assert!(menus.create(EXT_A, 3, &checked).is_err());
        let mut bad_pattern = create("bad", "Bad");
        bad_pattern.document_url_patterns = vec!["example.com".into()];
        assert!(menus.create(EXT_A, 3, &bad_pattern).is_err());
        assert!(menus.create("not-an-id", 3, &create("x", "X")).is_err());
        // Auto-id.
        let auto = menus
            .create(
                EXT_A,
                3,
                &MenuCreate {
                    title: Some("Auto".into()),
                    ..MenuCreate::default()
                },
            )
            .unwrap();
        assert!(auto.starts_with("crabby-menu-"));
        // Cycle via update, self-parent, depth cap.
        let mut cycle = MenuUpdate::default();
        cycle.parent_id = Some(Some("child".into()));
        assert!(menus
            .update(EXT_A, 3, "root", &cycle)
            .unwrap_err()
            .contains("cycle"));
        let mut self_parent = MenuUpdate::default();
        self_parent.parent_id = Some(Some("root".into()));
        assert!(menus.update(EXT_A, 3, "root", &self_parent).is_err());
        // Failed update mutates nothing.
        assert_eq!(menus.get(EXT_A, "root").unwrap().parent_id, None);
        // Depth: root(1) child(2), extend to the cap then refuse.
        let mut parent = "child".to_string();
        for depth in 3..=MAX_MENU_DEPTH {
            let id = format!("deep{depth}");
            let mut item = create(&id, "Deep");
            item.parent_id = Some(parent.clone());
            menus.create(EXT_A, 3, &item).unwrap();
            parent = id;
        }
        let mut too_deep = create("toodeep", "Too deep");
        too_deep.parent_id = Some(parent);
        assert!(menus.create(EXT_A, 3, &too_deep).is_err());
        // Remove subtree, removeAll.
        let removed = menus.remove(EXT_A, "root").unwrap();
        assert_eq!(removed, MAX_MENU_DEPTH);
        assert!(menus.remove(EXT_A, "root").is_err());
        assert_eq!(menus.remove_all(EXT_A), 1);
        assert_eq!(menus.item_count(EXT_A), 0);
    }

    #[test]
    fn mv2_onclick_vs_mv3_on_clicked() {
        let mut menus = MenuRegistry::new();
        let mut item = create("legacy", "Legacy");
        item.has_onclick = true;
        assert!(menus
            .create(EXT_A, 3, &item)
            .unwrap_err()
            .contains("onClicked"));
        menus.create(EXT_A, 2, &item).unwrap();
        let dispatch = menus.click(EXT_A, "legacy", &page_click()).unwrap();
        assert_eq!(dispatch.route, MenuClickRoute::OnclickHandler);
        menus.create(EXT_B, 3, &create("modern", "Modern")).unwrap();
        let dispatch = menus.click(EXT_B, "modern", &page_click()).unwrap();
        assert_eq!(dispatch.route, MenuClickRoute::OnClickedEvent);
        assert_eq!(dispatch.data.menu_item_id, "modern");
        assert_eq!(
            dispatch.data.page_url.as_deref(),
            Some("https://example.com/page")
        );
        assert_eq!(dispatch.tab_id, Some(7));
    }

    #[test]
    fn render_plan_filtering_grouping_and_substitution() {
        let mut menus = MenuRegistry::new();
        let mut selection = create("sel", "Search for %s (100%%)");
        selection.contexts = Some(vec![MenuContext::Selection]);
        menus.create(EXT_A, 3, &selection).unwrap();
        let mut hidden = create("hidden", "Hidden");
        hidden.visible = Some(false);
        menus.create(EXT_A, 3, &hidden).unwrap();
        let mut docs_only = create("docs", "Docs only");
        docs_only.document_url_patterns = vec!["https://*.example.com/docs/*".into()];
        menus.create(EXT_A, 3, &docs_only).unwrap();
        menus.create(EXT_B, 3, &create("one", "One")).unwrap();
        menus.create(EXT_B, 3, &create("two", "Two")).unwrap();
        let extensions = vec![
            (EXT_A.to_string(), "Alpha".to_string()),
            (EXT_B.to_string(), "Beta".to_string()),
        ];
        // Page click: Alpha contributes nothing (selection
        // item filtered, hidden, pattern miss), Beta groups.
        let plan = menus.render_plan(&extensions, &page_click());
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].title, "Beta");
        assert_eq!(plan[0].item_id, None);
        assert_eq!(plan[0].children.len(), 2);
        // Selection click on a docs page: Alpha has two
        // showing items and groups; %s substituted.
        let mut click = page_click();
        click.context = MenuContext::Selection;
        click.page_url = Some("https://www.example.com/docs/intro".into());
        click.selection_text = Some("crabby".into());
        // docs item is page-context only, so only sel shows
        // inline for Alpha; Beta items are page-context too.
        let plan = menus.render_plan(&extensions, &click);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].title, "Search for crabby (100%)");
        // Target pattern filtering on link context.
        let mut link_item = create("link", "Link tool");
        link_item.contexts = Some(vec![MenuContext::Link]);
        link_item.target_url_patterns = vec!["https://example.com/*".into()];
        menus.create(EXT_A, 3, &link_item).unwrap();
        let mut click = page_click();
        click.context = MenuContext::Link;
        click.link_url = Some("https://other.example/x".into());
        assert!(menus.render_plan(&extensions, &click).is_empty());
        click.link_url = Some("https://example.com/x".into());
        let plan = menus.render_plan(&extensions, &click);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].item_id.as_deref(), Some("link"));
        // `all` covers in-page contexts, never action/tab.
        let mut all = create("all", "Everywhere");
        all.contexts = Some(vec![MenuContext::All]);
        menus.create(EXT_B, 3, &all).unwrap();
        let mut click = page_click();
        click.context = MenuContext::Image;
        click.src_url = Some("https://example.com/i.png".into());
        click.media_type = Some("image".into());
        let plan = menus.render_plan(&extensions, &click);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].item_id.as_deref(), Some("all"));
        click.context = MenuContext::Action;
        assert!(menus.render_plan(&extensions, &click).is_empty());
    }

    #[test]
    fn separators_collapse_and_empty_parents_drop() {
        let mut menus = MenuRegistry::new();
        let separator = |id: &str| MenuCreate {
            id: Some(id.to_string()),
            item_type: MenuItemType::Separator,
            ..MenuCreate::default()
        };
        menus.create(EXT_A, 3, &separator("s1")).unwrap();
        menus.create(EXT_A, 3, &create("a", "A")).unwrap();
        menus.create(EXT_A, 3, &separator("s2")).unwrap();
        menus.create(EXT_A, 3, &separator("s3")).unwrap();
        menus.create(EXT_A, 3, &create("b", "B")).unwrap();
        menus.create(EXT_A, 3, &separator("s4")).unwrap();
        // Parent whose only child is selection-only.
        menus.create(EXT_A, 3, &create("parent", "Parent")).unwrap();
        let mut child = create("kid", "Kid");
        child.parent_id = Some("parent".into());
        child.contexts = Some(vec![MenuContext::Selection]);
        menus.create(EXT_A, 3, &child).unwrap();
        let extensions = vec![(EXT_A.to_string(), "Alpha".to_string())];
        let plan = menus.render_plan(&extensions, &page_click());
        assert_eq!(plan.len(), 1);
        let titles: Vec<&str> = plan[0]
            .children
            .iter()
            .map(|entry| entry.title.as_str())
            .collect();
        assert_eq!(titles, ["A", "", "B"]);
        assert!(menus.click(EXT_A, "s2", &page_click()).is_err());
    }

    #[test]
    fn checkbox_radio_click_semantics_and_on_click_data() {
        let mut menus = MenuRegistry::new();
        let mut checkbox = create("cb", "Toggle");
        checkbox.item_type = MenuItemType::Checkbox;
        menus.create(EXT_A, 3, &checkbox).unwrap();
        for (id, checked) in [("r1", true), ("r2", false), ("r3", true)] {
            let mut radio = create(id, id);
            radio.item_type = MenuItemType::Radio;
            radio.checked = Some(checked);
            menus.create(EXT_A, 3, &radio).unwrap();
        }
        // Creating checked r3 unchecked r1 (same parent group).
        assert!(!menus.get(EXT_A, "r1").unwrap().checked);
        assert!(menus.get(EXT_A, "r3").unwrap().checked);
        let dispatch = menus.click(EXT_A, "cb", &page_click()).unwrap();
        assert_eq!(dispatch.data.was_checked, Some(false));
        assert_eq!(dispatch.data.checked, Some(true));
        let dispatch = menus.click(EXT_A, "cb", &page_click()).unwrap();
        assert_eq!(dispatch.data.was_checked, Some(true));
        assert_eq!(dispatch.data.checked, Some(false));
        let mut click = page_click();
        click.context = MenuContext::Link;
        click.link_url = Some("https://example.com/target".into());
        click.selection_text = Some("x".repeat(MAX_SELECTION_TEXT_CHARS + 50));
        click.editable = true;
        // Radio items are page-context; link click refuses.
        assert!(menus.click(EXT_A, "r2", &click).is_err());
        let dispatch = menus.click(EXT_A, "r2", &page_click()).unwrap();
        assert_eq!(dispatch.unchecked_siblings, ["r3"]);
        assert!(menus.get(EXT_A, "r2").unwrap().checked);
        // Full OnClickData on a link item.
        let mut link_item = create("link", "Link");
        link_item.contexts = Some(vec![MenuContext::Link]);
        menus.create(EXT_A, 3, &link_item).unwrap();
        let dispatch = menus.click(EXT_A, "link", &click).unwrap();
        assert_eq!(
            dispatch.data.link_url.as_deref(),
            Some("https://example.com/target")
        );
        assert_eq!(
            dispatch
                .data
                .selection_text
                .as_ref()
                .unwrap()
                .chars()
                .count(),
            MAX_SELECTION_TEXT_CHARS
        );
        assert!(dispatch.data.editable);
        assert_eq!(dispatch.data.was_checked, None);
        // Disabled refuses.
        let mut disable = MenuUpdate::default();
        disable.enabled = Some(false);
        menus.update(EXT_A, 3, "link", &disable).unwrap();
        assert!(menus.click(EXT_A, "link", &click).is_err());
    }

    #[test]
    fn shortcut_parsing_rules() {
        let linux = ShortcutPlatform::Linux;
        let shortcut = parse_shortcut("Ctrl+Shift+K", linux).unwrap();
        assert_eq!(shortcut.display(), "Ctrl+Shift+K");
        assert_eq!(
            parse_shortcut("Shift+Alt+F5", linux).unwrap().display(),
            "Alt+Shift+F5"
        );
        assert_eq!(
            parse_shortcut("ctrl+shift+k", linux).is_err(),
            true,
            "Chrome spellings are case-sensitive"
        );
        assert!(parse_shortcut("K", linux).is_err());
        assert!(parse_shortcut("Shift+K", linux).is_err());
        assert!(parse_shortcut("Ctrl+Alt+K", linux).is_err());
        assert!(parse_shortcut("Ctrl+K+J", linux).is_err());
        assert!(parse_shortcut("Ctrl+", linux).is_err());
        assert!(parse_shortcut("Ctrl+Ctrl+K", linux).is_err());
        assert!(parse_shortcut("Command+K", linux).is_err());
        assert!(parse_shortcut("Ctrl+F13", linux).is_err());
        assert!(parse_shortcut("MediaPlayPause", linux).unwrap().is_media());
        assert!(parse_shortcut("Ctrl+MediaPlayPause", linux).is_err());
        let mac = ShortcutPlatform::Mac;
        assert_eq!(
            parse_shortcut("Command+Shift+P", mac).unwrap().display(),
            "Command+Shift+P"
        );
        assert_eq!(
            parse_shortcut("MacCtrl+K", mac).unwrap().display(),
            "Ctrl+K"
        );
        // Reserved browser shortcuts parse, refuse at assign.
        assert!(parse_shortcut("Ctrl+T", linux)
            .unwrap()
            .is_reserved_browser(linux));
        assert!(parse_shortcut("Ctrl+1", linux)
            .unwrap()
            .is_reserved_browser(linux));
        assert!(!parse_shortcut("Alt+T", linux)
            .unwrap()
            .is_reserved_browser(linux));
        assert!(parse_shortcut("Command+T", mac)
            .unwrap()
            .is_reserved_browser(mac));
    }

    fn command(name: &str, suggested: Option<&str>) -> ManifestCommand {
        ManifestCommand {
            name: name.to_string(),
            description: Some(format!("{name} description")),
            suggested_default: suggested.map(str::to_string),
            ..ManifestCommand::default()
        }
    }

    #[test]
    fn command_assignment_conflicts_cap_and_remap() {
        let mut commands = CommandRegistry::new(ShortcutPlatform::Linux);
        let diagnostics = commands
            .register_extension(
                EXT_A,
                &[
                    command("alpha", Some("Ctrl+Shift+A")),
                    command("beta", Some("Ctrl+T")), // reserved
                    command("gamma", Some("bogus")), // invalid
                    command("delta", Some("Ctrl+Shift+D")),
                    command("epsilon", Some("Ctrl+Shift+E")),
                    command("zeta", Some("Ctrl+Shift+Z")),
                    command("eta", Some("Ctrl+Shift+H")), // over cap
                ],
            )
            .unwrap();
        // beta (reserved) and gamma (invalid) refuse; the
        // four-suggested cap counts parseable suggestions
        // (alpha, beta, delta, epsilon), so zeta and eta
        // are both over it.
        assert_eq!(diagnostics.len(), 4, "{diagnostics:?}");
        let all = commands.get_all(EXT_A);
        assert_eq!(all[0].shortcut.as_deref(), Some("Ctrl+Shift+A"));
        assert_eq!(all[1].shortcut, None);
        assert_eq!(all[5].shortcut, None);
        assert_eq!(all[6].shortcut, None);
        // Cross-extension conflict: first registration wins.
        let diagnostics = commands
            .register_extension(EXT_B, &[command("theirs", Some("Ctrl+Shift+A"))])
            .unwrap();
        // Diagnostics cover every extension (reassignment is
        // global): EXT_A's four plus this conflict.
        assert_eq!(diagnostics.len(), 5, "{diagnostics:?}");
        assert!(diagnostics
            .iter()
            .any(|d| d.extension_id == EXT_B && d.reason.contains("already assigned")));
        assert_eq!(commands.get_all(EXT_B)[0].shortcut, None);
        // Remap refuses reserved and owned, accepts free,
        // explicit clear, and clear-remap restores suggested.
        assert!(commands.remap(EXT_B, "theirs", Some("Ctrl+W")).is_err());
        assert!(commands
            .remap(EXT_B, "theirs", Some("Ctrl+Shift+A"))
            .is_err());
        commands
            .remap(EXT_B, "theirs", Some("Alt+Shift+A"))
            .unwrap();
        assert_eq!(
            commands.get_all(EXT_B)[0].shortcut.as_deref(),
            Some("Alt+Shift+A")
        );
        commands.remap(EXT_B, "theirs", None).unwrap();
        assert_eq!(commands.get_all(EXT_B)[0].shortcut, None);
        commands.clear_remap(EXT_B, "theirs").unwrap();
        // Suggested still conflicts with EXT_A, stays unassigned.
        assert_eq!(commands.get_all(EXT_B)[0].shortcut, None);
        // Forgetting the winner frees the shortcut.
        commands.forget_extension(EXT_A);
        assert_eq!(
            commands.get_all(EXT_B)[0].shortcut.as_deref(),
            Some("Ctrl+Shift+A")
        );
    }

    #[test]
    fn command_dispatch_global_and_reserved_actions() {
        let mut commands = CommandRegistry::new(ShortcutPlatform::Linux);
        let mut global = command("global-cmd", Some("Ctrl+Shift+9"));
        global.global = true;
        let mut bad_global = command("bad-global", Some("Ctrl+Shift+G"));
        bad_global.global = true;
        let diagnostics = commands
            .register_extension(
                EXT_A,
                &[
                    command("_execute_action", Some("Ctrl+Shift+Y")),
                    command("plain", Some("Alt+P")),
                    global,
                    bad_global,
                ],
            )
            .unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].reason.contains("global shortcuts"));
        let action_key = parse_shortcut("Ctrl+Shift+Y", ShortcutPlatform::Linux).unwrap();
        let dispatch = commands.dispatch_key(&action_key, true, Some(3)).unwrap();
        assert_eq!(
            dispatch.route,
            CommandRoute::ExecuteAction { action: "action" }
        );
        assert_eq!(dispatch.tab_id, Some(3));
        let plain_key = parse_shortcut("Alt+P", ShortcutPlatform::Linux).unwrap();
        assert!(commands.dispatch_key(&plain_key, false, None).is_none());
        let dispatch = commands.dispatch_key(&plain_key, true, None).unwrap();
        assert_eq!(dispatch.route, CommandRoute::OnCommand);
        let global_key = parse_shortcut("Ctrl+Shift+9", ShortcutPlatform::Linux).unwrap();
        assert!(commands.dispatch_key(&global_key, false, None).is_some());
        let unknown = parse_shortcut("Alt+Q", ShortcutPlatform::Linux).unwrap();
        assert!(commands.dispatch_key(&unknown, true, None).is_none());
        let all = commands.get_all(EXT_A);
        assert!(all[0].reserved_action);
        assert!(all[2].global);
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let mut state = ExtensionMenus::new(ShortcutPlatform::Linux);
        let mut parent = create("parent", "Parent %s");
        parent.contexts = Some(vec![MenuContext::Selection, MenuContext::Link]);
        parent.document_url_patterns = vec!["https://*.example.com/*".into()];
        state.menus.create(EXT_A, 3, &parent).unwrap();
        let mut radio = create("radio", "Radio");
        radio.item_type = MenuItemType::Radio;
        radio.checked = Some(true);
        radio.parent_id = Some("parent".into());
        state.menus.create(EXT_A, 3, &radio).unwrap();
        let mut legacy = create("legacy", "Legacy");
        legacy.has_onclick = true;
        state.menus.create(EXT_B, 2, &legacy).unwrap();
        state
            .commands
            .register_extension(EXT_A, &[command("alpha", Some("Ctrl+Shift+A"))])
            .unwrap();
        state
            .commands
            .remap(EXT_A, "alpha", Some("Alt+Shift+A"))
            .unwrap();
        let saved = state.save_state();
        let loaded = ExtensionMenus::from_state(&saved).unwrap();
        assert_eq!(loaded.save_state(), saved);
        assert_eq!(
            loaded.commands.get_all(EXT_A)[0].shortcut.as_deref(),
            Some("Alt+Shift+A")
        );
        assert!(loaded.menus.get(EXT_B, "legacy").unwrap().has_onclick);
        // Tampering: truncation, trailing data, bad header,
        // oversized, and a field-length that splits a char.
        assert!(ExtensionMenus::from_state(&saved[..saved.len() - 3]).is_err());
        assert!(ExtensionMenus::from_state(&format!("{saved}junk")).is_err());
        assert!(ExtensionMenus::from_state("NOPE 1\n").is_err());
        assert!(ExtensionMenus::from_state(&"x".repeat(MAX_MENU_STATE_BYTES + 1)).is_err());
        let mut hostile = String::from("CRABBY-EXTENSION-MENUS 1\n1\né\n");
        hostile.push_str("0\n0\n0\n");
        assert!(ExtensionMenus::from_state(&hostile).is_err());
    }

    #[test]
    fn seeded_hostile_operations_never_panic_or_break_invariants() {
        // Deterministic xorshift drive over create/update/
        // remove/click/shortcut inputs; invariants checked
        // after every step.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut state = ExtensionMenus::new(ShortcutPlatform::Linux);
        state
            .commands
            .register_extension(
                EXT_A,
                &[
                    command("alpha", Some("Ctrl+Shift+A")),
                    command("beta", None),
                ],
            )
            .unwrap();
        let types = [
            MenuItemType::Normal,
            MenuItemType::Checkbox,
            MenuItemType::Radio,
            MenuItemType::Separator,
        ];
        let contexts = [
            MenuContext::Page,
            MenuContext::Selection,
            MenuContext::Link,
            MenuContext::All,
            MenuContext::Action,
        ];
        for step in 0..2_000u64 {
            let roll = next();
            let id = format!("item{}", roll % 24);
            match roll % 6 {
                0 => {
                    let mut item = create(&id, "Hostile %s title");
                    item.item_type = types[(roll >> 8) as usize % types.len()];
                    item.contexts = Some(vec![contexts[(roll >> 16) as usize % contexts.len()]]);
                    item.checked = Some(roll % 2 == 0);
                    item.parent_id = if roll % 3 == 0 {
                        Some(format!("item{}", (roll >> 24) % 24))
                    } else {
                        None
                    };
                    let _ = state.menus.create(EXT_A, 3, &item);
                }
                1 => {
                    let mut update = MenuUpdate::default();
                    update.checked = Some(roll % 2 == 0);
                    update.visible = Some(roll % 3 != 0);
                    update.parent_id = Some(if roll % 4 == 0 {
                        None
                    } else {
                        Some(format!("item{}", (roll >> 24) % 24))
                    });
                    let _ = state.menus.update(EXT_A, 3, &id, &update);
                }
                2 => {
                    let _ = state.menus.remove(EXT_A, &id);
                }
                3 => {
                    let mut click = page_click();
                    click.context = contexts[(roll >> 16) as usize % contexts.len()];
                    click.selection_text = Some("sel".repeat((roll % 40) as usize));
                    let _ = state.menus.click(EXT_A, &id, &click);
                }
                4 => {
                    let raw = format!(
                        "{}+{}+{}",
                        ["Ctrl", "Alt", "Shift", "Command", "Bogus"][(roll >> 8) as usize % 5],
                        ["Shift", "Alt", ""][(roll >> 16) as usize % 3],
                        ["A", "T", "F5", "MediaStop", "??"][(roll >> 24) as usize % 5]
                    );
                    let _ = parse_shortcut(&raw, ShortcutPlatform::Linux);
                    let _ = state.commands.remap(EXT_A, "beta", Some(&raw));
                }
                _ => {
                    let extensions = vec![(EXT_A.to_string(), "Alpha".to_string())];
                    let _ = state.menus.render_plan(&extensions, &page_click());
                }
            }
            // Invariants: caps, parent existence, depth,
            // radio exclusivity per parent group.
            let items = state.menus.items(EXT_A);
            assert!(items.len() <= MAX_MENU_ITEMS_PER_EXTENSION, "step {step}");
            let ids: BTreeSet<&str> = items.iter().map(|item| item.id.as_str()).collect();
            assert_eq!(ids.len(), items.len(), "step {step}");
            let mut checked_radios: BTreeMap<Option<&str>, usize> = BTreeMap::new();
            for item in items {
                if let Some(parent) = &item.parent_id {
                    assert!(ids.contains(parent.as_str()), "step {step}");
                }
                assert!(
                    MenuRegistry::depth_of(items, &item.id) <= MAX_MENU_DEPTH,
                    "step {step}"
                );
                if item.item_type == MenuItemType::Radio && item.checked {
                    *checked_radios.entry(item.parent_id.as_deref()).or_default() += 1;
                }
            }
            assert!(
                checked_radios.values().all(|count| *count <= 1),
                "step {step}"
            );
            if step % 500 == 499 {
                let saved = state.save_state();
                let loaded = ExtensionMenus::from_state(&saved).unwrap();
                assert_eq!(loaded.save_state(), saved, "step {step}");
            }
        }
    }
}
