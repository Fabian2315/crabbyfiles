//! System-tray registry model, designed around the freedesktop
//! StatusNotifierItem (SNI) / AppIndicator protocol - the same
//! design KDE, GNOME (via extension), XFCE and waybar hosts use:
//!
//! - A **watcher** owns `org.kde.StatusNotifierWatcher` on the
//!   session bus. Apps call `RegisterStatusNotifierItem(service)`
//!   and the watcher broadcasts `StatusNotifierItemRegistered`.
//! - The **host** (Crabby Shell's taskbar) calls
//!   `RegisterStatusNotifierHost`, reads `RegisteredStatusNotifierItems`,
//!   and renders one icon per item.
//! - Each **item** implements `org.kde.StatusNotifierItem`:
//!   properties Id, Title, Category, Status (Passive / Active /
//!   NeedsAttention), IconName or IconPixmap, ToolTip, Menu
//!   (a com.canonical.dbusmenu object path); methods Activate(x,y),
//!   SecondaryActivate(x,y), ContextMenu(x,y), Scroll(delta, dir).
//! - Legacy XEmbed tray icons are explicitly out of scope.
//!
//! This crate ships the registry model + overflow/attention
//! logic, the GUI, and the D-Bus watcher/host transport
//! (`tray_dbus`, over the platform crate's D-Bus client): in
//! live mode it owns the watcher name when free (serving
//! Register calls itself) or registers as a host with the
//! existing watcher, fetches item properties and dbusmenu
//! layouts, and sends Activate/ContextMenu/Scroll/menu clicks
//! for real. Demo mode uses the labelled demo registry and
//! never touches the bus.

pub const WATCHER_SERVICE: &str = "org.kde.StatusNotifierWatcher";
pub const WATCHER_PATH: &str = "/StatusNotifierWatcher";
pub const ITEM_INTERFACE: &str = "org.kde.StatusNotifierItem";
pub const MENU_INTERFACE: &str = "com.canonical.dbusmenu";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCategory {
    ApplicationStatus,
    Communications,
    SystemServices,
    Hardware,
}

impl TrayCategory {
    pub fn label(self) -> &'static str {
        match self {
            TrayCategory::ApplicationStatus => "Application",
            TrayCategory::Communications => "Communications",
            TrayCategory::SystemServices => "System",
            TrayCategory::Hardware => "Hardware",
        }
    }
    pub fn sni_value(self) -> &'static str {
        match self {
            TrayCategory::ApplicationStatus => "ApplicationStatus",
            TrayCategory::Communications => "Communications",
            TrayCategory::SystemServices => "SystemServices",
            TrayCategory::Hardware => "Hardware",
        }
    }
    /// Parse an SNI Category property. Unknown values from a
    /// misbehaving app are `None`, never a panic or a guess.
    pub fn from_sni_value(s: &str) -> Option<TrayCategory> {
        match s {
            "ApplicationStatus" => Some(TrayCategory::ApplicationStatus),
            "Communications" => Some(TrayCategory::Communications),
            "SystemServices" => Some(TrayCategory::SystemServices),
            "Hardware" => Some(TrayCategory::Hardware),
            _ => None,
        }
    }
    /// Stable display band: hardware/system indicators sit
    /// before chatty app icons inside the same status band.
    fn rank(self) -> u8 {
        match self {
            TrayCategory::Hardware => 0,
            TrayCategory::SystemServices => 1,
            TrayCategory::Communications => 2,
            TrayCategory::ApplicationStatus => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayStatus {
    Passive,
    Active,
    NeedsAttention,
}

impl TrayStatus {
    pub fn label(self) -> &'static str {
        match self {
            TrayStatus::Passive => "Passive",
            TrayStatus::Active => "Active",
            TrayStatus::NeedsAttention => "Needs attention",
        }
    }
    pub fn sni_value(self) -> &'static str {
        match self {
            TrayStatus::Passive => "Passive",
            TrayStatus::Active => "Active",
            TrayStatus::NeedsAttention => "NeedsAttention",
        }
    }
    pub fn from_sni_value(s: &str) -> Option<TrayStatus> {
        match s {
            "Passive" => Some(TrayStatus::Passive),
            "Active" => Some(TrayStatus::Active),
            "NeedsAttention" => Some(TrayStatus::NeedsAttention),
            _ => None,
        }
    }
    /// Sort weight: attention first, passive last.
    fn rank(self) -> u8 {
        match self {
            TrayStatus::NeedsAttention => 0,
            TrayStatus::Active => 1,
            TrayStatus::Passive => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TrayItem {
    /// Unique bus name of the owning app, e.g. ":1.42" or
    /// "org.example.App". Part of the SNI identity.
    pub service: String,
    /// Object path, usually "/StatusNotifierItem".
    pub path: String,
    pub app_id: String,
    pub title: String,
    pub category: TrayCategory,
    pub status: TrayStatus,
    /// Themed icon name (IconName); pixmap fallback is a
    /// transport concern, not modelled here.
    pub icon_name: String,
    pub tooltip: String,
    /// dbusmenu object path (SNI `Menu` property); empty when
    /// the item exposes no menu.
    pub menu_path: String,
    /// Flattened dbusmenu entries (submenu children indented
    /// in `label`), fetched by the transport.
    pub menu_entries: Vec<TrayMenuEntry>,
    /// Labels only, kept in sync with `menu_entries` for
    /// display/search consumers.
    pub menu_items: Vec<String>,
    /// User-pinned to the bar: pinned items are never pushed
    /// into overflow (same guarantee as NeedsAttention).
    pub pinned: bool,
    /// Registration order (stable tie-breaker).
    pub seq: u64,
}

/// One dbusmenu entry. `id` is the com.canonical.dbusmenu
/// item id sent back with the `clicked` event; separators and
/// disabled/invisible entries are kept (labelled) so the menu
/// shape stays honest, but only enabled visible non-separator
/// entries are clickable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayMenuEntry {
    pub id: i32,
    pub label: String,
    pub enabled: bool,
    pub visible: bool,
    pub separator: bool,
    pub depth: u8,
}

impl TrayMenuEntry {
    pub fn clickable(&self) -> bool {
        self.enabled && self.visible && !self.separator
    }
}

/// Caps applied to app-supplied strings at registration, so a
/// hostile or buggy SNI item cannot blow up the bar layout or
/// the overflow flyout with megabyte titles/menus.
pub const MAX_TITLE_CHARS: usize = 128;
pub const MAX_TOOLTIP_CHARS: usize = 256;
pub const MAX_MENU_ITEMS: usize = 32;
pub const MAX_MENU_ITEM_CHARS: usize = 128;
pub const MAX_ID_CHARS: usize = 256;
/// Registry cap: hostile SNI apps cannot grow the bar without bound.
pub const MAX_TRAY_ITEMS: usize = 256;

pub(crate) fn is_format_spoof(c: char) -> bool {
    // Canonical extended format set (parity with other Crabby parsers).
    c.is_control()
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

/// Strict D-Bus bus-name shape for a tray identity: a unique
/// name (`:N.N`) or a well-known name whose elements do not
/// start with a digit. Anything else (spaces, slashes, format
/// characters, a bare word) is not an addressable SNI service
/// and must not be stored as if it were one.
pub(crate) fn valid_tray_bus_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if let Some(unique) = name.strip_prefix(':') {
        let mut parts = unique.split('.');
        return matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), None)
                if !a.is_empty()
                    && !b.is_empty()
                    && (a.len() == 1 || !a.starts_with('0'))
                    && (b.len() == 1 || !b.starts_with('0'))
                    && a.bytes().all(|c| c.is_ascii_digit())
                    && b.bytes().all(|c| c.is_ascii_digit())
        );
    }
    name.contains('.')
        && name.split('.').all(|el| {
            !el.is_empty()
                && (el.as_bytes()[0].is_ascii_alphabetic() || el.as_bytes()[0] == b'_')
                && el
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        })
}

/// Strict D-Bus object-path shape for item/menu paths.
pub(crate) fn valid_tray_object_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|el| !el.is_empty() && el.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

/// An SNI `Id`: a stable app identifier, not display text.
/// Spaces/slashes/format characters would let one app present
/// another's identity (or a path) in identity surfaces.
fn valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_CHARS
        && !id.starts_with(['.', '-'])
        && !id.ends_with(['.', '-'])
        && !id.contains("..")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A themed icon name is a single name, never a path: a
/// path-like or spaced value is cleared to the generic glyph
/// rather than carried as a lookup key.
fn valid_icon_name(name: &str) -> bool {
    // Starts and ends alphanumeric (proof156): "+icon"/"icon."/
    // "icon-"/"icon+" are not themed names any writer emits.
    !name.is_empty()
        && name.len() <= MAX_ID_CHARS
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
        && !name.contains("..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
}
fn sanitize_text(raw: &str, max_chars: usize) -> String {
    // Bound scanned input too: a megabyte of control chars is
    // not scanned just to find the first printable one.
    raw.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !is_format_spoof(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}
fn validate_identity(raw: &str, what: &str) -> Result<String, String> {
    // Identity is rejected, never truncated/stripped into a
    // collision with another app's service/path.
    if raw.chars().take(MAX_ID_CHARS + 1).count() > MAX_ID_CHARS {
        return Err(format!("tray item {what} is too long"));
    }
    if raw != raw.trim() || raw.chars().any(is_format_spoof) {
        return Err(format!(
            "tray item {what} contains control/format characters"
        ));
    }
    Ok(raw.to_string())
}

impl TrayItem {
    pub fn key(&self) -> String {
        // Unit separator keeps ("ab", "/c") and ("a", "b/c")
        // distinct; bus names and object paths never contain it.
        format!("{}\u{1f}{}", self.service, self.path)
    }

    /// Identity fields must be present and bounded; display
    /// fields are sanitized in place. Returns a reason when the
    /// item cannot be registered at all.
    pub fn validate_and_sanitize(&mut self) -> Result<(), String> {
        self.service = validate_identity(&self.service, "service")?;
        self.path = validate_identity(&self.path, "path")?;
        if !valid_tray_bus_name(&self.service) {
            return Err(format!(
                "tray item service {:?} is not a D-Bus bus name",
                self.service
            ));
        }
        if !valid_tray_object_path(&self.path) {
            return Err(format!(
                "tray item path {:?} is not an object path",
                self.path
            ));
        }
        if !self.app_id.is_empty() && !valid_app_id(&self.app_id) {
            // A malformed Id is not an identity: drop it to the
            // service fallback below instead of refusing an
            // otherwise addressable item, and never store a
            // spoofable/path-like Id as fact.
            self.app_id.clear();
        }
        if self.app_id.is_empty() {
            // SNI Id is required by the spec; fall back to the
            // service so the item stays addressable and honest.
            self.app_id = self.service.clone();
        }
        if self.menu_path.is_empty() {
            // Clickable entries without a menu identity are
            // not a menu this item advertised; label-only
            // menu_items stay as display text.
            self.menu_entries.clear();
        }
        self.title = sanitize_text(&self.title, MAX_TITLE_CHARS);
        if self.title.is_empty() {
            self.title = self.app_id.clone();
        }
        self.icon_name = sanitize_text(&self.icon_name, MAX_ID_CHARS);
        if !valid_icon_name(&self.icon_name) {
            self.icon_name.clear();
        }
        self.tooltip = sanitize_text(&self.tooltip, MAX_TOOLTIP_CHARS);
        // Pinning is the user's act, never the app's:
        // registration cannot grant itself never-overflow.
        // (Re-registration restores the user's existing pin in
        // try_register after validation.)
        self.pinned = false;
        if self.menu_path.is_empty() {
            // Clickable entries without a menu path can never
            // be clicked through a valid menu; do not retain
            // them. (Label-only menu_items stay: display/search
            // data, not click targets.)
            self.menu_entries.clear();
        }
        if !self.menu_path.is_empty() {
            // A spoof-bearing menu path clears the menu like an
            // invalid-shaped one (proof156); refusing the whole
            // addressable item over its menu identity was the
            // inconsistent half of this rule.
            if validate_identity(&self.menu_path, "menu path").is_err()
                || !valid_tray_object_path(&self.menu_path)
            {
                // No usable menu, but the item itself is real:
                // clear the menu identity (and its entries, which
                // could otherwise be clicked through a path the
                // item never validly advertised).
                self.menu_path.clear();
                self.menu_entries.clear();
                self.menu_items.clear();
            }
        }
        // Duplicate menu ids make a click ambiguous (the same
        // id could be a benign label and a destructive one):
        // differing duplicates drop BOTH (proof175; first-wins
        // let one shadow the other), identical duplicates
        // collapse to one. Same rule in the dbusmenu parser, so
        // persisted or directly-constructed items cannot
        // reintroduce them.
        let had_menu_entries = !self.menu_entries.is_empty();
        let mut kept: Vec<TrayMenuEntry> = Vec::new();
        let mut poisoned_ids: Vec<i32> = Vec::new();
        for e in self.menu_entries.iter().take(MAX_MENU_ITEMS * 4) {
            let entry = TrayMenuEntry {
                id: e.id,
                label: sanitize_text(&e.label, MAX_MENU_ITEM_CHARS),
                enabled: e.enabled,
                visible: e.visible,
                separator: e.separator,
                depth: e.depth.min(8),
            };
            if !entry.separator && entry.label.is_empty() {
                continue;
            }
            if poisoned_ids.contains(&entry.id) {
                continue;
            }
            match kept.iter().position(|k| k.id == entry.id) {
                Some(i) if kept[i] == entry => {}
                Some(i) => {
                    kept.remove(i);
                    poisoned_ids.push(entry.id);
                }
                None => kept.push(entry),
            }
        }
        kept.truncate(MAX_MENU_ITEMS);
        self.menu_entries = kept;
        if had_menu_entries {
            self.menu_items = self
                .menu_entries
                .iter()
                .filter(|e| e.visible && !e.separator)
                .map(|e| e.label.clone())
                .collect();
        }
        self.menu_items = self
            .menu_items
            .iter()
            .take(MAX_MENU_ITEMS * 4)
            .map(|m| sanitize_text(m, MAX_MENU_ITEM_CHARS))
            .filter(|m| !m.is_empty())
            .take(MAX_MENU_ITEMS)
            .collect();
        Ok(())
    }

    /// Case-insensitive substring match over title, app id and
    /// tooltip, for overflow-flyout search. Empty query matches
    /// everything.
    pub fn matches_query(&self, query: &str) -> bool {
        let q: String = query
            .trim()
            .chars()
            .filter(|c| !is_format_spoof(*c))
            .take(128)
            .collect::<String>()
            .to_lowercase();
        if q.is_empty() {
            return true;
        }
        let contains = |field: &str| {
            field
                .chars()
                .take(512)
                .collect::<String>()
                .to_lowercase()
                .contains(&q)
        };
        contains(&self.title) || contains(&self.app_id) || contains(&self.tooltip)
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrayRegistry {
    items: Vec<TrayItem>,
    next_seq: u64,
}

impl TrayRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or re-register: same service+path replaces the
    /// old entry, matching watcher behaviour when an app
    /// restarts). Returns true if this replaced an existing item.
    pub fn register(&mut self, item: TrayItem) -> bool {
        // Legacy infallible path: invalid items are dropped
        // (reported as "not a replacement") rather than stored.
        self.try_register(item).unwrap_or(false)
    }

    /// Register with validation/sanitization of app-supplied
    /// fields. Re-registration preserves the user's pin and the
    /// original registration order: an app restarting must not
    /// unpin itself or jump the queue.
    pub fn try_register(&mut self, mut item: TrayItem) -> Result<bool, String> {
        item.validate_and_sanitize()?;
        let key = item.key();
        if let Some(slot) = self
            .items
            .iter_mut()
            .find(|i| i.service == item.service && i.path == item.path)
        {
            item.seq = slot.seq;
            item.pinned = slot.pinned;
            *slot = item;
            return Ok(true);
        }
        let _ = key;
        if self.items.len() >= MAX_TRAY_ITEMS {
            return Err(format!("tray registry is full ({MAX_TRAY_ITEMS} items)"));
        }
        if self.next_seq == u64::MAX {
            // Renumber in registration order instead of wrapping
            // into collisions after 2^64 registrations.
            let mut order: Vec<usize> = (0..self.items.len()).collect();
            order.sort_by_key(|&i| self.items[i].seq);
            for (new_seq, idx) in order.into_iter().enumerate() {
                self.items[idx].seq = new_seq as u64;
            }
            self.next_seq = self.items.len() as u64;
        }
        item.seq = self.next_seq;
        self.next_seq += 1;
        self.items.push(item);
        Ok(false)
    }

    pub fn unregister(&mut self, service: &str, path: &str) -> bool {
        let before = self.items.len();
        self.items
            .retain(|i| !(i.service == service && i.path == path));
        self.items.len() != before
    }

    /// A bus name vanishing unregisters everything it owned.
    pub fn owner_vanished(&mut self, service: &str) -> usize {
        let before = self.items.len();
        self.items.retain(|i| i.service != service);
        before - self.items.len()
    }

    pub fn set_status(&mut self, service: &str, path: &str, status: TrayStatus) -> bool {
        match self
            .items
            .iter_mut()
            .find(|i| i.service == service && i.path == path)
        {
            Some(i) => {
                i.status = status;
                true
            }
            None => false,
        }
    }

    pub fn get(&self, service: &str, path: &str) -> Option<&TrayItem> {
        self.items
            .iter()
            .find(|i| i.service == service && i.path == path)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn attention_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.status == TrayStatus::NeedsAttention)
            .count()
    }

    pub fn pinned_count(&self) -> usize {
        self.items.iter().filter(|i| i.pinned).count()
    }

    pub fn set_pinned(&mut self, service: &str, path: &str, pinned: bool) -> bool {
        match self
            .items
            .iter_mut()
            .find(|i| i.service == service && i.path == path)
        {
            Some(i) => {
                i.pinned = pinned;
                true
            }
            None => false,
        }
    }

    /// Update display fields in place (SNI NewTitle/NewToolTip/
    /// NewIcon signals), sanitized like registration. Identity,
    /// status, pin and order are untouched.
    pub fn update_display(
        &mut self,
        service: &str,
        path: &str,
        title: Option<&str>,
        tooltip: Option<&str>,
        icon_name: Option<&str>,
    ) -> bool {
        match self
            .items
            .iter_mut()
            .find(|i| i.service == service && i.path == path)
        {
            Some(i) => {
                if let Some(t) = title {
                    let t = sanitize_text(t, MAX_TITLE_CHARS);
                    if !t.is_empty() {
                        i.title = t;
                    }
                }
                if let Some(t) = tooltip {
                    i.tooltip = sanitize_text(t, MAX_TOOLTIP_CHARS);
                }
                if let Some(n) = icon_name {
                    // Same validation as registration: a
                    // path-like icon name must not be stored
                    // (or spoof a themed glyph by substring).
                    let n = sanitize_text(n, MAX_ID_CHARS);
                    i.icon_name = if valid_icon_name(&n) {
                        n
                    } else {
                        String::new()
                    };
                }
                true
            }
            None => false,
        }
    }

    pub fn by_category(&self, category: TrayCategory) -> Vec<&TrayItem> {
        self.ordered()
            .into_iter()
            .filter(|i| i.category == category)
            .collect()
    }

    pub fn attention_items(&self) -> Vec<&TrayItem> {
        self.ordered()
            .into_iter()
            .filter(|i| i.status == TrayStatus::NeedsAttention)
            .collect()
    }

    /// Overflow-flyout search, in display order.
    pub fn search(&self, query: &str) -> Vec<&TrayItem> {
        self.ordered()
            .into_iter()
            .filter(|i| i.matches_query(query))
            .collect()
    }

    /// (passive, active, needs-attention) counts for summaries.
    pub fn status_counts(&self) -> (usize, usize, usize) {
        let mut counts = (0, 0, 0);
        for i in &self.items {
            match i.status {
                TrayStatus::Passive => counts.0 += 1,
                TrayStatus::Active => counts.1 += 1,
                TrayStatus::NeedsAttention => counts.2 += 1,
            }
        }
        counts
    }

    /// Display order: NeedsAttention first, then pinned, then
    /// Active, then Passive; category band, then registration
    /// order inside each band.
    pub fn ordered(&self) -> Vec<&TrayItem> {
        let mut v: Vec<&TrayItem> = self.items.iter().collect();
        // Attention and pinned items form a strict prefix, which
        // is what makes split_visible's guarantee exact.
        v.sort_by_key(|i| {
            (
                i.status != TrayStatus::NeedsAttention,
                !i.pinned,
                i.status.rank(),
                i.category.rank(),
                i.seq,
            )
        });
        v
    }

    /// Split into icons shown on the bar vs the overflow flyout.
    /// Attention and pinned items are never hidden in overflow:
    /// if they alone exceed capacity, capacity grows to fit
    /// them (they sort first, so a plain prefix split is exact).
    pub fn split_visible(&self, capacity: usize) -> (Vec<&TrayItem>, Vec<&TrayItem>) {
        let ordered = self.ordered();
        let must_show = ordered
            .iter()
            .filter(|i| i.pinned || i.status == TrayStatus::NeedsAttention)
            .count();
        let cap = capacity.max(must_show).min(ordered.len());
        (ordered[..cap].to_vec(), ordered[cap..].to_vec())
    }
}

/// Demo registry, labelled as demo wherever it is shown. Real
/// items arrive from the SNI watcher at integration time.
pub fn demo_registry() -> TrayRegistry {
    let mut r = TrayRegistry::new();
    let mk = |service: &str,
              app: &str,
              title: &str,
              cat,
              status,
              icon: &str,
              tip: &str,
              menu: &[&str]| TrayItem {
        service: service.into(),
        path: "/StatusNotifierItem".into(),
        app_id: app.into(),
        title: title.into(),
        category: cat,
        status,
        icon_name: icon.into(),
        tooltip: tip.into(),
        menu_path: "/MenuBar".into(),
        menu_entries: menu
            .iter()
            .enumerate()
            .map(|(i, s)| TrayMenuEntry {
                id: i as i32 + 1,
                label: s.to_string(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            })
            .collect(),
        menu_items: menu.iter().map(|s| s.to_string()).collect(),
        pinned: false,
        seq: 0,
    };
    r.register(mk(
        ":1.101",
        "crabbyfiles",
        "CrabbyFiles",
        TrayCategory::ApplicationStatus,
        TrayStatus::Active,
        "crabbyfiles",
        "CrabbyFiles - 2 transfers done",
        &["Open CrabbyFiles", "Pause transfers", "Quit"],
    ));
    r.register(mk(
        ":1.102",
        "network",
        "Network",
        TrayCategory::Hardware,
        TrayStatus::Active,
        "network-wireless",
        "Wi-Fi: CrabbyNet, 78%",
        &["Disconnect", "Network settings"],
    ));
    r.register(mk(
        ":1.103",
        "bluetooth",
        "Bluetooth",
        TrayCategory::Hardware,
        TrayStatus::Passive,
        "bluetooth",
        "Bluetooth on, no devices",
        &["Turn off Bluetooth", "Bluetooth settings"],
    ));
    r.register(mk(
        ":1.104",
        "mail",
        "Crabby Mail",
        TrayCategory::Communications,
        TrayStatus::NeedsAttention,
        "mail-unread",
        "3 unread messages",
        &["Open inbox", "Mark all read"],
    ));
    r.register(mk(
        ":1.105",
        "updates",
        "Software updates",
        TrayCategory::SystemServices,
        TrayStatus::NeedsAttention,
        "software-update-available",
        "5 updates available",
        &["Review updates", "Remind me tomorrow"],
    ));
    r.register(mk(
        ":1.106",
        "chat",
        "Chat",
        TrayCategory::Communications,
        TrayStatus::Passive,
        "chat",
        "Chat - away",
        &["Open chat", "Set status"],
    ));
    // Network is pinned in the demo so the pin guarantee is
    // visible in the preview bar (labelled demo, like the rest).
    r.set_pinned(":1.102", "/StatusNotifierItem", true);
    r.register(mk(
        ":1.107",
        "backup",
        "Crabby Backup",
        TrayCategory::SystemServices,
        TrayStatus::Passive,
        "backup",
        "Last backup 2 h ago",
        &["Back up now", "Backup settings"],
    ));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(service: &str, status: TrayStatus) -> TrayItem {
        TrayItem {
            service: service.into(),
            path: "/StatusNotifierItem".into(),
            app_id: service.into(),
            title: service.into(),
            category: TrayCategory::ApplicationStatus,
            status,
            icon_name: "app".into(),
            tooltip: String::new(),
            menu_path: String::new(),
            menu_entries: vec![],
            menu_items: vec![],
            pinned: false,
            seq: 0,
        }
    }

    #[test]
    fn register_dedupes_and_unregisters() {
        let mut r = TrayRegistry::new();
        assert!(!r.register(item(":1.1", TrayStatus::Active)));
        assert!(r.register(item(":1.1", TrayStatus::Passive))); // replaced
        assert_eq!(r.len(), 1);
        assert_eq!(
            r.get(":1.1", "/StatusNotifierItem").unwrap().status,
            TrayStatus::Passive
        );
        assert!(r.unregister(":1.1", "/StatusNotifierItem"));
        assert!(r.is_empty());
        assert!(!r.unregister(":1.1", "/StatusNotifierItem"));
    }

    #[test]
    fn owner_vanished_removes_all_its_items() {
        let mut r = TrayRegistry::new();
        r.register(item(":1.1", TrayStatus::Active));
        let mut second = item(":1.1", TrayStatus::Active);
        second.path = "/StatusNotifierItem2".into();
        r.register(second);
        r.register(item(":1.2", TrayStatus::Active));
        assert_eq!(r.owner_vanished(":1.1"), 2);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn ordering_and_overflow_keep_attention_visible() {
        let r = demo_registry();
        assert_eq!(r.attention_count(), 2);
        let ordered = r.ordered();
        assert_eq!(ordered[0].status, TrayStatus::NeedsAttention);
        assert_eq!(ordered[1].status, TrayStatus::NeedsAttention);
        // Capacity 1 still shows both attention items plus the
        // pinned demo Network item.
        assert_eq!(r.pinned_count(), 1);
        let (visible, overflow) = r.split_visible(1);
        assert_eq!(visible.len(), 3);
        assert_eq!(overflow.len(), r.len() - 3);
        assert!(visible.iter().any(|i| i.pinned));
        let (visible, overflow) = r.split_visible(4);
        assert_eq!(visible.len(), 4);
        assert_eq!(overflow.len(), 3);
        assert!(overflow
            .iter()
            .all(|i| i.status != TrayStatus::NeedsAttention));
    }

    #[test]
    fn set_status() {
        let mut r = demo_registry();
        assert!(r.set_status(":1.106", "/StatusNotifierItem", TrayStatus::NeedsAttention));
        assert_eq!(r.attention_count(), 3);
        assert!(!r.set_status(":9.9", "/StatusNotifierItem", TrayStatus::Active));
    }
    #[test]
    fn pinned_items_never_overflow_and_survive_reregister() {
        let mut r = TrayRegistry::new();
        r.register(item(":1.1", TrayStatus::Active));
        r.register(item(":1.2", TrayStatus::Passive));
        r.register(item(":1.3", TrayStatus::Passive));
        assert!(r.set_pinned(":1.3", "/StatusNotifierItem", true));
        // Capacity 1 grows to fit the pinned passive item, and
        // the pinned item sorts ahead of unpinned actives.
        let (visible, overflow) = r.split_visible(1);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].service, ":1.3");
        assert_eq!(overflow.len(), 2);
        assert!(overflow.iter().all(|i| !i.pinned));
        // App restart (re-register) must not unpin or reorder.
        let seq_before = r.get(":1.3", "/StatusNotifierItem").unwrap().seq;
        assert!(r.register(item(":1.3", TrayStatus::Active)));
        let after = r.get(":1.3", "/StatusNotifierItem").unwrap();
        assert!(after.pinned);
        assert_eq!(after.seq, seq_before);
        assert!(!r.set_pinned(":9.9", "/StatusNotifierItem", true));
        assert_eq!(r.pinned_count(), 1);
        // Capacity 0 still shows attention + pinned only.
        r.set_status(":1.1", "/StatusNotifierItem", TrayStatus::NeedsAttention);
        let (visible, _) = r.split_visible(0);
        assert_eq!(visible.len(), 2);
    }

    #[test]
    fn hostile_items_are_sanitized_or_refused() {
        let mut r = TrayRegistry::new();
        let mut bad = item("", TrayStatus::Active);
        assert!(r.try_register(bad.clone()).is_err());
        bad.service = ":1.9".into();
        bad.path = "not-a-path".into();
        assert!(r.try_register(bad).is_err());
        assert!(r.is_empty(), "refused items are not stored");

        let mut noisy = item(":1.10", TrayStatus::Active);
        noisy.title = format!("Evil\u{7}\u{1b}[31m{}", "x".repeat(500));
        noisy.tooltip = "y".repeat(1000);
        noisy.menu_items = (0..100).map(|i| format!("item {i}")).collect();
        noisy.app_id = String::new();
        assert_eq!(r.try_register(noisy), Ok(false));
        let stored = r.get(":1.10", "/StatusNotifierItem").unwrap();
        assert!(stored.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(!stored.title.chars().any(|c| c.is_control()));
        assert!(stored.tooltip.chars().count() <= MAX_TOOLTIP_CHARS);
        assert_eq!(stored.menu_items.len(), MAX_MENU_ITEMS);
        assert_eq!(stored.app_id, ":1.10", "app_id falls back to service");

        // Empty title falls back to app_id; display updates sanitize.
        let mut blank = item(":1.11", TrayStatus::Passive);
        blank.title = "   ".into();
        r.register(blank);
        assert_eq!(
            r.get(":1.11", "/StatusNotifierItem").unwrap().title,
            ":1.11"
        );
        assert!(r.update_display(
            ":1.11",
            "/StatusNotifierItem",
            Some("Mail\u{0}"),
            None,
            None
        ));
        assert_eq!(r.get(":1.11", "/StatusNotifierItem").unwrap().title, "Mail");
        assert!(!r.update_display(":9.9", "/StatusNotifierItem", Some("x"), None, None));
    }

    #[test]
    fn sni_value_parsing_search_and_counts() {
        assert_eq!(
            TrayCategory::from_sni_value("Hardware"),
            Some(TrayCategory::Hardware)
        );
        assert_eq!(TrayCategory::from_sni_value("hardware"), None);
        assert_eq!(TrayCategory::from_sni_value(""), None);
        assert_eq!(
            TrayStatus::from_sni_value("NeedsAttention"),
            Some(TrayStatus::NeedsAttention)
        );
        assert_eq!(TrayStatus::from_sni_value("Urgent"), None);

        let r = demo_registry();
        assert_eq!(r.status_counts(), (3, 2, 2));
        assert_eq!(r.attention_items().len(), 2);
        assert_eq!(r.by_category(TrayCategory::Hardware).len(), 2);
        let hits = r.search("MAIL");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].app_id, "mail");
        assert_eq!(r.search("").len(), r.len());
        assert!(r.search("no-such-app").is_empty());
        assert_eq!(r.search("unread").len(), 1, "tooltip is searched");
    }

    #[test]
    fn depth_registry_and_sanitize_are_bounded() {
        let mut r = TrayRegistry::new();
        for i in 0..400 {
            let _ = r.try_register(item(&format!(":1.{i}"), TrayStatus::Active));
        }
        assert!(r.len() <= 256, "registry grew to {}", r.len());
        // Re-registering an existing item still works at the cap.
        assert_eq!(r.try_register(item(":1.0", TrayStatus::Passive)), Ok(true));
        let mut noisy = item(":1.999", TrayStatus::Active);
        noisy.title = format!("{}Mail", "\u{7}".repeat(100_000));
        noisy.menu_items = (0..100_000).map(|_| "\u{7}".to_string()).collect();
        let mut r2 = TrayRegistry::new();
        r2.try_register(noisy).unwrap();
        let stored = r2.get(":1.999", "/StatusNotifierItem").unwrap();
        assert_eq!(
            stored.title, ":1.999",
            "bounded scan falls back, never stores controls"
        );
        assert!(stored.menu_items.is_empty());
        assert!(!stored.matches_query(&"x".repeat(100_000)));
    }

    #[test]
    fn key_distinguishes_service_path_boundaries() {
        let mut a = item("ab", TrayStatus::Active);
        a.path = "/c".into();
        let mut b = item("a", TrayStatus::Active);
        b.path = "b/c".into();
        assert_ne!(a.key(), b.key());
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;

    fn base(service: &str) -> TrayItem {
        TrayItem {
            service: service.into(),
            path: "/StatusNotifierItem".into(),
            app_id: "mail".into(),
            title: "Mail".into(),
            category: TrayCategory::Communications,
            status: TrayStatus::Active,
            icon_name: "mail-unread".into(),
            tooltip: String::new(),
            menu_path: "/MenuBar".into(),
            menu_entries: vec![],
            menu_items: vec![],
            pinned: false,
            seq: 0,
        }
    }

    #[test]
    fn strict_identity_shapes_refused_or_cleared() {
        let mut r = TrayRegistry::new();
        for service in [
            "ab",
            "evil name",
            "org..App",
            "9org.example",
            "org.example/App",
        ] {
            assert!(
                r.try_register(base(service)).is_err(),
                "service {service:?} must be refused"
            );
        }
        for path in [
            "/",
            "/bad path",
            "//StatusNotifierItem",
            "/StatusNotifierItem/",
            "/a/../b",
        ] {
            let mut item = base(":1.42");
            item.path = path.into();
            assert!(r.try_register(item).is_err(), "path {path:?} refused");
        }
        assert!(r.is_empty());
        // Spoof-shaped Id / path-like icon / malformed menu are
        // cleared to fallbacks, not stored as identity.
        let mut item = base("org.example.Mail");
        item.app_id = "org.example.Other App".into();
        item.icon_name = "../../etc/passwd".into();
        item.menu_path = "/bad menu".into();
        item.menu_entries = vec![TrayMenuEntry {
            id: 1,
            label: "Open".into(),
            enabled: true,
            visible: true,
            separator: false,
            depth: 0,
        }];
        r.try_register(item).unwrap();
        let stored = r.get("org.example.Mail", "/StatusNotifierItem").unwrap();
        assert_eq!(stored.app_id, "org.example.Mail");
        assert_eq!(stored.icon_name, "");
        assert_eq!(stored.menu_path, "");
        assert!(
            stored.menu_entries.is_empty(),
            "entries die with menu identity"
        );
    }

    #[test]
    fn invisible_format_payload_stripped_from_display() {
        let mut r = TrayRegistry::new();
        let mut item = base(":1.7");
        item.title = "Ma\u{200b}il\u{2060}\u{fe0f}\u{e0041}\u{00ad}".into();
        item.tooltip = "3\u{200d} unread".into();
        r.try_register(item).unwrap();
        let stored = r.get(":1.7", "/StatusNotifierItem").unwrap();
        assert_eq!(stored.title, "Mail");
        assert_eq!(stored.tooltip, "3 unread");
        assert!(stored.matches_query("ma\u{200b}il"));
    }

    #[test]
    fn duplicate_menu_ids_differing_drop_both_at_registration() {
        let mut r = TrayRegistry::new();
        let mut item = base(":1.8");
        item.menu_entries = vec![
            TrayMenuEntry {
                id: 5,
                label: "Open".into(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            },
            TrayMenuEntry {
                id: 5,
                label: "Delete everything".into(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            },
        ];
        r.try_register(item).unwrap();
        let stored = r.get(":1.8", "/StatusNotifierItem").unwrap();
        assert!(
            stored.menu_entries.is_empty(),
            "differing duplicates poison (proof175)"
        );
        assert!(stored.menu_items.is_empty());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    fn base(service: &str) -> TrayItem {
        TrayItem {
            service: service.into(),
            path: "/StatusNotifierItem".into(),
            app_id: "mail".into(),
            title: "Mail".into(),
            category: TrayCategory::Communications,
            status: TrayStatus::Active,
            icon_name: "mail".into(),
            tooltip: String::new(),
            menu_path: String::new(),
            menu_entries: vec![],
            menu_items: vec![],
            pinned: false,
            seq: 0,
        }
    }
    #[test]
    fn proof82_canonical_identity_and_display_coherence() {
        // Unique-name parity with tray_dbus: leading zeros are a
        // second spelling of an identity the bus never assigns.
        let mut r = TrayRegistry::new();
        assert!(r.try_register(base(":01.42")).is_err());
        assert!(r.try_register(base(":1.042")).is_err());
        // SNI enum properties are exact; padded attention is not attention.
        assert_eq!(TrayStatus::from_sni_value(" NeedsAttention "), None);
        assert_eq!(TrayCategory::from_sni_value(" Hardware"), None);
        // Menu entries with no menu identity die, like a bad menu path.
        let mut it = base(":1.42");
        it.menu_entries = vec![TrayMenuEntry {
            id: 1,
            label: "Open".into(),
            enabled: true,
            visible: true,
            separator: false,
            depth: 0,
        }];
        it.menu_items = vec!["Open".into()];
        r.try_register(it).unwrap();
        let stored = r.get(":1.42", "/StatusNotifierItem").unwrap();
        assert!(stored.menu_entries.is_empty());
        assert_eq!(stored.menu_items, vec!["Open".to_string()]);
        // Display updates get registration's icon validation.
        assert!(r.update_display(
            ":1.42",
            "/StatusNotifierItem",
            None,
            None,
            Some("../../etc/passwd")
        ));
        assert_eq!(r.get(":1.42", "/StatusNotifierItem").unwrap().icon_name, "");
    }

    #[test]
    fn proof101_tray_canonical_extended_format_set() {
        for c in [
            '\u{180b}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{206a}',
            '\u{206f}',
            '\u{2800}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
        ] {
            assert!(is_format_spoof(c), "U+{:04X}", c as u32);
        }
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_spoof('a')));
    }
}

#[cfg(test)]
mod proof156_tests {
    use super::*;

    #[test]
    fn proof156_icon_name_shape_and_menu_path_clearing() {
        for bad in ["+icon", "icon.", "icon-", "icon+", ".icon", "-icon"] {
            assert!(!valid_icon_name(bad), "{bad:?} accepted as icon name");
        }
        assert!(valid_icon_name("audio-volume-high"));
        assert!(valid_icon_name("org.example.App"));
        // A spoof-bearing menu path clears the menu like an
        // invalid-shaped one; it must not refuse the whole
        // otherwise-addressable item (or keep clickable entries).
        let mut item = TrayItem {
            service: "org.example.App".into(),
            path: "/StatusNotifierItem".into(),
            menu_path: "/Menu\u{202e}evil".into(),
            menu_entries: vec![TrayMenuEntry {
                id: 1,
                label: "Open".into(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            }],
            app_id: String::new(),
            title: String::new(),
            category: TrayCategory::ApplicationStatus,
            status: TrayStatus::Active,
            icon_name: String::new(),
            tooltip: String::new(),
            menu_items: Vec::new(),
            pinned: false,
            seq: 0,
        };
        item.validate_and_sanitize()
            .expect("item survives bad menu path");
        assert!(item.menu_path.is_empty());
        assert!(item.menu_entries.is_empty());
    }
}

#[cfg(test)]
mod proof175_tests {
    use super::*;
    fn item(entries: Vec<TrayMenuEntry>) -> TrayItem {
        TrayItem {
            service: ":1.75".into(),
            path: "/StatusNotifierItem".into(),
            app_id: "mail".into(),
            title: "Mail".into(),
            category: TrayCategory::Communications,
            status: TrayStatus::Active,
            icon_name: "mail".into(),
            tooltip: String::new(),
            menu_path: "/MenuBar".into(),
            menu_entries: entries,
            menu_items: vec![],
            pinned: false,
            seq: 0,
        }
    }
    fn entry(id: i32, label: &str) -> TrayMenuEntry {
        TrayMenuEntry {
            id,
            label: label.into(),
            enabled: true,
            visible: true,
            separator: false,
            depth: 0,
        }
    }
    #[test]
    fn proof175_differing_duplicate_menu_id_drops_both() {
        // First-wins let a benign "Open" shadow a destructive
        // same-id entry (or vice versa): the click target is
        // ambiguous, so neither differing duplicate is clickable.
        let mut r = TrayRegistry::new();
        r.try_register(item(vec![
            entry(5, "Open"),
            entry(5, "Delete everything"),
            entry(6, "Quit"),
        ]))
        .unwrap();
        let stored = r.get(":1.75", "/StatusNotifierItem").unwrap();
        assert_eq!(stored.menu_entries.len(), 1);
        assert_eq!(stored.menu_entries[0].label, "Quit");
        assert_eq!(stored.menu_items, vec!["Quit".to_string()]);
        // Identical duplicates collapse to one, as before.
        let mut r = TrayRegistry::new();
        r.try_register(item(vec![entry(5, "Open"), entry(5, "Open")]))
            .unwrap();
        let stored = r.get(":1.75", "/StatusNotifierItem").unwrap();
        assert_eq!(stored.menu_entries.len(), 1);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn item() -> TrayItem {
        TrayItem {
            service: ":1.9".into(),
            path: "/StatusNotifierItem".into(),
            app_id: "app".into(),
            title: "App".into(),
            category: TrayCategory::ApplicationStatus,
            status: TrayStatus::Active,
            icon_name: "app".into(),
            tooltip: String::new(),
            menu_path: String::new(),
            menu_entries: vec![TrayMenuEntry {
                id: 1,
                label: "Open".into(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            }],
            menu_items: vec!["Open".into()],
            pinned: true,
            seq: 0,
        }
    }
    #[test]
    fn proof7_app_cannot_self_pin_or_advertise_menuless_entries() {
        let mut r = TrayRegistry::new();
        r.register(item());
        let got = r.get(":1.9", "/StatusNotifierItem").unwrap();
        assert!(!got.pinned, "app granted itself the never-overflow pin");
        assert!(
            got.menu_entries.is_empty(),
            "clickable entries without a menu path"
        );
    }
    #[test]
    fn proof7_update_display_validates_icon_name() {
        let mut r = TrayRegistry::new();
        let mut it = item();
        it.pinned = false;
        it.menu_entries.clear();
        it.menu_items.clear();
        r.register(it);
        assert!(r.update_display(
            ":1.9",
            "/StatusNotifierItem",
            None,
            None,
            Some("../../network")
        ));
        let got = r.get(":1.9", "/StatusNotifierItem").unwrap();
        assert_eq!(
            got.icon_name, "",
            "path-like icon stored via update_display"
        );
    }
}
