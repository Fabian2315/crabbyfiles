//! StatusNotifierItem watcher/host transport over the session
//! bus (platform D-Bus client, pure Rust, no new dependencies).
//!
//! Two roles, decided at connect time:
//! - **Watcher owner**: `org.kde.StatusNotifierWatcher` was free,
//!   so this process owns it and serves
//!   `RegisterStatusNotifierItem` / `RegisterStatusNotifierHost`,
//!   the `RegisteredStatusNotifierItems` /
//!   `IsStatusNotifierHostRegistered` / `ProtocolVersion`
//!   properties, and the registered/unregistered/host signals.
//!   Apps registering with us are fetched (properties + dbusmenu
//!   layout) and shown; owner-vanished cleanup uses
//!   `NameOwnerChanged`.
//! - **Host client**: another watcher (KDE/GNOME extension/…)
//!   already owns the name. We register as a host, read the
//!   registered items, subscribe to its signals, and fetch each
//!   item the same way.
//!
//! Either way the registry only ever contains items actually
//! read from the bus; every app-supplied string passes through
//! [`TrayItem::validate_and_sanitize`], counts are capped, and
//! calls are timeout-bounded. Activate / SecondaryActivate /
//! ContextMenu / Scroll and dbusmenu `clicked` events are sent
//! for real and their errors reported, never simulated.
//!
//! `IconPixmap` / `AttentionIconPixmap` / `OverlayIconPixmap`
//! (`a(iiay)`, ARGB32 network byte order) are decoded with
//! hostile-input caps and rendered for real; the themed
//! `IconName` glyph and initial tile are fallbacks only when
//! no usable pixmap arrives.
//!
//! Honest limits: dbusmenu submenus are flattened with
//! indentation rather than nested flyouts, the ToolTip
//! pixmap is not rendered, and XEmbed legacy tray icons are
//! out of scope.

use std::collections::HashSet;
use std::time::Duration;

use platform::dbus::Value;
#[cfg(unix)]
use platform::dbus::{Message, MessageType};
#[cfg(unix)]
use platform::dbus_client::{session_bus_addresses, Connection};

use crate::tray::{
    TrayCategory, TrayIcon, TrayItem, TrayMenuEntry, TrayRegistry, TrayStatus, ITEM_INTERFACE,
    MAX_ICON_BYTES, MAX_MENU_ITEMS, MENU_INTERFACE, WATCHER_PATH, WATCHER_SERVICE,
};

#[cfg(unix)]
const PROPS: &str = "org.freedesktop.DBus.Properties";
#[cfg(unix)]
const DBUS: &str = "org.freedesktop.DBus";
#[cfg(unix)]
const DBUS_PATH: &str = "/org/freedesktop/DBus";
#[cfg(unix)]
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// Registered-item strings / property dicts from a hostile app
/// or watcher are capped before any allocation-heavy work.
const MAX_REGISTERED: usize = 512;
const MAX_PROPS: usize = 128;
const MAX_MENU_DEPTH: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayRole {
    /// We own org.kde.StatusNotifierWatcher.
    Watcher,
    /// Another process owns the watcher; we are a host.
    Host,
}

impl TrayRole {
    pub fn label(self) -> &'static str {
        match self {
            TrayRole::Watcher => "watcher (Crabby owns org.kde.StatusNotifierWatcher)",
            TrayRole::Host => "host (registered with the existing watcher)",
        }
    }
}

/// A D-Bus well-known or unique bus name: dot-separated
/// elements of [A-Za-z0-9_-], no element starting with a digit
/// (unique names are `:N.N`), bounded length.
pub fn valid_bus_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if let Some(unique) = name.strip_prefix(':') {
        let mut parts = unique.split('.');
        // Canonical unique-name numbers: no leading zeros.
        let canon = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|c| c.is_ascii_digit())
                && (s.len() == 1 || !s.starts_with('0'))
        };
        return matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), None) if canon(a) && canon(b)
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

/// A D-Bus object path: `/`-separated elements of [A-Za-z0-9_],
/// no empty elements, no trailing slash (root `/` alone is not
/// an item/menu path here).
pub fn valid_object_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|el| !el.is_empty() && el.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

/// Split a RegisteredStatusNotifierItems entry
/// (`service/path`, service may itself contain no `/`) into
/// (service, path). A bare service means the default path.
pub fn parse_registered(entry: &str) -> Option<(String, String)> {
    // No silent trim: surrounding whitespace/control is a
    // malformed registration string, not a service name.
    if entry.is_empty()
        || entry.len() > 512
        || entry.trim() != entry
        || entry.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let (service, path) = match entry.find('/') {
        Some(i) if i > 0 => (&entry[..i], &entry[i..]),
        None => (entry, "/StatusNotifierItem"),
        _ => return None,
    };
    if valid_bus_name(service) && valid_object_path(path) {
        Some((service.to_string(), path.to_string()))
    } else {
        None
    }
}

fn as_str(v: &Value) -> Option<&str> {
    // Iterative with a depth cap: a hostile peer can nest
    // variants arbitrarily deep in a hand-built Value tree.
    let mut cur = v;
    for _ in 0..8 {
        match cur {
            Value::String(s) | Value::ObjectPath(s) => return Some(s),
            Value::Variant { value, .. } => cur = value,
            _ => return None,
        }
    }
    None
}

/// Clone a property value with hard bounds on string bytes,
/// array/struct/dict width and nesting depth, so a hostile
/// item's `IconPixmap` (or megabyte title) is never cloned
/// verbatim into the registry path. Oversized leaves become
/// `Bool(false)`, which every consumer already treats as
/// "not a usable value".
fn bounded_clone(v: &Value, depth: u8) -> Value {
    const MAX_STR: usize = 4096;
    const MAX_ITEMS: usize = 64;
    if depth > 6 {
        return Value::Bool(false);
    }
    // Signatures are short type codes; a hostile peer must not
    // make us clone a megabyte "signature" verbatim either.
    let bounded_sig = |sig: &str| -> String {
        if sig.len() <= 255 {
            sig.to_string()
        } else {
            sig.chars().take(255).collect()
        }
    };
    match v {
        Value::String(s) | Value::ObjectPath(s) if s.len() > MAX_STR => {
            // Byte cap, not char cap: 4096 four-byte chars would
            // otherwise clone 16 KiB under a 4 KiB promise.
            let mut out = String::new();
            for c in s.chars() {
                if out.len() + c.len_utf8() > MAX_STR {
                    break;
                }
                out.push(c);
            }
            Value::String(out)
        }
        Value::Signature(sig) => Value::Signature(bounded_sig(sig)),
        Value::Variant { signature, value } => Value::Variant {
            signature: bounded_sig(signature),
            value: Box::new(bounded_clone(value, depth + 1)),
        },
        Value::Array { element, items } => Value::Array {
            element: bounded_sig(element),
            items: items
                .iter()
                .take(MAX_ITEMS)
                .map(|i| bounded_clone(i, depth + 1))
                .collect(),
        },
        Value::Struct(fields) => Value::Struct(
            fields
                .iter()
                .take(MAX_ITEMS)
                .map(|i| bounded_clone(i, depth + 1))
                .collect(),
        ),
        Value::DictEntry(k, val) => Value::DictEntry(
            Box::new(bounded_clone(k, depth + 1)),
            Box::new(bounded_clone(val, depth + 1)),
        ),
        other => other.clone(),
    }
}

/// Pixmap property keys decoded in `prop_pairs` instead of
/// cloned: a real `a(iiay)` would be truncated by the generic
/// 64-item clone cap, and cloning every candidate verbatim
/// would let a hostile item park megabytes in the registry
/// path. Only the chosen candidate survives, downscaled to
/// at most 64px (tray tiles render ~24-48px).
const PIXMAP_KEYS: &[&str] = &["IconPixmap", "AttentionIconPixmap", "OverlayIconPixmap"];
const MAX_PIXMAP_CANDIDATES: usize = 16;
const MAX_STORED_ICON_DIM: u32 = 64;

fn byte_array(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Array { element, items } if element == "y" && items.len() <= MAX_ICON_BYTES => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Byte(b) => out.push(*b),
                    _ => return None,
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn downscale_stored(icon: TrayIcon) -> TrayIcon {
    let dim = icon.width.max(icon.height);
    if dim <= MAX_STORED_ICON_DIM {
        return icon;
    }
    let tw = (icon.width * MAX_STORED_ICON_DIM / dim).max(1);
    let th = (icon.height * MAX_STORED_ICON_DIM / dim).max(1);
    icon.scaled(tw, th).unwrap_or(icon)
}

/// Decode an SNI pixmap property: wire `a(iiay)` of ARGB32
/// candidates, or the pre-decoded `(i i ay)` RGBA form
/// `prop_pairs` substitutes. Malformed candidates are
/// skipped; no usable candidate is `None`, never a guess.
pub fn decode_icon_value(v: &Value) -> Option<TrayIcon> {
    let mut cur = v;
    for _ in 0..2 {
        match cur {
            Value::Variant { value, .. } => cur = value,
            _ => break,
        }
    }
    match cur {
        // Pre-decoded form from prop_pairs: (width, height, RGBA).
        Value::Struct(fields) if fields.len() == 3 => {
            let (Value::Int32(w), Value::Int32(h)) = (&fields[0], &fields[1]) else {
                return None;
            };
            if *w < 1 || *h < 1 {
                return None;
            }
            let icon = TrayIcon {
                width: *w as u32,
                height: *h as u32,
                rgba: byte_array(&fields[2])?,
            };
            icon.is_valid().then(|| downscale_stored(icon))
        }
        Value::Array { items, .. } => {
            let mut candidates = Vec::new();
            for item in items.iter().take(MAX_PIXMAP_CANDIDATES) {
                let Value::Struct(fields) = item else {
                    continue;
                };
                if fields.len() != 3 {
                    continue;
                }
                let (Value::Int32(w), Value::Int32(h)) = (&fields[0], &fields[1]) else {
                    continue;
                };
                // Reject oversized candidates before touching
                // their byte array at all.
                if *w < 1 || *h < 1 || *w > 256 || *h > 256 {
                    continue;
                }
                if let Some(bytes) = byte_array(&fields[2]) {
                    if let Some(icon) = TrayIcon::from_argb32(*w, *h, &bytes) {
                        candidates.push(icon);
                    }
                }
            }
            TrayIcon::choose(candidates).map(downscale_stored)
        }
        _ => None,
    }
}

fn encode_decoded_icon(icon: &TrayIcon) -> Value {
    Value::Struct(vec![
        Value::Int32(icon.width as i32),
        Value::Int32(icon.height as i32),
        Value::array("y", icon.rgba.iter().map(|b| Value::Byte(*b)).collect()),
    ])
}

/// Flatten an `a{sv}` property dict into (key, value) pairs.
pub fn prop_pairs(v: &Value) -> Vec<(String, Value)> {
    let mut cur = v;
    for _ in 0..8 {
        match cur {
            Value::Variant { value, .. } => cur = value,
            _ => break,
        }
    }
    let items = match cur {
        // a{sv} only: another array shape is not a property
        // dict, whatever its items look like.
        Value::Array { element, items } if element == "{sv}" => items,
        _ => return Vec::new(),
    };
    // Scan past a junk prefix, but bounded, and known SNI /
    // dbusmenu keys are collected first (proof9): 200 junk
    // entries before Status must not crowd the real property
    // out of the cap. Differing duplicate keys still poison
    // the property (main, proof175); identical duplicates
    // collapse. Poisoning is judged across both passes, so a
    // differing known-key duplicate seen in pass 0 cannot
    // re-enter as an unknown key in pass 1 (it is known, so
    // pass 1 skips it anyway) and vice versa.
    const KNOWN: &[&str] = &[
        "Status",
        "Id",
        "Title",
        "Category",
        "IconName",
        "IconPixmap",
        "OverlayIconName",
        "OverlayIconPixmap",
        "AttentionIconName",
        "AttentionIconPixmap",
        "AttentionMovieName",
        "ToolTip",
        "Menu",
        "ItemIsMenu",
        "label",
        "type",
        "enabled",
        "visible",
        "icon-name",
        "icon-data",
        "toggle-type",
        "toggle-state",
        "children-display",
        "shortcut",
        "disposition",
        "accessible-desc",
    ];
    let mut out: Vec<(String, Value)> = Vec::new();
    let mut poisoned: Vec<String> = Vec::new();
    for pass in 0..2 {
        for item in items.iter().take(8192) {
            if out.len() >= MAX_PROPS {
                break;
            }
            if let Value::DictEntry(k, val) = item {
                if let Some(key) = as_str(k) {
                    if (pass == 0) != KNOWN.contains(&key) {
                        continue;
                    }
                    if key.len() > 128 || poisoned.iter().any(|k| k == key) {
                        continue;
                    }
                    let inner = if PIXMAP_KEYS.contains(&key) {
                        // Decode from the original, keep only the
                        // chosen candidate; an unusable pixmap
                        // becomes Bool(false) like other oversized
                        // leaves. Differing duplicates still
                        // poison via the comparison below.
                        match decode_icon_value(val) {
                            Some(icon) => encode_decoded_icon(&icon),
                            None => Value::Bool(false),
                        }
                    } else {
                        match &**val {
                            Value::Variant { value, .. } => bounded_clone(value, 0),
                            other => bounded_clone(other, 0),
                        }
                    };
                    match out.iter().position(|(k, _)| k == key) {
                        Some(i) if out[i].1 == inner => {}
                        Some(i) => {
                            out.remove(i);
                            poisoned.push(key.to_string());
                        }
                        None => out.push((key.to_string(), inner)),
                    }
                }
            }
        }
    }
    out
}

/// Parse a `Properties.GetAll` reply body for an SNI item.
/// Exactly one `a{sv}` value, every entry a string key with
/// a variant value, no duplicate keys: anything else (empty
/// reply, non-dict, trailing values, junk entries) is a
/// malformed reply and yields `None`, so the caller keeps
/// any previous entry instead of registering an invented
/// item from no evidence (proof15).
pub fn parse_getall_reply(values: &[Value]) -> Option<Vec<(String, Value)>> {
    let [value] = values else {
        return None;
    };
    let Value::Array { element, items } = value else {
        return None;
    };
    if element != "{sv}" {
        return None;
    }
    // Bound the duplicate scan to what prop_pairs will read
    // (take(8192)): a larger dict is refused outright rather
    // than scanned quadratically/unboundedly first.
    if items.len() > 8192 {
        return None;
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for item in items {
        let Value::DictEntry(key, val) = item else {
            return None;
        };
        let Value::String(key) = key.as_ref() else {
            return None;
        };
        if !matches!(val.as_ref(), Value::Variant { .. }) || !seen.insert(key.as_str()) {
            return None;
        }
    }
    Some(prop_pairs(value))
}

fn prop<'a>(props: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    // Differing duplicates poison the property (proof175,
    // prop_pairs parity): neither Status spelling is evidence
    // when a raw pair list carries both. Identical duplicates
    // keep the value.
    let mut found: Option<&Value> = None;
    for (k, v) in props {
        if k == key {
            match found {
                None => found = Some(v),
                Some(prev) if prev == v => {}
                Some(_) => return None,
            }
        }
    }
    found
}

/// Build a (not yet sanitized) TrayItem from SNI properties.
/// ToolTip is `(sa(iiay)ss)`: icon name, pixmaps, title, text.
pub fn item_from_props(service: &str, path: &str, props: &[(String, Value)]) -> TrayItem {
    let get = |k: &str| {
        prop(props, k)
            .and_then(as_str)
            .unwrap_or("")
            .chars()
            .take(1024)
            .collect::<String>()
    };
    let mut tooltip = String::new();
    if let Some(Value::Struct(fields)) = prop(props, "ToolTip") {
        let title: String = fields
            .get(2)
            .and_then(as_str)
            .unwrap_or("")
            .chars()
            .take(512)
            .collect();
        let text: String = fields
            .get(3)
            .and_then(as_str)
            .unwrap_or("")
            .chars()
            .take(512)
            .collect();
        let (title, text) = (title.as_str(), text.as_str());
        tooltip = match (title.trim(), text.trim()) {
            ("", t) => t.to_string(),
            (t, "") => t.to_string(),
            (t, x) => format!("{t} — {x}"),
        };
    }
    // An over-long or spoof-shaped Id/Menu is dropped to its
    // fallback (service / no menu) here, rather than refusing
    // the whole item at registration or carrying a path-like
    // identity into the registry.
    let raw_id = get("Id");
    let app_id = if raw_id.len() <= 256
        && !raw_id.is_empty()
        && raw_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !raw_id.starts_with(['.', '-'])
        && !raw_id.ends_with(['.', '-'])
        && !raw_id.contains("..")
    {
        raw_id
    } else {
        String::new()
    };
    let raw_menu = get("Menu");
    let menu_path = if valid_object_path(&raw_menu) {
        raw_menu
    } else {
        String::new()
    };
    TrayItem {
        service: service.to_string(),
        path: path.to_string(),
        app_id,
        title: get("Title"),
        category: TrayCategory::from_sni_value(&get("Category"))
            .unwrap_or(TrayCategory::ApplicationStatus),
        // Unknown/missing status is not evidence of activity.
        status: TrayStatus::from_sni_value(&get("Status")).unwrap_or(TrayStatus::Passive),
        icon_name: get("IconName"),
        icon: prop(props, "IconPixmap").and_then(decode_icon_value),
        attention_icon_name: get("AttentionIconName"),
        attention_icon: prop(props, "AttentionIconPixmap").and_then(decode_icon_value),
        overlay_icon_name: get("OverlayIconName"),
        overlay_icon: prop(props, "OverlayIconPixmap").and_then(decode_icon_value),
        tooltip,
        menu_path,
        menu_entries: Vec::new(),
        menu_items: Vec::new(),
        pinned: false,
        seq: 0,
    }
}

/// Parse a dbusmenu `GetLayout` reply body:
/// `(u revision, (i id, a{sv} props, av children))`.
/// Flattened depth-first, capped, mnemonics (`_`) stripped.
pub fn parse_menu_layout(values: &[Value]) -> Vec<TrayMenuEntry> {
    let mut out = Vec::new();
    // Visited-node budget: empty-label nodes push nothing, so
    // the item cap alone cannot bound a branching hostile tree.
    let mut budget = 512usize;
    // Exact (u revision, root) shape (proof9); trailing
    // values or a wrong-typed revision are not a GetLayout
    // reply. Main's walk_menu signature/poisoning retained.
    if values.len() == 2 && matches!(values.first(), Some(Value::UInt32(_))) {
        walk_menu(
            &values[1],
            0,
            true,
            true,
            None,
            &mut Vec::new(),
            &mut out,
            &mut budget,
        );
    }
    out
}

fn walk_menu(
    node: &Value,
    depth: u8,
    is_root: bool,
    ancestor_actionable: bool,
    root_id: Option<i32>,
    poisoned_ids: &mut Vec<i32>,
    out: &mut Vec<TrayMenuEntry>,
    budget: &mut usize,
) {
    if out.len() >= MAX_MENU_ITEMS || depth > MAX_MENU_DEPTH || *budget == 0 {
        return;
    }
    *budget -= 1;
    let mut cur = node;
    for _ in 0..8 {
        match cur {
            Value::Variant { value, .. } => cur = value,
            _ => break,
        }
    }
    let fields = match cur {
        Value::Struct(f) => f,
        _ => return,
    };
    let id = match fields.first() {
        Some(Value::Int32(i)) => *i,
        _ => return,
    };
    let props = fields.get(1).map(prop_pairs).unwrap_or_default();
    let raw_label: String = prop(&props, "label")
        .and_then(as_str)
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    let label: String = raw_label
        .replace("__", "\u{1}")
        .replace('_', "")
        .replace('\u{1}', "_")
        .chars()
        // Same spoof alphabet as tray titles: bidi marks,
        // variation selectors, tags, fillers -- a menu label
        // must not carry invisible payload either.
        .filter(|c| !crate::tray::is_format_spoof(*c))
        .collect();
    let separator = prop(&props, "type").and_then(as_str) == Some("separator");
    // dbusmenu defaults are true when absent; a present but
    // wrong-typed value (Int32(0), "false", ...) is not
    // evidence of enabled/visible and fails closed.
    // Children inherit an invisible/disabled/separator
    // ancestor's fate (proof15): a submenu child was never
    // shown as actionable under such a parent, whatever its
    // own flags say.
    let enabled = ancestor_actionable
        && match prop(&props, "enabled") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => false,
        };
    let visible = ancestor_actionable
        && match prop(&props, "visible") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => false,
        };
    // Duplicate ids make a click ambiguous: differing
    // duplicates drop both (proof175), identical collapse. A
    // child reusing the root id is refused: that id addresses
    // the menu root itself (AboutToShow/click), not an entry.
    let mut pushed = false;
    if !is_root
        && Some(id) != root_id
        && (separator || !label.trim().is_empty())
        && !poisoned_ids.contains(&id)
    {
        let entry = TrayMenuEntry {
            id,
            label: label.trim().to_string(),
            enabled,
            visible,
            separator,
            depth,
        };
        match out.iter().position(|e| e.id == id) {
            Some(i) if out[i] == entry => {
                pushed = true;
            }
            Some(i) => {
                out.remove(i);
                poisoned_ids.push(id);
            }
            None => {
                out.push(entry);
                pushed = true;
            }
        }
    }
    if let Some(Value::Array { items, .. }) = fields.get(2) {
        for child in items.iter().take(MAX_MENU_ITEMS * 2) {
            walk_menu(
                child,
                // Depth tracks pushed ancestors only, so the
                // flattened list's ancestor chain is exact.
                if is_root {
                    0
                } else if pushed {
                    depth + 1
                } else {
                    depth
                },
                false,
                enabled && visible && !separator,
                if is_root { Some(id) } else { root_id },
                poisoned_ids,
                out,
                budget,
            );
            if out.len() >= MAX_MENU_ITEMS {
                break;
            }
        }
    }
}

/// Resolve a `RegisterStatusNotifierItem` argument against the
/// caller's unique bus name. An object-path argument belongs
/// to the sender; a service argument may name the sender or a
/// well-known name (which the bus, not the caller, arbitrates),
/// but never *another* connection's unique name — that would
/// let one app register (and later unregister) another's item.
pub fn registration_target(arg: &str, sender: &str) -> Option<(String, String)> {
    if arg.starts_with('/') {
        if valid_bus_name(sender) && valid_object_path(arg) {
            return Some((sender.to_string(), arg.to_string()));
        }
        return None;
    }
    let (service, path) = parse_registered(arg)?;
    if service.starts_with(':') && service != sender {
        return None;
    }
    Some((service, path))
}

/// A host registers itself: the argument must be the sender's
/// own bus name (or empty, meaning the sender), never a third
/// party's name planted in the host list.
pub fn host_registration(arg: &str, sender: &str) -> Option<String> {
    let host = if arg.is_empty() { sender } else { arg };
    if host == sender && valid_bus_name(host) {
        Some(host.to_string())
    } else {
        None
    }
}

/// Apply a host registration to the host list. Returns true
/// only when the host is accepted (newly added) or was
/// already present — the only cases where the caller may
/// reply success and emit `StatusNotifierHostRegistered`.
/// A rejected third-party name, or a new host beyond the
/// cap, returns false and leaves the list unchanged, so
/// the caller must reply with an error and emit nothing.
pub fn register_host(hosts: &mut Vec<String>, arg: &str, sender: &str) -> bool {
    let Some(host) = host_registration(arg, sender) else {
        return false;
    };
    if hosts.contains(&host) {
        return true;
    }
    if hosts.len() >= 64 {
        return false;
    }
    hosts.push(host);
    true
}

/// Whether a menu click may be sent: the entry must exist in
/// the fetched layout and be clickable there. A stale/forged
/// id must not activate a disabled, invisible or separator
/// entry the user never saw as actionable.
pub fn menu_click_allowed(item: &TrayItem, entry_id: i32) -> bool {
    if !valid_bus_name(&item.service) || !valid_object_path(&item.menu_path) {
        return false;
    }
    let Some(index) = item.menu_entries.iter().position(|e| e.id == entry_id) else {
        return false;
    };
    let entry = &item.menu_entries[index];
    if !entry.clickable() {
        return false;
    }
    // Every ancestor in the flattened list must itself be
    // actionable (proof15): a directly-constructed entry
    // list must not reintroduce a clickable child under an
    // invisible/disabled/separator parent, or with a
    // missing ancestor (depth jump).
    let mut want = entry.depth;
    for ancestor in item.menu_entries[..index].iter().rev() {
        if want == 0 {
            break;
        }
        if ancestor.depth == want - 1 {
            if !ancestor.clickable() {
                return false;
            }
            want -= 1;
        } else if ancestor.depth < want - 1 {
            return false;
        }
    }
    want == 0
}

/// Whether a `StatusNotifierItemRegistered/Unregistered`
/// signal may be acted on. In host role only the watcher's
/// current unique owner may announce registrations: any app
/// can otherwise fake an unregister of a victim item, or a
/// register that makes us call `GetAll`/`GetLayout` on an
/// arbitrary service/path. Unknown owner fails closed.
pub fn watcher_signal_allowed(role: TrayRole, sender: &str, watcher_owner: Option<&str>) -> bool {
    role == TrayRole::Host
        && watcher_owner.is_some_and(|owner| !owner.is_empty() && owner == sender)
        && valid_bus_name(sender)
}

/// Resolve an item/menu signal to the *registered* item it
/// may refresh. Signal senders are unique names while items
/// are often registered under a well-known name, so matching
/// on sender alone both misses real updates and — worse —
/// fetching `(sender, path)` would register a spoofing app
/// as a new item at a victim's path. Only an already
/// registered item (by exact service+path, by menu path, or
/// the sender's sole registered item) may be refreshed, and
/// always via its registered service name.
pub fn resolve_signal_item(
    registry: &TrayRegistry,
    owners: &[(String, String)],
    sender: &str,
    path: &str,
) -> Option<(String, String)> {
    if !valid_bus_name(sender) || !valid_object_path(path) {
        return None;
    }
    let items = registry.ordered();
    // Exact service, or a well-known service whose recorded
    // unique owner is the sender (learned at fetch time via
    // GetNameOwner — most items share /StatusNotifierItem, so
    // path alone cannot identify the sender's item).
    let owned = |service: &str| {
        service == sender
            || owners
                .iter()
                .any(|(svc, owner)| svc == service && owner == sender)
    };
    if let Some(item) = items
        .iter()
        .find(|i| owned(&i.service) && (i.path == path || i.menu_path == path))
    {
        return Some((item.service.clone(), item.path.clone()));
    }
    // No owner record: only an unambiguous path/menu match may
    // be refreshed (refetching reads the registered owner's
    // own properties, so a spoofed signal can at most cause a
    // refresh of real state, never inject sender data).
    let mut hits = items
        .iter()
        .filter(|i| i.path == path || (!i.menu_path.is_empty() && i.menu_path == path));
    let first = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    Some((first.service.clone(), first.path.clone()))
}

/// Parse a `RegisteredStatusNotifierItems` Get reply.
/// `None` = malformed reply shape (caller must keep its
/// current registry, not treat it as "watcher lists
/// nothing" and drop every item); `Some` is the deduped,
/// capped list of valid entries.
pub fn parse_registered_reply(values: &[Value]) -> Option<Vec<(String, String)>> {
    if values.len() != 1 {
        return None;
    }
    let mut cur = values.first()?;
    for _ in 0..8 {
        match cur {
            Value::Variant { value, .. } => cur = value,
            _ => break,
        }
    }
    let Value::Array { element, items } = cur else {
        return None;
    };
    // The reply is `as`: any other element type is a
    // malformed reply, whatever the items look like
    // (proof13).
    if element != "s" {
        return None;
    }
    let mut seen: Vec<(String, String)> = Vec::new();
    // Junk strings must not crowd valid items out of the raw
    // scan cap; the stored list stays capped below.
    for item in items.iter().take(MAX_REGISTERED * 16) {
        // A non-string item breaks the `as` shape outright.
        let entry = as_str(item)?;
        if let Some(pair) = parse_registered(entry) {
            if !seen.contains(&pair) {
                seen.push(pair);
            }
        }
        // Registry cap: fetching more items than can be stored
        // only multiplies 3s timeouts.
        if seen.len() >= crate::tray::MAX_TRAY_ITEMS {
            break;
        }
    }
    // A non-empty reply with zero valid entries is malformed,
    // not "the watcher lists nothing" (proof13): returning
    // Some([]) would drop the whole registry on junk. (Mixed
    // junk+valid still yields the valid subset, proof9.)
    if !items.is_empty() && seen.is_empty() {
        return None;
    }
    Some(seen)
}

/// Exact string arguments for a watcher method call: wrong
/// arity or a non-string argument is malformed, never
/// coerced to "" (which host registration would read as
/// "the sender itself").
fn exact_string_args(args: &[Value], count: usize) -> Option<Vec<String>> {
    if args.len() != count {
        return None;
    }
    args.iter()
        .map(|a| match a {
            Value::String(s) if s.len() <= 512 && !s.chars().any(char::is_control) => {
                Some(s.clone())
            }
            _ => None,
        })
        .collect()
}

#[cfg(unix)]
pub struct SniTransport {
    conn: Connection,
    pub role: TrayRole,
    pub registry: TrayRegistry,
    hosts: Vec<String>,
    /// Unique name of the watcher owner (host role only),
    /// learned via GetNameOwner and NameOwnerChanged; watcher
    /// signals from anyone else are ignored.
    watcher_owner: Option<String>,
    /// (well-known service, unique owner) learned at fetch
    /// time, so item signals (sent from the unique name) can
    /// be attributed to the registered item.
    item_owners: Vec<(String, String)>,
    /// Last transport event for the status line (honest, capped).
    pub last_event: String,
}

#[cfg(unix)]
impl SniTransport {
    /// Connect to the session bus and take the watcher or host
    /// role. Errors are returned verbatim for the status line;
    /// nothing is faked when the bus is absent.
    pub fn connect() -> Result<SniTransport, String> {
        let addresses = session_bus_addresses().map_err(|e| e.to_string())?;
        let mut conn = Connection::connect_any(&addresses).map_err(|e| e.to_string())?;
        // DO_NOT_QUEUE (4): if a watcher exists we become a host
        // immediately instead of queueing to replace it later.
        let code = conn
            .request_name(WATCHER_SERVICE, 4)
            .map_err(|e| e.to_string())?;
        let role = if code == 1 || code == 4 {
            TrayRole::Watcher
        } else {
            TrayRole::Host
        };
        let mut t = SniTransport {
            conn,
            role,
            registry: TrayRegistry::new(),
            hosts: Vec::new(),
            watcher_owner: None,
            item_owners: Vec::new(),
            last_event: String::new(),
        };
        // Watch registrations, item signals and owner changes.
        for rule in [
            format!("type='signal',interface='{WATCHER_SERVICE}'"),
            format!("type='signal',interface='{ITEM_INTERFACE}'"),
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged'".to_string(),
            format!("type='signal',interface='{MENU_INTERFACE}',member='LayoutUpdated'"),
        ] {
            let _ = t.conn.add_match(&rule);
        }
        match role {
            TrayRole::Watcher => {
                t.last_event =
                    "Owning org.kde.StatusNotifierWatcher; waiting for tray apps to register."
                        .into();
            }
            TrayRole::Host => {
                t.watcher_owner = t.query_watcher_owner();
                let me = t.conn.unique_name().to_string();
                t.conn
                    .call_timeout(
                        Some(WATCHER_SERVICE),
                        WATCHER_PATH,
                        Some(WATCHER_SERVICE),
                        "RegisterStatusNotifierHost",
                        &[Value::String(me)],
                        CALL_TIMEOUT,
                    )
                    .map_err(|e| format!("RegisterStatusNotifierHost failed: {e}"))?;
                t.refresh_registered()?;
                t.last_event = format!(
                    "Registered as tray host; {} item(s) from the existing watcher.",
                    t.registry.len()
                );
            }
        }
        Ok(t)
    }

    fn query_watcher_owner(&mut self) -> Option<String> {
        self.query_name_owner(WATCHER_SERVICE)
    }

    fn query_name_owner(&mut self, name: &str) -> Option<String> {
        let values = self
            .conn
            .call_timeout(
                Some(DBUS),
                DBUS_PATH,
                Some(DBUS),
                "GetNameOwner",
                &[Value::String(name.into())],
                CALL_TIMEOUT,
            )
            .ok()?;
        match values.first() {
            Some(Value::String(owner)) if valid_bus_name(owner) && owner.starts_with(':') => {
                Some(owner.clone())
            }
            _ => None,
        }
    }

    fn refresh_registered(&mut self) -> Result<(), String> {
        let values = self
            .conn
            .call_timeout(
                Some(WATCHER_SERVICE),
                WATCHER_PATH,
                Some(PROPS),
                "Get",
                &[
                    Value::String(WATCHER_SERVICE.into()),
                    Value::String("RegisteredStatusNotifierItems".into()),
                ],
                CALL_TIMEOUT,
            )
            .map_err(|e| e.to_string())?;
        // A malformed reply is not an empty registry: keep
        // current items and report the failure instead of
        // dropping everything on a hostile/buggy watcher reply.
        let seen = parse_registered_reply(&values).ok_or_else(|| {
            "watcher returned a malformed RegisteredStatusNotifierItems".to_string()
        })?;
        for (service, path) in &seen {
            self.fetch_item(service, path);
        }
        // Drop items the watcher no longer lists.
        let stale: Vec<(String, String)> = self
            .registry
            .ordered()
            .iter()
            .map(|i| (i.service.clone(), i.path.clone()))
            .filter(|k| !seen.contains(k))
            .collect();
        for (service, path) in stale {
            self.registry.unregister(&service, &path);
        }
        Ok(())
    }

    /// Fetch one item's properties + menu and register it.
    /// Failures keep any previous entry and are noted, never
    /// replaced with invented data. Returns whether the item
    /// is registered afterwards — the only case a caller may
    /// announce `StatusNotifierItemRegistered` for it.
    pub fn fetch_item(&mut self, service: &str, path: &str) -> bool {
        if !valid_bus_name(service) || !valid_object_path(path) {
            self.last_event = format!("Refused tray fetch for malformed identity {service}{path}");
            return false;
        }
        let props = match self.conn.call_timeout(
            Some(service),
            path,
            Some(PROPS),
            "GetAll",
            &[Value::String(ITEM_INTERFACE.into())],
            CALL_TIMEOUT,
        ) {
            Ok(values) => match parse_getall_reply(&values) {
                Some(props) => props,
                None => {
                    // Malformed reply: keep any previous
                    // entry, never register an invented item.
                    self.last_event =
                        format!("Tray item {service}{path} returned a malformed GetAll reply");
                    return self.registry.get(service, path).is_some();
                }
            },
            Err(e) => {
                self.last_event = format!("Tray item {service}{path} unreadable: {e}");
                return self.registry.get(service, path).is_some();
            }
        };
        let mut item = item_from_props(service, path, &props);
        if valid_object_path(&item.menu_path) {
            if let Ok(values) = self.conn.call_timeout(
                Some(service),
                &item.menu_path.clone(),
                Some(MENU_INTERFACE),
                "GetLayout",
                &[
                    Value::Int32(0),
                    Value::Int32(-1),
                    Value::array("s", Vec::new()),
                ],
                CALL_TIMEOUT,
            ) {
                item.menu_entries = parse_menu_layout(&values);
            }
        }
        let title = item.title.clone();
        match self.registry.try_register(item) {
            Ok(_) => {
                self.last_event = format!("Tray item registered: {title} ({service})");
                if !service.starts_with(':') {
                    if let Some(owner) = self.query_name_owner(service) {
                        self.item_owners.retain(|(svc, _)| svc != service);
                        if self.item_owners.len() < crate::tray::MAX_TRAY_ITEMS {
                            self.item_owners.push((service.to_string(), owner));
                        }
                    }
                }
                true
            }
            Err(e) => {
                self.last_event = format!("Tray item {service}{path} refused: {e}");
                self.registry.get(service, path).is_some()
            }
        }
    }

    fn reply(&mut self, call: &Message, args: &[Value]) {
        if let Ok(msg) = Message::method_return(
            self.conn.next_serial(),
            call.serial,
            call.fields.sender.as_deref(),
            args,
        ) {
            let _ = self.conn.send(&msg);
        }
    }

    fn reply_error(&mut self, call: &Message, name: &str, text: &str) {
        if let Ok(msg) = Message::error(
            self.conn.next_serial(),
            call.serial,
            call.fields.sender.as_deref(),
            name,
            text,
        ) {
            let _ = self.conn.send(&msg);
        }
    }

    fn emit(&mut self, member: &str, args: &[Value]) {
        let _ = self
            .conn
            .send_signal(WATCHER_PATH, WATCHER_SERVICE, member, args);
    }

    fn registered_strings(&self) -> Vec<Value> {
        self.registry
            .ordered()
            .iter()
            .map(|i| Value::String(format!("{}{}", i.service, i.path)))
            .collect()
    }

    /// Serve one watcher method call. Returns true if handled.
    fn serve_watcher(&mut self, msg: &Message) -> bool {
        let member = msg.fields.member.as_deref().unwrap_or("");
        let sender = msg.fields.sender.clone().unwrap_or_default();
        let args = msg.body_values().unwrap_or_default();
        match (msg.fields.interface.as_deref(), member) {
            (Some(WATCHER_SERVICE), "RegisterStatusNotifierItem") => {
                // Argument is a service name or an object path
                // (then the sender owns it), per spec.
                let Some(argv) = exact_string_args(&args, 1) else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "RegisterStatusNotifierItem needs one string argument",
                    );
                    return true;
                };
                let (service, path) = if let Some((s, p)) = registration_target(&argv[0], &sender) {
                    (s, p)
                } else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "RegisterStatusNotifierItem needs a service or object path",
                    );
                    return true;
                };
                // Success reply + Registered signal only when
                // the item was actually fetched and registered;
                // announcing an unreadable/refused item is a
                // false-ready signal other hosts would trust.
                if self.fetch_item(&service, &path) {
                    self.reply(msg, &[]);
                    self.emit(
                        "StatusNotifierItemRegistered",
                        &[Value::String(format!("{service}{path}"))],
                    );
                } else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.Failed",
                        "tray item could not be read or registered",
                    );
                }
                true
            }
            (Some(WATCHER_SERVICE), "RegisterStatusNotifierHost") => {
                // A non-string/extra argument must not coerce to
                // "" (= sender) and register the caller.
                let Some(argv) = exact_string_args(&args, 1) else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "RegisterStatusNotifierHost needs one string argument",
                    );
                    return true;
                };
                let arg = argv[0].clone();
                // Success reply + signal only on accept /
                // already-present; a rejected name gets an
                // error and no StatusNotifierHostRegistered.
                if register_host(&mut self.hosts, &arg, &sender) {
                    self.reply(msg, &[]);
                    self.emit("StatusNotifierHostRegistered", &[]);
                    self.last_event = "A tray host registered with Crabby's watcher.".into();
                } else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "RegisterStatusNotifierHost needs the sender's own bus name",
                    );
                    self.last_event = "Refused a tray host registration for another name.".into();
                }
                true
            }
            (Some(PROPS), "Get") => {
                let Some(argv) = exact_string_args(&args, 2) else {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        "Properties.Get needs interface and property strings",
                    );
                    return true;
                };
                let (iface, key) = (argv[0].as_str(), argv[1].as_str());
                if iface != WATCHER_SERVICE {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.UnknownInterface",
                        "only the watcher interface is served here",
                    );
                    return true;
                }
                let value = match key {
                    "RegisteredStatusNotifierItems" => Value::array("s", self.registered_strings()),
                    "IsStatusNotifierHostRegistered" => {
                        // We are ourselves a host surface.
                        Value::Bool(true)
                    }
                    "ProtocolVersion" => Value::Int32(0),
                    _ => {
                        self.reply_error(
                            msg,
                            "org.freedesktop.DBus.Error.UnknownProperty",
                            "unknown watcher property",
                        );
                        return true;
                    }
                };
                match Value::variant(value) {
                    Ok(v) => self.reply(msg, &[v]),
                    Err(e) => {
                        self.reply_error(msg, "org.freedesktop.DBus.Error.Failed", &e.to_string())
                    }
                }
                true
            }
            (Some(PROPS), "GetAll") => {
                if exact_string_args(&args, 1).map(|a| a[0].clone()).as_deref()
                    != Some(WATCHER_SERVICE)
                {
                    self.reply_error(
                        msg,
                        "org.freedesktop.DBus.Error.UnknownInterface",
                        "only the watcher interface is served here",
                    );
                    return true;
                }
                let dict = Value::dict(
                    "s",
                    "v",
                    vec![
                        (
                            Value::String("RegisteredStatusNotifierItems".into()),
                            Value::variant(Value::array("s", self.registered_strings()))
                                .unwrap_or(Value::Bool(false)),
                        ),
                        (
                            Value::String("IsStatusNotifierHostRegistered".into()),
                            Value::variant(Value::Bool(true)).unwrap_or(Value::Bool(false)),
                        ),
                        (
                            Value::String("ProtocolVersion".into()),
                            Value::variant(Value::Int32(0)).unwrap_or(Value::Bool(false)),
                        ),
                    ],
                );
                self.reply(msg, &[dict]);
                true
            }
            (Some("org.freedesktop.DBus.Introspectable"), "Introspect") if args.is_empty() => {
                self.reply(msg, &[Value::String(WATCHER_INTROSPECT.to_string())]);
                true
            }
            _ => false,
        }
    }

    /// Process pending bus traffic for up to `timeout`.
    /// Returns true when the registry changed (redraw/persist).
    pub fn poll(&mut self, timeout: Duration) -> bool {
        let fingerprint = |t: &Self| -> Vec<String> {
            // Every rendered field, not just title/status: a
            // menu/tooltip/icon/category-only change must still
            // report "changed" or the UI keeps stale entries.
            t.registry
                .ordered()
                .iter()
                .map(|i| {
                    format!(
                        "{}|{:?}|{:?}|{}|{}|{}|{}|{:?}|{}",
                        i.key(),
                        i.status,
                        i.category,
                        i.title,
                        i.tooltip,
                        i.icon_name,
                        i.menu_path,
                        i.menu_entries
                            .iter()
                            .map(|e| (e.id, &e.label, e.enabled, e.visible, e.separator))
                            .collect::<Vec<_>>(),
                        i.pinned
                    )
                })
                .collect()
        };
        let before = fingerprint(self);
        // Drain a bounded burst so a chatty app cannot starve UI.
        for n in 0..64 {
            let wait = if n == 0 { timeout } else { Duration::ZERO };
            let msg = match self.conn.recv_message(wait) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    self.last_event = format!("Tray bus connection lost: {e}");
                    break;
                }
            };
            self.handle(msg);
        }
        before != fingerprint(self)
    }

    fn handle(&mut self, msg: Message) {
        match msg.message_type {
            MessageType::MethodCall => {
                if self.role == TrayRole::Watcher
                    && msg.fields.path.as_deref() == Some(WATCHER_PATH)
                {
                    if !self.serve_watcher(&msg) {
                        self.reply_error(
                            &msg,
                            "org.freedesktop.DBus.Error.UnknownMethod",
                            "unknown watcher method",
                        );
                    }
                }
            }
            MessageType::Signal => {
                let iface = msg.fields.interface.as_deref().unwrap_or("");
                let member = msg.fields.member.as_deref().unwrap_or("");
                let sender = msg.fields.sender.clone().unwrap_or_default();
                let args = msg.body_values().unwrap_or_default();
                match (iface, member) {
                    (WATCHER_SERVICE, "StatusNotifierItemRegistered") => {
                        // Only the watcher owner may announce
                        // registrations; a random app faking this
                        // signal must not make us fetch arbitrary
                        // services or unregister victims.
                        if watcher_signal_allowed(self.role, &sender, self.watcher_owner.as_deref())
                        {
                            if let Some((s, p)) =
                                args.first().and_then(as_str).and_then(parse_registered)
                            {
                                self.fetch_item(&s, &p);
                            }
                        }
                    }
                    (WATCHER_SERVICE, "StatusNotifierItemUnregistered") => {
                        if watcher_signal_allowed(self.role, &sender, self.watcher_owner.as_deref())
                        {
                            if let Some((s, p)) =
                                args.first().and_then(as_str).and_then(parse_registered)
                            {
                                self.registry.unregister(&s, &p);
                                self.last_event = format!("Tray item unregistered: {s}");
                            }
                        }
                    }
                    (ITEM_INTERFACE, "NewStatus") => {
                        let path = msg.fields.path.clone().unwrap_or_default();
                        if let Some(status) = args
                            .first()
                            .and_then(as_str)
                            .and_then(TrayStatus::from_sni_value)
                        {
                            // Direct update only from the item's
                            // own registered service; otherwise
                            // refetch the registered item so the
                            // status comes from its real owner,
                            // never register the signal sender as
                            // a new item at a victim's path.
                            if !self.registry.set_status(&sender, &path, status) {
                                if let Some((s, p)) = resolve_signal_item(
                                    &self.registry,
                                    &self.item_owners,
                                    &sender,
                                    &path,
                                ) {
                                    self.fetch_item(&s, &p);
                                }
                            }
                        }
                    }
                    (ITEM_INTERFACE, "NewTitle")
                    | (ITEM_INTERFACE, "NewIcon")
                    | (ITEM_INTERFACE, "NewToolTip")
                    | (ITEM_INTERFACE, "NewAttentionIcon")
                    | (MENU_INTERFACE, "LayoutUpdated") => {
                        // Refetch only an already-registered item,
                        // via its registered service (see
                        // resolve_signal_item).
                        let path = msg.fields.path.clone().unwrap_or_default();
                        if let Some((s, p)) =
                            resolve_signal_item(&self.registry, &self.item_owners, &sender, &path)
                        {
                            self.fetch_item(&s, &p);
                        }
                    }
                    (DBUS, "NameOwnerChanged") => {
                        // Only the bus daemon itself may report
                        // owner changes.
                        if sender != DBUS {
                            return;
                        }
                        let name = args.first().and_then(as_str).unwrap_or("");
                        let new_owner = args.get(2).and_then(as_str).unwrap_or("");
                        if name.is_empty() || !valid_bus_name(name) {
                            return;
                        }
                        if name == WATCHER_SERVICE && self.role == TrayRole::Host {
                            // Watcher changed hands (or vanished):
                            // the old watcher's registry is stale.
                            self.watcher_owner = if new_owner.is_empty() {
                                None
                            } else {
                                Some(new_owner.to_string())
                            };
                            for item in self
                                .registry
                                .ordered()
                                .iter()
                                .map(|i| (i.service.clone(), i.path.clone()))
                                .collect::<Vec<_>>()
                            {
                                self.registry.unregister(&item.0, &item.1);
                            }
                            if !new_owner.is_empty() {
                                let _ = self.refresh_registered();
                            }
                            self.last_event = "Tray watcher changed; registry refreshed.".into();
                            return;
                        }
                        // Vanished *or taken over by a new owner*:
                        // items/hosts under that name belonged to
                        // the old process and are stale either way.
                        let removed_items: Vec<(String, String)> = self
                            .registry
                            .ordered()
                            .iter()
                            .filter(|i| i.service == name)
                            .map(|i| (i.service.clone(), i.path.clone()))
                            .collect();
                        let removed = self.registry.owner_vanished(name);
                        self.hosts.retain(|h| h != name);
                        self.item_owners
                            .retain(|(svc, owner)| svc != name && owner != name);
                        if removed > 0 {
                            self.last_event = format!(
                                "Tray app {name} exited or changed owner; {removed} item(s) removed."
                            );
                            if self.role == TrayRole::Watcher {
                                for (service, path) in removed_items {
                                    self.emit(
                                        "StatusNotifierItemUnregistered",
                                        &[Value::String(format!("{service}{path}"))],
                                    );
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn item_call(&mut self, item: &TrayItem, member: &str, args: &[Value]) -> Result<(), String> {
        if !valid_bus_name(&item.service) || !valid_object_path(&item.path) {
            return Err(format!("refusing {member} to a malformed tray identity"));
        }
        self.conn
            .call_timeout(
                Some(&item.service),
                &item.path,
                Some(ITEM_INTERFACE),
                member,
                args,
                CALL_TIMEOUT,
            )
            .map(|_| ())
            .map_err(|e| format!("{member} to {} failed: {e}", item.title))
    }

    fn check_coords(x: i32, y: i32) -> Result<(), String> {
        // Pointer coordinates are screen positions; extremes
        // are a caller bug/hostile value, not a click.
        // unsigned_abs: i32::MIN.abs() panics in debug and
        // wraps negative in release, bypassing the check.
        if x.unsigned_abs() > 100_000 || y.unsigned_abs() > 100_000 {
            return Err("refusing tray activation at implausible coordinates".into());
        }
        Ok(())
    }

    fn check_scroll_delta(delta: i32) -> Result<(), String> {
        // unsigned_abs for the same i32::MIN reason as above.
        if delta == 0 || delta.unsigned_abs() > 10_000 {
            return Err("refusing tray scroll with zero/implausible delta".into());
        }
        Ok(())
    }

    pub fn activate(&mut self, item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        Self::check_coords(x, y)?;
        self.item_call(item, "Activate", &[Value::Int32(x), Value::Int32(y)])
    }
    pub fn secondary_activate(&mut self, item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        Self::check_coords(x, y)?;
        self.item_call(
            item,
            "SecondaryActivate",
            &[Value::Int32(x), Value::Int32(y)],
        )
    }
    pub fn context_menu(&mut self, item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        Self::check_coords(x, y)?;
        self.item_call(item, "ContextMenu", &[Value::Int32(x), Value::Int32(y)])
    }
    pub fn scroll(&mut self, item: &TrayItem, delta: i32, horizontal: bool) -> Result<(), String> {
        Self::check_scroll_delta(delta)?;
        self.item_call(
            item,
            "Scroll",
            &[
                Value::Int32(delta),
                Value::String(if horizontal { "horizontal" } else { "vertical" }.into()),
            ],
        )
    }

    /// Send a dbusmenu `clicked` event for `entry_id`.
    pub fn menu_click(&mut self, item: &TrayItem, entry_id: i32) -> Result<(), String> {
        if item.menu_path.is_empty() || item.menu_path == "/" {
            return Err(format!("{} exposes no dbusmenu", item.title));
        }
        if !menu_click_allowed(item, entry_id) {
            return Err(format!(
                "menu entry {entry_id} is not a clickable entry of {}",
                item.title
            ));
        }
        // AboutToShow first (some apps populate lazily); a
        // failure there does not block the click itself.
        let _ = self.conn.call_timeout(
            Some(&item.service),
            &item.menu_path,
            Some(MENU_INTERFACE),
            "AboutToShow",
            &[Value::Int32(0)],
            CALL_TIMEOUT,
        );
        self.conn
            .call_timeout(
                Some(&item.service),
                &item.menu_path,
                Some(MENU_INTERFACE),
                "Event",
                &[
                    Value::Int32(entry_id),
                    Value::String("clicked".into()),
                    Value::variant(Value::Int32(0)).map_err(|e| e.to_string())?,
                    Value::UInt32(0),
                ],
                CALL_TIMEOUT,
            )
            .map(|_| ())
            .map_err(|e| format!("menu click on {} failed: {e}", item.title))
    }
}

/// Non-Unix stub: D-Bus session transport is Unix-only, so
/// connect refuses honestly and the tray stays empty/demo.
#[cfg(not(unix))]
pub struct SniTransport {
    pub role: TrayRole,
    pub registry: TrayRegistry,
    pub last_event: String,
}

#[cfg(not(unix))]
impl SniTransport {
    pub fn connect() -> Result<SniTransport, String> {
        Err("StatusNotifierItem D-Bus tray requires Unix".into())
    }
    pub fn fetch_item(&mut self, _service: &str, _path: &str) {}
    fn check_coords(x: i32, y: i32) -> Result<(), String> {
        if x.unsigned_abs() > 100_000 || y.unsigned_abs() > 100_000 {
            return Err("refusing tray activation at implausible coordinates".into());
        }
        Ok(())
    }
    fn check_scroll_delta(delta: i32) -> Result<(), String> {
        if delta == 0 || delta.unsigned_abs() > 10_000 {
            return Err("refusing tray scroll with zero/implausible delta".into());
        }
        Ok(())
    }
    pub fn poll(&mut self, _timeout: Duration) -> bool {
        false
    }
    pub fn activate(&mut self, _item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        Self::check_coords(x, y)?;
        Err("StatusNotifierItem D-Bus tray requires Unix".into())
    }
    pub fn secondary_activate(&mut self, _item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        Self::check_coords(x, y)?;
        Err("StatusNotifierItem D-Bus tray requires Unix".into())
    }
    pub fn context_menu(&mut self, _item: &TrayItem, x: i32, y: i32) -> Result<(), String> {
        Self::check_coords(x, y)?;
        Err("StatusNotifierItem D-Bus tray requires Unix".into())
    }
    pub fn scroll(
        &mut self,
        _item: &TrayItem,
        delta: i32,
        _horizontal: bool,
    ) -> Result<(), String> {
        Self::check_scroll_delta(delta)?;
        Err("StatusNotifierItem D-Bus tray requires Unix".into())
    }
    pub fn menu_click(&mut self, _item: &TrayItem, _entry_id: i32) -> Result<(), String> {
        Err("StatusNotifierItem D-Bus tray requires Unix".into())
    }
}

#[cfg(unix)]
const WATCHER_INTROSPECT: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node><interface name="org.kde.StatusNotifierWatcher">
<method name="RegisterStatusNotifierItem"><arg name="service" type="s" direction="in"/></method>
<method name="RegisterStatusNotifierHost"><arg name="service" type="s" direction="in"/></method>
<property name="RegisteredStatusNotifierItems" type="as" access="read"/>
<property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
<property name="ProtocolVersion" type="i" access="read"/>
<signal name="StatusNotifierItemRegistered"><arg name="service" type="s"/></signal>
<signal name="StatusNotifierItemUnregistered"><arg name="service" type="s"/></signal>
<signal name="StatusNotifierHostRegistered"/>
</interface></node>"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }

    #[test]
    fn registered_entries_parse() {
        assert_eq!(
            parse_registered(":1.42/StatusNotifierItem"),
            Some((":1.42".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App"),
            Some(("org.example.App".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App/org/example/Tray"),
            Some(("org.example.App".into(), "/org/example/Tray".into()))
        );
        assert_eq!(parse_registered(""), None);
        assert_eq!(parse_registered("/only/path"), None);
        assert_eq!(parse_registered("bad\u{7}name/x"), None);
        assert_eq!(parse_registered(&"x".repeat(600)), None);
    }

    #[test]
    fn item_props_extract_and_sanitize() {
        let props = prop_pairs(&Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("Id".into()),
                    variant(Value::String("mail".into())),
                ),
                (
                    Value::String("Title".into()),
                    variant(Value::String("Mail\u{202e}evil".into())),
                ),
                (
                    Value::String("Category".into()),
                    variant(Value::String("Communications".into())),
                ),
                (
                    Value::String("Status".into()),
                    variant(Value::String("NeedsAttention".into())),
                ),
                (
                    Value::String("IconName".into()),
                    variant(Value::String("mail-unread".into())),
                ),
                (
                    Value::String("Menu".into()),
                    variant(Value::ObjectPath("/MenuBar".into())),
                ),
                (
                    Value::String("ToolTip".into()),
                    variant(Value::Struct(vec![
                        Value::String("mail".into()),
                        Value::array("(iiay)", vec![]),
                        Value::String("3 unread".into()),
                        Value::String("from Alex".into()),
                    ])),
                ),
            ],
        ));
        let mut item = item_from_props(":1.9", "/StatusNotifierItem", &props);
        item.validate_and_sanitize().unwrap();
        assert_eq!(item.app_id, "mail");
        assert_eq!(item.title, "Mailevil");
        assert_eq!(item.category, TrayCategory::Communications);
        assert_eq!(item.status, TrayStatus::NeedsAttention);
        assert_eq!(item.tooltip, "3 unread — from Alex");
        assert_eq!(item.menu_path, "/MenuBar");
        // Unknown category/status fall back, never panic;
        // unknown status is Passive, not invented activity.
        let bare = item_from_props(":1.1", "/StatusNotifierItem", &[]);
        assert_eq!(bare.category, TrayCategory::ApplicationStatus);
        assert_eq!(bare.status, TrayStatus::Passive);
    }

    #[test]
    fn menu_layout_flattens_with_state() {
        let entry = |id: i32, label: &str, extra: Vec<(Value, Value)>, kids: Vec<Value>| {
            let mut props = vec![(
                Value::String("label".into()),
                variant(Value::String(label.into())),
            )];
            props.extend(extra);
            Value::Struct(vec![
                Value::Int32(id),
                Value::dict("s", "v", props),
                Value::array("v", kids.into_iter().map(variant).collect()),
            ])
        };
        let layout = vec![
            Value::UInt32(7),
            entry(
                0,
                "",
                vec![],
                vec![
                    entry(1, "_Open", vec![], vec![]),
                    entry(
                        2,
                        "",
                        vec![(
                            Value::String("type".into()),
                            variant(Value::String("separator".into())),
                        )],
                        vec![],
                    ),
                    entry(
                        3,
                        "More",
                        vec![],
                        vec![entry(
                            4,
                            "Sub _item",
                            vec![(Value::String("enabled".into()), variant(Value::Bool(false)))],
                            vec![],
                        )],
                    ),
                    entry(
                        5,
                        "Hidden",
                        vec![(Value::String("visible".into()), variant(Value::Bool(false)))],
                        vec![],
                    ),
                ],
            ),
        ];
        let entries = parse_menu_layout(&layout);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].label, "Open");
        assert!(entries[0].clickable());
        assert!(entries[1].separator && !entries[1].clickable());
        assert_eq!(entries[3].label, "Sub item");
        assert_eq!(entries[3].depth, 1);
        assert!(!entries[3].clickable(), "disabled");
        assert!(!entries[4].visible && !entries[4].clickable());
        // Hostile shapes yield nothing, not a panic.
        assert!(parse_menu_layout(&[]).is_empty());
        assert!(parse_menu_layout(&[Value::String("x".into())]).is_empty());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }

    #[test]
    fn registered_entries_validate_bus_name_and_path() {
        for bad in [
            "org.example.App /StatusNotifierItem",
            "org.example.App/Status Notifier",
            "org.example.App//StatusNotifierItem",
            "org.example.App/StatusNotifierItem/",
            "org.example.App/StatusNotifierItem/../Menu",
            "org.example.App/.hidden",
            "9org.example.App/StatusNotifierItem",
            "org..example.App/StatusNotifierItem",
            "org.example.App./StatusNotifierItem",
            "-org.example.App/StatusNotifierItem",
            "org.example.App/Status-Notifier",
            ":1/StatusNotifierItem",
            ":1.x/StatusNotifierItem",
            "org.example.App/StatusNotifierItem\u{202e}",
            "org.example.App\t/StatusNotifierItem",
        ] {
            assert_eq!(parse_registered(bad), None, "{bad:?} must be refused");
        }
        assert_eq!(
            parse_registered(":1.42/StatusNotifierItem"),
            Some((":1.42".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App"),
            Some(("org.example.App".into(), "/StatusNotifierItem".into()))
        );
        assert_eq!(
            parse_registered("org.example.App/org/example/Menu_Bar2"),
            Some(("org.example.App".into(), "/org/example/Menu_Bar2".into()))
        );
    }

    #[test]
    fn prop_pairs_bounds_hostile_values() {
        // A hostile item's GetAll reply: megabyte strings and a
        // huge pixmap array must not be cloned verbatim into the
        // registry path.
        let huge = "x".repeat(1_000_000);
        let pixmap = Value::array(
            "y",
            (0..100_000).map(|_| Value::Byte(7)).collect::<Vec<_>>(),
        );
        let props = Value::dict(
            "s",
            "v",
            vec![
                (Value::String("Title".into()), variant(Value::String(huge))),
                (Value::String("IconPixmap".into()), variant(pixmap)),
            ],
        );
        let pairs = prop_pairs(&props);
        let rendered = format!("{pairs:?}");
        assert!(
            rendered.len() < 100_000,
            "prop_pairs cloned {} bytes of hostile data",
            rendered.len()
        );
        // Deeply nested variants must not recurse without bound.
        let mut nested = Value::String("leaf".into());
        for _ in 0..500 {
            // Hand-built: Value::variant() itself depth-caps, so
            // construct the variant node directly.
            nested = Value::Variant {
                signature: "v".into(),
                value: Box::new(nested),
            };
        }
        let props = Value::dict("s", "v", vec![(Value::String("Title".into()), nested)]);
        let pairs = prop_pairs(&props);
        assert!(format!("{pairs:?}").len() < 10_000);
    }

    #[test]
    fn menu_walk_has_node_budget_and_label_cap() {
        // Empty-label branching tree: nothing is pushed, so the
        // item cap never trips; traversal must still be bounded
        // by a visited-node budget, not 64^depth.
        fn node(depth: u32) -> Value {
            let children = if depth == 0 {
                Vec::new()
            } else {
                (0..64).map(|_| node(depth - 1)).collect()
            };
            Value::Struct(vec![
                Value::Int32(1),
                Value::dict("s", "v", vec![]),
                Value::array("v", children.into_iter().map(variant).collect()),
            ])
        }
        // Depth 4 => 64^4 leaves if unbounded; with a budget this
        // returns promptly. (The fixture itself is smaller.)
        let layout = vec![Value::UInt32(1), node(3)];
        let entries = parse_menu_layout(&layout);
        assert!(entries.is_empty());
        // Huge label is capped before mnemonic rewriting.
        let layout = vec![
            Value::UInt32(1),
            Value::Struct(vec![
                Value::Int32(0),
                Value::dict("s", "v", vec![]),
                Value::array(
                    "v",
                    vec![variant(Value::Struct(vec![
                        Value::Int32(9),
                        Value::dict(
                            "s",
                            "v",
                            vec![(
                                Value::String("label".into()),
                                variant(Value::String("_".repeat(500_000))),
                            )],
                        ),
                        Value::array("v", vec![]),
                    ]))],
                ),
            ]),
        ];
        let entries = parse_menu_layout(&layout);
        assert!(entries.iter().all(|e| e.label.chars().count() <= 256));
        // Differing duplicate ids drop both (proof175), so a
        // click can never be ambiguous.
        let mk = |id: i32, label: &str| {
            variant(Value::Struct(vec![
                Value::Int32(id),
                Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("label".into()),
                        variant(Value::String(label.into())),
                    )],
                ),
                Value::array("v", vec![]),
            ]))
        };
        let layout = vec![
            Value::UInt32(1),
            Value::Struct(vec![
                Value::Int32(0),
                Value::dict("s", "v", vec![]),
                Value::array("v", vec![mk(5, "First"), mk(5, "Second"), mk(6, "Third")]),
            ]),
        ];
        let entries = parse_menu_layout(&layout);
        assert_eq!(
            entries.iter().map(|e| e.label.as_str()).collect::<Vec<_>>(),
            vec!["Third"]
        );
    }

    #[test]
    fn item_from_props_unknown_status_not_active_and_strings_capped() {
        let props = vec![
            ("Status".to_string(), Value::String("Exploding".into())),
            ("Title".to_string(), Value::String("t".repeat(100_000))),
            (
                "ToolTip".to_string(),
                Value::Struct(vec![
                    Value::String(String::new()),
                    Value::array("v", vec![]),
                    Value::String("a".repeat(100_000)),
                    Value::String("b".repeat(100_000)),
                ]),
            ),
        ];
        let item = item_from_props("org.example.App", "/StatusNotifierItem", &props);
        assert_ne!(
            item.status,
            TrayStatus::Active,
            "unknown status must not be reported Active"
        );
        assert!(item.title.chars().count() <= 1024);
        assert!(item.tooltip.chars().count() <= 2048);
    }

    #[test]
    fn seeded_menu_and_registered_corpus() {
        let mut s = 0x5eed_7a11u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let fragments = [
            "org.example.App",
            ":1.42",
            "/",
            "/StatusNotifierItem",
            "..",
            " ",
            "\u{202e}",
            "a",
            "-",
            "_",
            ".",
            "9",
            "",
            "/Menu",
            "xxxx",
        ];
        for _ in 0..3000 {
            let r = next();
            let entry = format!(
                "{}{}{}",
                fragments[(r % 15) as usize],
                fragments[((r >> 8) % 15) as usize],
                fragments[((r >> 16) % 15) as usize]
            );
            if let Some((service, path)) = parse_registered(&entry) {
                assert!(!service.contains(char::is_whitespace));
                assert!(!service.contains('\u{202e}'));
                assert!(path.starts_with('/'));
                assert!(!path.contains("//"));
                assert!(!path.contains(' '));
                assert!(service.len() <= 256 && path.len() <= 256);
            }
        }
    }
}

#[cfg(test)]
mod proof_tests2 {
    use super::*;

    #[test]
    fn registration_cannot_impersonate_unique_name() {
        // Path form belongs to the sender.
        assert_eq!(
            registration_target("/StatusNotifierItem", ":1.42"),
            Some((":1.42".into(), "/StatusNotifierItem".into()))
        );
        // Another connection's unique name is refused.
        assert_eq!(
            registration_target(":1.99/StatusNotifierItem", ":1.42"),
            None
        );
        assert_eq!(registration_target(":1.99", ":1.42"), None);
        // Own unique name and well-known names are fine.
        assert!(registration_target(":1.42/StatusNotifierItem", ":1.42").is_some());
        assert!(registration_target("org.example.App/StatusNotifierItem", ":1.42").is_some());
        // Hosts register only themselves.
        assert_eq!(host_registration("", ":1.42").as_deref(), Some(":1.42"));
        assert_eq!(
            host_registration(":1.42", ":1.42").as_deref(),
            Some(":1.42")
        );
        assert_eq!(host_registration("org.example.Host", ":1.42"), None);
        assert_eq!(host_registration(":1.99", ":1.42"), None);
    }

    #[test]
    fn register_host_rejected_name_not_accepted() {
        // Only accept / already-present may succeed (and thus
        // emit StatusNotifierHostRegistered); a rejected
        // third-party name must not be recorded or accepted.
        let mut hosts: Vec<String> = Vec::new();
        assert!(!register_host(&mut hosts, "org.example.Host", ":1.42"));
        assert!(!register_host(&mut hosts, ":1.99", ":1.42"));
        assert!(hosts.is_empty(), "rejected hosts recorded: {hosts:?}");
        assert!(register_host(&mut hosts, "", ":1.42"));
        assert_eq!(hosts, vec![":1.42".to_string()]);
        // Already-present succeeds without duplicating.
        assert!(register_host(&mut hosts, ":1.42", ":1.42"));
        assert_eq!(hosts.len(), 1);
        // A new host beyond the cap is refused, but an
        // already-present host still succeeds.
        let mut full: Vec<String> = (0..64).map(|i| format!(":1.{}", i + 100)).collect();
        assert!(!register_host(&mut full, ":1.42", ":1.42"));
        assert_eq!(full.len(), 64);
        assert!(register_host(&mut full, ":1.100", ":1.100"));
        assert_eq!(full.len(), 64);
    }

    #[test]
    fn menu_click_requires_clickable_entry() {
        let mut item = item_from_props("org.example.App", "/StatusNotifierItem", &[]);
        item.menu_path = "/MenuBar".into();
        item.menu_entries = vec![
            TrayMenuEntry {
                id: 1,
                label: "Open".into(),
                enabled: true,
                visible: true,
                separator: false,
                depth: 0,
            },
            TrayMenuEntry {
                id: 2,
                label: "Disabled".into(),
                enabled: false,
                visible: true,
                separator: false,
                depth: 0,
            },
            TrayMenuEntry {
                id: 3,
                label: String::new(),
                enabled: true,
                visible: true,
                separator: true,
                depth: 0,
            },
        ];
        assert!(menu_click_allowed(&item, 1));
        assert!(!menu_click_allowed(&item, 2), "disabled");
        assert!(!menu_click_allowed(&item, 3), "separator");
        assert!(!menu_click_allowed(&item, 99), "nonexistent");
        item.service = "evil name".into();
        assert!(!menu_click_allowed(&item, 1), "forged service");
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;

    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }

    #[test]
    fn duplicate_property_differing_poisons() {
        let props = vec![
            ("Status".to_string(), Value::String("Passive".into())),
            ("Status".to_string(), Value::String("NeedsAttention".into())),
            ("Title".to_string(), Value::String("Mail".into())),
            ("Title".to_string(), Value::String("Spoofed".into())),
        ];
        let item = item_from_props(":1.42", "/StatusNotifierItem", &props);
        assert_eq!(item.status, TrayStatus::Passive);
        assert_eq!(item.title, "", "differing duplicates poison (proof175)");
    }

    #[test]
    fn bounded_clone_caps_signatures_and_bytes() {
        let huge_sig = "a".repeat(100_000);
        let v = Value::Variant {
            signature: huge_sig.clone(),
            value: Box::new(Value::Array {
                element: huge_sig.clone(),
                items: vec![Value::Signature(huge_sig)],
            }),
        };
        let cloned = bounded_clone(&v, 0);
        let Value::Variant { signature, value } = cloned else {
            panic!("variant")
        };
        assert!(signature.len() <= 255);
        let Value::Array { element, items } = *value else {
            panic!("array")
        };
        assert!(element.len() <= 255);
        assert!(matches!(&items[0], Value::Signature(s) if s.len() <= 255));
        // Byte cap: four-byte chars cannot exceed 4096 bytes.
        let wide = Value::String("🦀".repeat(5000));
        let Value::String(out) = bounded_clone(&wide, 0) else {
            panic!("string")
        };
        assert!(out.len() <= 4096, "cloned {} bytes", out.len());
    }

    #[test]
    fn menu_wrong_typed_enabled_visible_fail_closed() {
        let node = Value::Struct(vec![
            Value::Int32(0),
            Value::dict("s", "v", vec![]),
            Value::array(
                "v",
                vec![variant(Value::Struct(vec![
                    Value::Int32(1),
                    Value::dict(
                        "s",
                        "v",
                        vec![
                            (
                                Value::String("label".into()),
                                variant(Value::String("Open\u{202e} now".into())),
                            ),
                            (Value::String("enabled".into()), variant(Value::Int32(0))),
                            (
                                Value::String("visible".into()),
                                variant(Value::String("false".into())),
                            ),
                        ],
                    ),
                    Value::array("v", vec![]),
                ]))],
            ),
        ]);
        let entries = parse_menu_layout(&[Value::UInt32(1), node]);
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].enabled, "Int32(0) is not enabled evidence");
        assert!(!entries[0].visible, "\"false\" is not visible evidence");
        assert!(!entries[0].clickable());
        assert!(!entries[0].label.contains('\u{202e}'));
    }

    #[test]
    fn watcher_signals_only_from_watcher_owner() {
        assert!(watcher_signal_allowed(
            TrayRole::Host,
            ":1.10",
            Some(":1.10")
        ));
        assert!(!watcher_signal_allowed(
            TrayRole::Host,
            ":1.99",
            Some(":1.10")
        ));
        assert!(!watcher_signal_allowed(TrayRole::Host, ":1.10", None));
        assert!(!watcher_signal_allowed(
            TrayRole::Watcher,
            ":1.10",
            Some(":1.10")
        ));
    }

    #[test]
    fn signal_resolution_never_registers_sender() {
        let mut registry = TrayRegistry::new();
        let mut item = item_from_props(
            "org.example.Mail",
            "/StatusNotifierItem",
            &[
                ("Id".to_string(), Value::String("mail".into())),
                ("Title".to_string(), Value::String("Mail".into())),
            ],
        );
        item.menu_path = "/MenuBar".into();
        registry.try_register(item).unwrap();
        let mut other = item_from_props(
            "org.example.Chat",
            "/StatusNotifierItem",
            &[
                ("Id".to_string(), Value::String("chat".into())),
                ("Title".to_string(), Value::String("Chat".into())),
            ],
        );
        other.menu_path = "/ChatMenu".into();
        registry.try_register(other).unwrap();
        // Unknown sender at a shared path: ambiguous, no refresh
        // target, and certainly not (sender, path) as a new item.
        assert_eq!(
            resolve_signal_item(&registry, &[], ":1.99", "/StatusNotifierItem"),
            None
        );
        // Recorded owner resolves to its registered service.
        let owners = vec![("org.example.Mail".to_string(), ":1.42".to_string())];
        assert_eq!(
            resolve_signal_item(&registry, &owners, ":1.42", "/StatusNotifierItem"),
            Some((
                "org.example.Mail".to_string(),
                "/StatusNotifierItem".to_string()
            ))
        );
        // Menu path resolves unambiguously.
        assert_eq!(
            resolve_signal_item(&registry, &[], ":1.99", "/ChatMenu"),
            Some((
                "org.example.Chat".to_string(),
                "/StatusNotifierItem".to_string()
            ))
        );
        assert_eq!(
            resolve_signal_item(&registry, &[], "evil name", "/MenuBar"),
            None
        );
    }

    #[test]
    fn registered_reply_malformed_is_not_empty() {
        assert_eq!(parse_registered_reply(&[]), None);
        assert_eq!(parse_registered_reply(&[Value::String("x".into())]), None);
        assert_eq!(
            parse_registered_reply(&[variant(Value::array("s", vec![]))]),
            Some(vec![])
        );
        let reply = vec![variant(Value::array(
            "s",
            vec![
                Value::String("org.example.Mail/StatusNotifierItem".into()),
                Value::String("org.example.Mail/StatusNotifierItem".into()),
                Value::String("not a service".into()),
            ],
        ))];
        assert_eq!(
            parse_registered_reply(&reply),
            Some(vec![(
                "org.example.Mail".to_string(),
                "/StatusNotifierItem".to_string()
            )])
        );
    }

    #[test]
    fn exact_string_args_reject_coercion() {
        assert_eq!(
            exact_string_args(&[Value::String(":1.42".into())], 1),
            Some(vec![":1.42".to_string()])
        );
        assert_eq!(exact_string_args(&[Value::Int32(0)], 1), None);
        assert_eq!(exact_string_args(&[], 1), None);
        assert_eq!(
            exact_string_args(&[Value::String("a".into()), Value::String("b".into())], 1),
            None
        );
        assert_eq!(
            exact_string_args(&[variant(Value::String("a".into()))], 1),
            None,
            "variant-wrapped arg is not a string arg"
        );
    }

    #[test]
    fn item_from_props_clears_spoof_id_and_menu() {
        let props = vec![
            (
                "Id".to_string(),
                Value::String("org.example.Other App".into()),
            ),
            ("Menu".to_string(), Value::String("/bad menu".into())),
            ("Title".to_string(), Value::String("Mail".into())),
        ];
        let item = item_from_props("org.example.Mail", "/StatusNotifierItem", &props);
        assert_eq!(item.app_id, "");
        assert_eq!(item.menu_path, "");
    }

    #[test]
    fn tray_coords_and_scroll_reject_i32_min() {
        // Regression: i32::MIN.abs() panicked in debug and
        // wrapped negative in release, passing both checks.
        assert!(SniTransport::check_coords(i32::MIN, 0).is_err());
        assert!(SniTransport::check_coords(0, i32::MIN).is_err());
        assert!(SniTransport::check_coords(i32::MAX, 0).is_err());
        assert!(SniTransport::check_coords(100_000, -100_000).is_ok());
        assert!(SniTransport::check_coords(100_001, 0).is_err());
        assert!(SniTransport::check_coords(0, -100_001).is_err());
        assert!(SniTransport::check_scroll_delta(i32::MIN).is_err());
        assert!(SniTransport::check_scroll_delta(i32::MAX).is_err());
        assert!(SniTransport::check_scroll_delta(0).is_err());
        assert!(SniTransport::check_scroll_delta(10_000).is_ok());
        assert!(SniTransport::check_scroll_delta(-10_000).is_ok());
        assert!(SniTransport::check_scroll_delta(10_001).is_err());
        assert!(SniTransport::check_scroll_delta(-10_001).is_err());
    }
    #[test]
    fn proof62_registered_no_trim_and_menu_label_format_free() {
        assert_eq!(parse_registered(" org.example.App"), None);
        assert_eq!(parse_registered("org.example.App\n"), None);
        assert_eq!(parse_registered(":01.42/StatusNotifierItem"), None);
        assert_eq!(parse_registered(":1.042/StatusNotifierItem"), None);
        let entry = |id: i32, label: &str, kids: Vec<Value>| {
            Value::Struct(vec![
                Value::Int32(id),
                Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("label".into()),
                        variant(Value::String(label.into())),
                    )],
                ),
                Value::array("v", kids.into_iter().map(variant).collect()),
            ])
        };
        let layout = vec![
            Value::UInt32(1),
            entry(
                0,
                "",
                vec![entry(1, "A\u{061c}B\u{206a}C\u{e0041}D\u{fe0f}E", vec![])],
            ),
        ];
        assert_eq!(parse_menu_layout(&layout)[0].label, "ABCDE");
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        fn variant(v: Value) -> Value {
            Value::variant(v).unwrap()
        }
        let entry = |id: i32, label: &str, kids: Vec<Value>| {
            Value::Struct(vec![
                Value::Int32(id),
                Value::dict(
                    "s",
                    "v",
                    vec![(
                        Value::String("label".into()),
                        variant(Value::String(label.into())),
                    )],
                ),
                Value::array("v", kids.into_iter().map(variant).collect()),
            ])
        };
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
            let layout = vec![
                Value::UInt32(1),
                entry(0, "", vec![entry(1, &format!("a{c}b"), vec![])]),
            ];
            assert_eq!(parse_menu_layout(&layout)[0].label, "ab", "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof175_tests {
    use super::*;
    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }
    fn node(id: i32, label: &str, children: Vec<Value>) -> Value {
        Value::Struct(vec![
            Value::Int32(id),
            Value::dict(
                "s",
                "v",
                vec![(
                    Value::String("label".into()),
                    variant(Value::String(label.into())),
                )],
            ),
            Value::array("v", children),
        ])
    }
    #[test]
    fn proof175_differing_duplicate_props_and_menu_ids_poison() {
        // Differing duplicate SNI properties are ambiguous, not
        // first-wins: Title falls back empty, Status Passive.
        let props = vec![
            ("Status".to_string(), Value::String("NeedsAttention".into())),
            ("Status".to_string(), Value::String("Passive".into())),
            ("Title".to_string(), Value::String("Mail".into())),
            ("Title".to_string(), Value::String("Spoofed".into())),
            ("Id".to_string(), Value::String("mail".into())),
            ("Id".to_string(), Value::String("mail".into())),
        ];
        let item = item_from_props(":1.75", "/StatusNotifierItem", &props);
        assert_eq!(item.status, TrayStatus::Passive);
        assert_eq!(item.title, "");
        assert_eq!(item.app_id, "mail", "identical duplicates keep");
        // Differing duplicate menu ids drop both; a child reusing
        // the root id (0, the AboutToShow/click root) is refused.
        let root = node(
            0,
            "",
            vec![
                variant(node(5, "Open", vec![])),
                variant(node(5, "Delete everything", vec![])),
                variant(node(0, "Root spoof", vec![])),
                variant(node(6, "Quit", vec![])),
                variant(node(6, "Quit", vec![])),
            ],
        );
        let entries = parse_menu_layout(&[Value::UInt32(1), root]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].label, "Quit");
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_junk_prefix_does_not_crowd_out_valid_props_or_items() {
        // 200 junk dict entries before the real Status prop:
        // the raw-entry cap must not hide it (a hidden
        // NeedsAttention / hidden Passive both misreport).
        let mut entries: Vec<(Value, Value)> = (0..200)
            .map(|i| {
                (
                    Value::String(format!("Junk{i}")),
                    Value::variant(Value::String("x".into())).unwrap(),
                )
            })
            .collect();
        entries.push((
            Value::String("Status".into()),
            Value::variant(Value::String("NeedsAttention".into())).unwrap(),
        ));
        let props = prop_pairs(&Value::dict("s", "v", entries));
        assert!(
            props.iter().any(|(k, _)| k == "Status"),
            "valid prop crowded out by junk prefix"
        );
        // Same for the registered-items reply.
        let mut items: Vec<Value> = (0..600)
            .map(|_| Value::String("not a service!!".into()))
            .collect();
        items.push(Value::String("org.example.App".into()));
        let reply = parse_registered_reply(&[Value::array("s", items)]).unwrap();
        assert_eq!(reply.len(), 1, "valid item crowded out: {reply:?}");
        // Extra trailing reply values are malformed.
        assert!(parse_registered_reply(&[
            Value::array("s", vec![]),
            Value::String("trailing".into())
        ])
        .is_none());
    }
    #[test]
    fn proof9_menu_label_spoof_chars_stripped() {
        let label = "Open\u{061c}\u{fe0f}\u{e0041}\u{180e}Settings";
        let node = Value::Struct(vec![
            Value::Int32(1),
            Value::dict(
                "s",
                "v",
                vec![(
                    Value::String("label".into()),
                    Value::variant(Value::String(label.into())).unwrap(),
                )],
            ),
            Value::array("v", vec![]),
        ]);
        let root = Value::Struct(vec![
            Value::Int32(0),
            Value::dict("s", "v", vec![]),
            Value::array("v", vec![Value::variant(node).unwrap()]),
        ]);
        let entries = parse_menu_layout(&[Value::UInt32(1), root]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].label, "OpenSettings");
    }
    #[test]
    fn proof9_menu_layout_exact_shape() {
        let child = Value::Struct(vec![
            Value::Int32(1),
            Value::dict(
                "s",
                "v",
                vec![(
                    Value::String("label".into()),
                    Value::variant(Value::String("Open".into())).unwrap(),
                )],
            ),
            Value::array("v", vec![]),
        ]);
        let root = Value::Struct(vec![
            Value::Int32(0),
            Value::dict("s", "v", vec![]),
            Value::array("v", vec![Value::variant(child).unwrap()]),
        ]);
        assert_eq!(
            parse_menu_layout(&[Value::UInt32(1), root.clone()]).len(),
            1
        );
        // Wrong-typed revision / trailing values: not a reply.
        assert!(parse_menu_layout(&[Value::String("1".into()), root.clone()]).is_empty());
        assert!(parse_menu_layout(&[Value::UInt32(1), root.clone(), Value::UInt32(2)]).is_empty());
        assert!(parse_menu_layout(&[Value::UInt32(1)]).is_empty());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_registered_reply_all_junk_is_malformed_not_empty() {
        assert_eq!(
            parse_registered_reply(&[Value::array("s", vec![])]),
            Some(vec![])
        );
        let junk = Value::array(
            "s",
            vec![
                Value::String("garbage".into()),
                Value::String("/etc/passwd".into()),
                Value::Int32(3),
            ],
        );
        assert_eq!(
            parse_registered_reply(&[junk]),
            None,
            "all-junk reply reported as watcher lists nothing"
        );
        let wrong_sig = Value::array("i", vec![Value::String("org.example.App".into())]);
        assert_eq!(
            parse_registered_reply(&[wrong_sig]),
            None,
            "wrong element type accepted"
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    fn variant(v: Value) -> Value {
        Value::variant(v).unwrap()
    }

    fn entry(id: i32, label: &str, extra: Vec<(Value, Value)>, kids: Vec<Value>) -> Value {
        let mut props = vec![(
            Value::String("label".into()),
            variant(Value::String(label.into())),
        )];
        props.extend(extra);
        Value::Struct(vec![
            Value::Int32(id),
            Value::dict("s", "v", props),
            Value::array("v", kids.into_iter().map(variant).collect()),
        ])
    }

    #[test]
    fn proof15_children_of_invisible_or_disabled_parent_not_clickable() {
        // A submenu child inherits its parent's fate: under
        // an invisible or disabled parent it was never shown
        // as actionable, so it must not be clickable (nor
        // pass menu_click_allowed) on its own enabled/visible
        // flags alone.
        let layout = vec![
            Value::UInt32(1),
            entry(
                0,
                "",
                vec![],
                vec![
                    entry(
                        10,
                        "Hidden parent",
                        vec![(Value::String("visible".into()), variant(Value::Bool(false)))],
                        vec![entry(11, "Hidden child", vec![], vec![])],
                    ),
                    entry(
                        20,
                        "Disabled parent",
                        vec![(Value::String("enabled".into()), variant(Value::Bool(false)))],
                        vec![entry(21, "Disabled child", vec![], vec![])],
                    ),
                ],
            ),
        ];
        let entries = parse_menu_layout(&layout);
        let mut item = item_from_props("org.example.App", "/StatusNotifierItem", &[]);
        item.menu_path = "/MenuBar".into();
        item.menu_entries = entries;
        for child in [11, 21] {
            assert!(
                item.menu_entries
                    .iter()
                    .find(|e| e.id == child)
                    .is_none_or(|e| !e.clickable()),
                "child {child} of invisible/disabled parent is clickable: {:?}",
                item.menu_entries
            );
            assert!(
                !menu_click_allowed(&item, child),
                "menu click allowed for child {child} of invisible/disabled parent"
            );
        }
    }

    #[test]
    fn proof15_malformed_getall_reply_registers_no_invented_item() {
        // fetch_item needs a live bus connection, so this
        // drives the exact seam it uses on the reply:
        // `values.first().map(prop_pairs)` -> item_from_props
        // -> registry.try_register. A malformed GetAll reply
        // (empty, non-dict, empty dict, or trailing junk
        // after a valid dict) carries no item evidence and
        // must not register an invented item.
        let valid_dict = Value::dict(
            "s",
            "v",
            vec![(
                Value::String("Id".into()),
                variant(Value::String("mail".into())),
            )],
        );
        for reply in [
            Vec::new(),
            vec![Value::String("junk".into())],
            vec![Value::Int32(3)],
            vec![Value::dict("s", "v", vec![])],
            vec![valid_dict, Value::String("trailing junk".into())],
        ] {
            let props = reply.first().map(prop_pairs).unwrap_or_default();
            let item = item_from_props("org.example.App", "/StatusNotifierItem", &props);
            let mut registry = TrayRegistry::default();
            assert!(
                registry.try_register(item).is_err() && registry.ordered().is_empty(),
                "malformed GetAll reply {reply:?} registered an invented item"
            );
        }
    }

    #[test]
    fn proof15_parse_getall_reply_direct_refusals_and_cap() {
        let entry = |k: &str, v: &str| (Value::String(k.into()), variant(Value::String(v.into())));
        let valid = Value::dict("s", "v", vec![entry("Id", "mail")]);
        // Sanity: a well-formed reply parses.
        let props = parse_getall_reply(&[valid.clone()]).expect("valid GetAll reply");
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].0, "Id");
        // Trailing junk after a valid dict is refused.
        assert!(parse_getall_reply(&[valid.clone(), Value::String("junk".into())]).is_none());
        // Duplicate keys are refused, even identical ones.
        let dup = Value::dict("s", "v", vec![entry("Id", "mail"), entry("Id", "mail")]);
        assert!(parse_getall_reply(&[dup]).is_none());
        // Over the 8192-entry cap prop_pairs would scan: refused
        // before any duplicate scan, however well-formed.
        let over: Vec<_> = (0..8193).map(|i| entry(&format!("K{i}"), "v")).collect();
        assert!(parse_getall_reply(&[Value::dict("s", "v", over)]).is_none());
        // Exactly at the cap still parses.
        let at: Vec<_> = (0..8192).map(|i| entry(&format!("K{i}"), "v")).collect();
        assert!(parse_getall_reply(&[Value::dict("s", "v", at)]).is_some());
    }
}

#[cfg(test)]
mod icon_decode_tests {
    use super::*;

    fn candidate(dim: i32, argb: [u8; 4]) -> Value {
        Value::Struct(vec![
            Value::Int32(dim),
            Value::Int32(dim),
            Value::array(
                "y",
                argb.repeat((dim * dim) as usize)
                    .into_iter()
                    .map(Value::Byte)
                    .collect(),
            ),
        ])
    }

    #[test]
    fn decode_icon_value_wire_shape_and_hostile_candidates() {
        let wire = Value::array(
            "(iiay)",
            vec![
                candidate(16, [255, 1, 2, 3]),
                candidate(48, [255, 10, 20, 30]),
                candidate(256, [255, 99, 99, 99]),
            ],
        );
        let icon = decode_icon_value(&wire).unwrap();
        assert_eq!((icon.width, icon.height), (48, 48));
        assert_eq!(&icon.rgba[..4], &[10, 20, 30, 255]);
        // Only a huge candidate: stored downscaled to 64.
        let big = Value::array("(iiay)", vec![candidate(256, [255, 7, 7, 7])]);
        assert_eq!(decode_icon_value(&big).unwrap().width, 64);
        // Hostile shapes decode to nothing, never panic/clamp.
        for bad in [
            Value::Bool(true),
            Value::array("y", vec![Value::Byte(1); 100_000]),
            Value::array("(iiay)", vec![Value::Struct(vec![Value::Int32(-1)])]),
            Value::array(
                "(iiay)",
                vec![Value::Struct(vec![
                    Value::Int32(9999),
                    Value::Int32(9999),
                    Value::array("y", vec![Value::Byte(255); 64]),
                ])],
            ),
            Value::array(
                "(iiay)",
                vec![Value::Struct(vec![
                    Value::Int32(2),
                    Value::Int32(2),
                    Value::array("s", vec![Value::String("x".into())]),
                ])],
            ),
        ] {
            assert!(decode_icon_value(&bad).is_none());
        }
    }

    #[test]
    fn prop_pairs_decodes_pixmap_and_item_carries_it() {
        let props = Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("Id".into()),
                    Value::variant(Value::String("app".into())).unwrap(),
                ),
                (
                    Value::String("IconPixmap".into()),
                    Value::variant(Value::array(
                        "(iiay)",
                        vec![candidate(24, [255, 200, 100, 50])],
                    ))
                    .unwrap(),
                ),
                (
                    Value::String("AttentionIconPixmap".into()),
                    Value::variant(Value::array(
                        "(iiay)",
                        vec![candidate(24, [255, 0, 0, 255])],
                    ))
                    .unwrap(),
                ),
            ],
        );
        let pairs = prop_pairs(&props);
        let item = item_from_props(":1.42", "/StatusNotifierItem", &pairs);
        assert_eq!(&item.icon.as_ref().unwrap().rgba[..4], &[200, 100, 50, 255]);
        assert_eq!(
            &item.attention_icon.as_ref().unwrap().rgba[..4],
            &[0, 0, 255, 255]
        );
        // Differing duplicate pixmaps poison the property.
        let dup = Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("IconPixmap".into()),
                    Value::variant(Value::array("(iiay)", vec![candidate(24, [255, 1, 1, 1])]))
                        .unwrap(),
                ),
                (
                    Value::String("IconPixmap".into()),
                    Value::variant(Value::array("(iiay)", vec![candidate(24, [255, 2, 2, 2])]))
                        .unwrap(),
                ),
            ],
        );
        let item = item_from_props(":1.42", "/StatusNotifierItem", &prop_pairs(&dup));
        assert!(item.icon.is_none());
    }
}
