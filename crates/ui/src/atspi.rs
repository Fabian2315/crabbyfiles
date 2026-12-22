//! AT-SPI2 bridge groundwork: map the accessibility tree to AT-SPI roles
//! and states, and build D-Bus reply payloads for the
//! `org.a11y.atspi.Accessible` / `Component` interfaces.
//!
//! Everything here is a pure function of an [`A11yNode`]. The runtime
//! that serves these payloads on the accessibility bus is
//! [`crate::atspi_server`] (Unix only); see `docs/ACCESSIBILITY.md` for
//! the honest status and the remaining plan. Payloads are
//! [`platform::dbus::Value`]s, handed to `Message::method_return` by the
//! server's dispatcher.
//!
//! AT-SPI object references are `(so)` structs: the application's unique
//! bus name (e.g. `:1.42`) and an object path. Ours are
//! `/org/a11y/atspi/accessible/<node id>`; the null reference is
//! `("", "/org/a11y/atspi/null")`, as other toolkits emit.

use crate::accessibility::{A11yNode, Role};
use platform::dbus::Value;

/// `org.a11y.atspi.Accessible` interface name.
pub const IFACE_ACCESSIBLE: &str = "org.a11y.atspi.Accessible";
/// `org.a11y.atspi.Component` interface name.
pub const IFACE_COMPONENT: &str = "org.a11y.atspi.Component";
/// `org.a11y.atspi.Action` interface name.
pub const IFACE_ACTION: &str = "org.a11y.atspi.Action";
/// `org.a11y.atspi.Text` interface name.
pub const IFACE_TEXT: &str = "org.a11y.atspi.Text";
/// `org.a11y.atspi.EditableText` interface name.
pub const IFACE_EDITABLE_TEXT: &str = "org.a11y.atspi.EditableText";
/// `org.a11y.atspi.Value` interface name.
pub const IFACE_VALUE: &str = "org.a11y.atspi.Value";
/// `org.a11y.atspi.Selection` interface name.
pub const IFACE_SELECTION: &str = "org.a11y.atspi.Selection";
/// `org.a11y.atspi.Application` interface name (the root object).
pub const IFACE_APPLICATION: &str = "org.a11y.atspi.Application";
/// `org.a11y.atspi.Cache` interface name (the root object).
pub const IFACE_CACHE: &str = "org.a11y.atspi.Cache";
/// `org.a11y.atspi.Socket` interface name (registry embedding).
pub const IFACE_SOCKET: &str = "org.a11y.atspi.Socket";

/// Object path prefix for our accessible objects.
pub const OBJECT_PATH_PREFIX: &str = "/org/a11y/atspi/accessible";
/// Object path of the application root object, per AT-SPI convention.
pub const ROOT_OBJECT_PATH: &str = "/org/a11y/atspi/accessible/root";
/// The AT-SPI null object path.
pub const NULL_OBJECT_PATH: &str = "/org/a11y/atspi/null";

/// AT-SPI role (`AtspiRole` in at-spi2-core). Only the roles we map to
/// are defined; numeric values are the wire values returned by `GetRole`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum AtspiRole {
    CheckBox = 7,
    Dialog = 16,
    Frame = 23,
    Image = 27,
    Label = 29,
    List = 31,
    ListItem = 32,
    Menu = 33,
    MenuItem = 35,
    PageTab = 37,
    PageTabList = 38,
    ProgressBar = 42,
    PushButton = 43,
    RadioButton = 44,
    ScrollBar = 48,
    StatusBar = 54,
    ToggleButton = 62,
    ToolBar = 63,
    Tree = 65,
    Entry = 79,
    Link = 88,
    TreeItem = 91,
    Grouping = 99,
    /// The application root object (not produced from a tree [`Role`];
    /// the bridge synthesizes it above the window node).
    Application = 75,
}

impl AtspiRole {
    pub fn value(self) -> u32 {
        self as u32
    }

    /// Unlocalized role name, as returned by `GetRoleName`.
    pub fn name(self) -> &'static str {
        match self {
            AtspiRole::CheckBox => "check box",
            AtspiRole::Dialog => "dialog",
            AtspiRole::Frame => "frame",
            AtspiRole::Image => "image",
            AtspiRole::Label => "label",
            AtspiRole::List => "list",
            AtspiRole::ListItem => "list item",
            AtspiRole::Menu => "menu",
            AtspiRole::MenuItem => "menu item",
            AtspiRole::PageTab => "page tab",
            AtspiRole::PageTabList => "page tab list",
            AtspiRole::ProgressBar => "progress bar",
            AtspiRole::PushButton => "push button",
            AtspiRole::RadioButton => "radio button",
            AtspiRole::ScrollBar => "scroll bar",
            AtspiRole::StatusBar => "status bar",
            AtspiRole::ToggleButton => "toggle button",
            AtspiRole::ToolBar => "tool bar",
            AtspiRole::Tree => "tree",
            AtspiRole::Entry => "entry",
            AtspiRole::Link => "link",
            AtspiRole::TreeItem => "tree item",
            AtspiRole::Grouping => "grouping",
            AtspiRole::Application => "application",
        }
    }

    pub fn from_role(role: Role) -> AtspiRole {
        match role {
            // A top-level window is a "frame" in AT-SPI (as in GTK); the
            // application object above it is added by the bus bridge.
            Role::Window => AtspiRole::Frame,
            Role::Button => AtspiRole::PushButton,
            Role::ToggleButton => AtspiRole::ToggleButton,
            Role::CheckBox => AtspiRole::CheckBox,
            Role::RadioButton => AtspiRole::RadioButton,
            Role::TextField => AtspiRole::Entry,
            Role::Label => AtspiRole::Label,
            Role::List => AtspiRole::List,
            Role::ListItem => AtspiRole::ListItem,
            Role::Tree => AtspiRole::Tree,
            Role::TreeItem => AtspiRole::TreeItem,
            Role::Tab => AtspiRole::PageTab,
            Role::TabList => AtspiRole::PageTabList,
            Role::Menu => AtspiRole::Menu,
            Role::MenuItem => AtspiRole::MenuItem,
            Role::Dialog => AtspiRole::Dialog,
            Role::ProgressBar => AtspiRole::ProgressBar,
            Role::ScrollBar => AtspiRole::ScrollBar,
            Role::Toolbar => AtspiRole::ToolBar,
            Role::StatusBar => AtspiRole::StatusBar,
            Role::Image => AtspiRole::Image,
            Role::Link => AtspiRole::Link,
            Role::Group => AtspiRole::Grouping,
        }
    }
}

/// AT-SPI state (`AtspiStateType`). Only states we emit are defined;
/// numeric values are the wire values returned by `GetState` (`au`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum AtspiState {
    Active = 1,
    Checked = 4,
    Editable = 7,
    Enabled = 8,
    Expandable = 9,
    Expanded = 10,
    Focusable = 11,
    Focused = 12,
    Modal = 16,
    MultiSelectable = 18,
    Selectable = 22,
    Selected = 23,
    Sensitive = 24,
    Showing = 25,
    SingleLine = 26,
    Visible = 30,
    Checkable = 41,
}

impl AtspiState {
    pub fn value(self) -> u32 {
        self as u32
    }
}

fn role_is_focusable(role: Role) -> bool {
    // Mirrors A11yNode::is_focusable, minus the disabled check: a disabled
    // control is still focusable in AT-SPI, it just loses Enabled/Sensitive.
    matches!(
        role,
        Role::Button
            | Role::ToggleButton
            | Role::CheckBox
            | Role::RadioButton
            | Role::TextField
            | Role::ListItem
            | Role::TreeItem
            | Role::Tab
            | Role::MenuItem
            | Role::Link
    )
}

/// Map a node's role + state to AT-SPI states, sorted by wire value.
///
/// Notes on judgment calls:
/// - `Showing`/`Visible` are emitted when the node has non-empty bounds;
///   the tree has no separate hidden flag yet.
/// - `read_only` is expressed by the *absence* of `Editable` on a text
///   field (there is no long-standing read-only state in the classic
///   `AtspiStateType` numbering we target).
/// - `Checked` is only emitted for checkable roles (check box, radio
///   button, toggle button); callers must not park unrelated flags
///   (e.g. a pinned tab) in `checked`.
pub fn states_for(node: &A11yNode) -> Vec<AtspiState> {
    let s = &node.state;
    let mut states = Vec::new();
    if node.bounds.width() > 0.0 && node.bounds.height() > 0.0 {
        states.push(AtspiState::Showing);
        states.push(AtspiState::Visible);
    }
    if !s.disabled {
        states.push(AtspiState::Enabled);
        states.push(AtspiState::Sensitive);
    }
    if role_is_focusable(node.role) {
        states.push(AtspiState::Focusable);
    }
    if s.focused {
        states.push(AtspiState::Focused);
        if matches!(node.role, Role::Window | Role::Dialog) {
            states.push(AtspiState::Active);
        }
    }
    if matches!(
        node.role,
        Role::CheckBox | Role::RadioButton | Role::ToggleButton
    ) {
        states.push(AtspiState::Checkable);
        if s.checked {
            states.push(AtspiState::Checked);
        }
    }
    if matches!(
        node.role,
        Role::ListItem | Role::TreeItem | Role::Tab | Role::MenuItem
    ) {
        states.push(AtspiState::Selectable);
    }
    // Selected also applies to the active sort header (a push button):
    // without this its `selected` flag was silently dropped on the wire.
    if s.selected
        && matches!(
            node.role,
            Role::ListItem
                | Role::TreeItem
                | Role::Tab
                | Role::MenuItem
                | Role::Button
                | Role::ToggleButton
        )
    {
        states.push(AtspiState::Selected);
    }
    if s.multi_selectable {
        states.push(AtspiState::MultiSelectable);
    }
    if matches!(node.role, Role::TreeItem | Role::Menu) && !node.children.is_empty() {
        states.push(AtspiState::Expandable);
        if s.expanded {
            states.push(AtspiState::Expanded);
        }
    }
    if node.role == Role::TextField {
        states.push(AtspiState::SingleLine);
        if !s.read_only && !s.disabled {
            states.push(AtspiState::Editable);
        }
    }
    if node.role == Role::Dialog {
        states.push(AtspiState::Modal);
    }
    states.sort_by_key(|state| state.value());
    states.dedup();
    states
}

/// D-Bus object path for a node id.
pub fn object_path(id: u64) -> String {
    format!("{OBJECT_PATH_PREFIX}/{id}")
}

/// An AT-SPI object reference `(so)`: bus name + object path.
pub fn object_ref(bus_name: &str, id: u64) -> Value {
    Value::Struct(vec![
        Value::String(bus_name.to_string()),
        Value::ObjectPath(object_path(id)),
    ])
}

/// The null object reference `("", "/org/a11y/atspi/null")`.
pub fn null_ref() -> Value {
    Value::Struct(vec![
        Value::String(String::new()),
        Value::ObjectPath(NULL_OBJECT_PATH.to_string()),
    ])
}

/// `GetRole() -> u`
pub fn get_role_reply(node: &A11yNode) -> Value {
    Value::UInt32(AtspiRole::from_role(node.role).value())
}

/// `GetRoleName() -> s` (unlocalized; localized names need i18n wiring).
pub fn get_role_name_reply(node: &A11yNode) -> Value {
    Value::String(AtspiRole::from_role(node.role).name().to_string())
}

/// The `Name` property value (`s`). On the wire this is read through
/// `org.freedesktop.DBus.Properties.Get`, which wraps it in a variant;
/// see [`property_reply`].
pub fn get_name_reply(node: &A11yNode) -> Value {
    Value::String(crate::accessibility::clean_display_text(&node.name, false))
}

/// Wrap a property value the way `Properties.Get` returns it: `v`.
pub fn property_reply(value: Value) -> Value {
    Value::variant(value).expect("property value has a valid signature")
}

/// `ChildCount` property value (`i`).
pub fn get_child_count_reply(node: &A11yNode) -> Value {
    Value::Int32(node.children.len() as i32)
}

/// `GetChildren() -> a(so)`
pub fn get_children_reply(node: &A11yNode, bus_name: &str) -> Value {
    Value::array(
        "(so)",
        node.children
            .iter()
            .map(|child| object_ref(bus_name, child.id))
            .collect(),
    )
}

/// `GetChildAtIndex(i) -> (so)`; `None` for an out-of-range index (the
/// bridge turns that into an error reply).
pub fn get_child_at_index_reply(node: &A11yNode, bus_name: &str, index: i32) -> Option<Value> {
    let child = node.children.get(usize::try_from(index).ok()?)?;
    Some(object_ref(bus_name, child.id))
}

/// `Parent` property value (`(so)`); null reference for the root.
pub fn get_parent_reply(parent: Option<&A11yNode>, bus_name: &str) -> Value {
    match parent {
        Some(parent) => object_ref(bus_name, parent.id),
        None => null_ref(),
    }
}

/// `GetState() -> au`
pub fn get_state_reply(node: &A11yNode) -> Value {
    Value::array(
        "u",
        states_for(node)
            .into_iter()
            .map(|state| Value::UInt32(state.value()))
            .collect(),
    )
}

/// `GetAttributes() -> a{ss}`. We expose the node id so tools can correlate
/// objects with our tree; more attributes (e.g. `level` for tree items)
/// can be added as the tree grows fields for them.
pub fn get_attributes_reply(node: &A11yNode) -> Value {
    Value::dict(
        "s",
        "s",
        vec![(
            Value::String("id".to_string()),
            Value::String(node.id.to_string()),
        )],
    )
}

/// Interfaces a node *would* implement once the corresponding handlers
/// exist, by role. This is the planned mapping only: the runtime server
/// must not advertise these until they answer (see
/// [`served_interfaces_for`], which is what `GetInterfaces` returns).
pub fn interfaces_for(node: &A11yNode) -> Vec<&'static str> {
    let mut ifaces = vec![IFACE_ACCESSIBLE, IFACE_COMPONENT];
    match node.role {
        Role::Button
        | Role::ToggleButton
        | Role::CheckBox
        | Role::RadioButton
        | Role::Link
        | Role::MenuItem
        | Role::Tab
        | Role::ListItem
        | Role::TreeItem => ifaces.push(IFACE_ACTION),
        Role::TextField => {
            ifaces.push(IFACE_TEXT);
            if !node.state.read_only {
                ifaces.push(IFACE_EDITABLE_TEXT);
            }
        }
        Role::ProgressBar | Role::ScrollBar => ifaces.push(IFACE_VALUE),
        Role::List | Role::Tree | Role::TabList => ifaces.push(IFACE_SELECTION),
        _ => {}
    }
    ifaces
}

/// Interfaces the runtime server actually answers for a node.
/// No silent advertising: Action is claimed only for actionable
/// nodes (stable `action_id`, enabled) whose activation the app
/// routes; EditableText only for editable fields with an id;
/// Value only when the node carries a range.
pub fn served_interfaces_for(node: &A11yNode) -> Vec<&'static str> {
    let mut ifaces = vec![IFACE_ACCESSIBLE, IFACE_COMPONENT];
    if !actions_for(node).is_empty() {
        ifaces.push(IFACE_ACTION);
    }
    if node.role == Role::TextField {
        ifaces.push(IFACE_TEXT);
        if node.is_actionable() && !node.state.read_only {
            ifaces.push(IFACE_EDITABLE_TEXT);
        }
    }
    if node.range.is_some() && matches!(node.role, Role::ProgressBar | Role::ScrollBar) {
        ifaces.push(IFACE_VALUE);
    }
    if matches!(node.role, Role::List | Role::Tree | Role::TabList) && node.has_valid_action_id() {
        ifaces.push(IFACE_SELECTION);
    }
    ifaces
}

/// One AT-SPI action (`org.a11y.atspi.Action`): the name Orca and
/// friends match on, a description, and the key binding that does
/// the same thing from the keyboard (empty when none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub keybinding: &'static str,
}

/// Actions a node supports. Empty for non-actionable nodes, which
/// is also what keeps the Action interface unadvertised for them.
/// Every action maps to one `A11yCommand::Activate` in the app;
/// the names follow GTK conventions (`click`/`toggle`/`activate`).
pub fn actions_for(node: &A11yNode) -> Vec<ActionInfo> {
    if !node.is_actionable() {
        return Vec::new();
    }
    let action = match node.role {
        Role::Button | Role::Link | Role::MenuItem | Role::RadioButton => ActionInfo {
            name: "click",
            description: "Activate",
            keybinding: "Enter",
        },
        Role::ToggleButton | Role::CheckBox => ActionInfo {
            name: "toggle",
            description: "Toggle",
            keybinding: "Space",
        },
        Role::Tab | Role::ListItem | Role::TreeItem => ActionInfo {
            name: "activate",
            description: "Activate",
            keybinding: "Enter",
        },
        _ => return Vec::new(),
    };
    vec![action]
}

/// `Action.GetActions() -> a(sss)` (name, description, keybinding).
pub fn get_actions_reply(node: &A11yNode) -> Value {
    Value::array(
        "(sss)",
        actions_for(node)
            .into_iter()
            .map(|a| {
                Value::Struct(vec![
                    Value::String(a.name.to_string()),
                    Value::String(a.description.to_string()),
                    Value::String(a.keybinding.to_string()),
                ])
            })
            .collect(),
    )
}

/// The text a Text-interface node exposes: field contents for a
/// text field. (Description carries `value` for other roles; the
/// Text interface is only served on text fields.)
pub fn text_of(node: &A11yNode) -> String {
    match node.role {
        Role::TextField => node.value.clone().unwrap_or_default(),
        _ => String::new(),
    }
}

/// Character-offset slice, AT-SPI semantics: `end == -1` means to
/// the end; offsets clamp to the text. Offsets count Unicode
/// scalar values, as AT-SPI clients expect.
pub fn text_range(text: &str, start: i32, end: i32) -> String {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len() as i32;
    let start = start.clamp(0, len) as usize;
    let end = if end < 0 { len } else { end.clamp(0, len) } as usize;
    if end <= start {
        return String::new();
    }
    chars[start..end].iter().collect()
}

/// `Text.GetStringAtOffset(offset, granularity) -> (sii)`:
/// granularity 0=char, 1=word, 2=sentence, 3=line, 4=paragraph.
/// Our fields are single-line, so line/paragraph/sentence all
/// resolve to the whole contents; word uses alphanumeric runs.
pub fn string_at_offset(text: &str, offset: i32, granularity: u32) -> (String, i32, i32) {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len() as i32;
    if len == 0 {
        return (String::new(), 0, 0);
    }
    let offset = offset.clamp(0, len - 1);
    match granularity {
        0 => (chars[offset as usize].to_string(), offset, offset + 1),
        1 => {
            let is_word = |c: char| c.is_alphanumeric() || c == '_';
            if !is_word(chars[offset as usize]) {
                return (chars[offset as usize].to_string(), offset, offset + 1);
            }
            let mut start = offset;
            while start > 0 && is_word(chars[(start - 1) as usize]) {
                start -= 1;
            }
            let mut end = offset + 1;
            while end < len && is_word(chars[end as usize]) {
                end += 1;
            }
            (text_range(text, start, end), start, end)
        }
        _ => (text.to_string(), 0, len),
    }
}

/// `Description` property value (`s`): the node's value (file kind/size,
/// place path, field contents, status detail). Without this the value
/// built into the tree never reached the wire at all.
pub fn get_description_reply(node: &A11yNode) -> Value {
    Value::String(crate::accessibility::clean_display_text(
        node.value.as_deref().unwrap_or_default(),
        true,
    ))
}

/// `GetInterfaces() -> as` (planned mapping; the server overrides with
/// [`served_interfaces_for`]).
pub fn get_interfaces_reply(node: &A11yNode) -> Value {
    Value::array(
        "s",
        interfaces_for(node)
            .into_iter()
            .map(|iface| Value::String(iface.to_string()))
            .collect(),
    )
}

/// `Component.GetExtents(coord_type) -> (iiii)`: x, y, width, height in
/// window coordinates (the tree's bounds), rounded to whole pixels. The
/// coordinate-type argument (screen/window/parent) is the bridge's
/// concern once window positions are known.
pub fn get_extents_reply(node: &A11yNode) -> Value {
    // Non-finite geometry reports 0, never saturated i32
    // extremes; negative sizes clamp to 0.
    fn px(v: f32) -> i32 {
        if v.is_finite() {
            v.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
        } else {
            0
        }
    }
    fn size(v: f32) -> i32 {
        if v.is_finite() {
            v.round().clamp(0.0, i32::MAX as f32) as i32
        } else {
            0
        }
    }
    Value::Struct(vec![
        Value::Int32(px(node.bounds.x())),
        Value::Int32(px(node.bounds.y())),
        Value::Int32(size(node.bounds.width())),
        Value::Int32(size(node.bounds.height())),
    ])
}

// ---------- snapshot diff -> AT-SPI events (Orca depth) ----------

/// `any_data` payload of an AT-SPI event signal. The server wraps
/// it in a variant; `Ref` becomes the `(so)` object reference.
#[derive(Clone, Debug, PartialEq)]
pub enum EventData {
    None,
    Int(i32),
    Double(f64),
    Text(String),
    /// Object reference to the node with this numeric id.
    Ref(u64),
    /// `(iiii)` extents for BoundsChanged.
    Bounds(i32, i32, i32, i32),
}

/// One event derived from a snapshot diff. Object events are
/// emitted on the node's path with the standard AT-SPI event
/// signature `(s detail, i detail1, i detail2, v any_data,
/// (so) source)`; cache events are emitted on the root object
/// (`AddAccessible` carries the full cache item, which the server
/// builds from the new tree; `RemoveAccessible` carries the ref).
#[derive(Clone, Debug, PartialEq)]
pub enum TreeEvent {
    Object {
        node_id: u64,
        member: &'static str,
        detail: String,
        detail1: i32,
        detail2: i32,
        data: EventData,
    },
    CacheAdd {
        node_id: u64,
    },
    CacheRemove {
        node_id: u64,
    },
}

impl TreeEvent {
    fn object(
        node_id: u64,
        member: &'static str,
        detail: impl Into<String>,
        detail1: i32,
        detail2: i32,
        data: EventData,
    ) -> Self {
        TreeEvent::Object {
            node_id,
            member,
            detail: detail.into(),
            detail1,
            detail2,
            data,
        }
    }
}

/// Identity for diff matching: the stable semantic `action_id`
/// when present, else the numeric id. A matched pair whose
/// numeric id changed is a different AT-SPI object path, so it is
/// reported as remove+add (cache correctness) rather than as
/// property changes on a path clients no longer hold.
fn identity(node: &A11yNode) -> String {
    match &node.action_id {
        Some(id) => format!("a:{id}"),
        None => format!("n:{}", node.id),
    }
}

struct Flat<'a> {
    node: &'a A11yNode,
    parent: Option<u64>,
    index: i32,
}

fn flatten<'a>(root: &'a A11yNode) -> Vec<Flat<'a>> {
    fn walk<'a>(node: &'a A11yNode, parent: Option<u64>, index: i32, out: &mut Vec<Flat<'a>>) {
        out.push(Flat {
            node,
            parent,
            index,
        });
        for (i, child) in node.children.iter().enumerate() {
            walk(child, Some(node.id), i as i32, out);
        }
    }
    let mut out = Vec::new();
    walk(root, None, 0, &mut out);
    out
}

/// Cap on events per snapshot: a wholesale tree replacement (tab
/// switch over a huge folder) must not flood the a11y bus. When
/// the cap is hit, structural events are kept and per-node
/// property/text events are dropped first (clients re-read those
/// on demand; a desynced cache is the worse failure).
pub const MAX_DIFF_EVENTS: usize = 2048;

/// Diff two snapshots into AT-SPI events: `ChildrenChanged`
/// add/remove, `Cache` add/remove, `StateChanged`
/// (focused/checked/selected/expanded/enabled/sensitive),
/// `PropertyChange` (accessible-name/-description/-value),
/// `TextChanged` insert/delete with character offsets,
/// `TextCaretMoved` / `TextSelectionChanged`, `SelectionChanged`
/// on selection containers, `BoundsChanged`, and `Announcement`
/// for live-region nodes whose text changed.
///
/// Either snapshot missing (first publish / teardown) yields no
/// events: clients discover the initial tree via `Cache.GetItems`,
/// and a dying app has nothing useful to announce.
pub fn diff_events(old: Option<&A11yNode>, new: Option<&A11yNode>) -> Vec<TreeEvent> {
    let (Some(old), Some(new)) = (old, new) else {
        return Vec::new();
    };
    use crate::accessibility::LiveRegion;
    use std::collections::HashMap;

    let old_flat = flatten(old);
    let new_flat = flatten(new);
    let old_by_id: HashMap<String, &Flat> =
        old_flat.iter().map(|f| (identity(f.node), f)).collect();
    let new_by_id: HashMap<String, &Flat> =
        new_flat.iter().map(|f| (identity(f.node), f)).collect();

    let mut structural: Vec<TreeEvent> = Vec::new();
    let mut detail_events: Vec<TreeEvent> = Vec::new();

    // Removed (or renumbered) nodes.
    for f in &old_flat {
        let gone = match new_by_id.get(&identity(f.node)) {
            None => true,
            Some(nf) => nf.node.id != f.node.id,
        };
        if gone {
            structural.push(TreeEvent::CacheRemove { node_id: f.node.id });
            if let Some(parent) = f.parent {
                // Only notify a parent that itself survives at the
                // same path; otherwise the parent's own removal
                // already tells clients the subtree is gone.
                let parent_survives = old_flat
                    .iter()
                    .find(|p| p.node.id == parent)
                    .and_then(|p| new_by_id.get(&identity(p.node)))
                    .map(|nf| nf.node.id == parent)
                    .unwrap_or(false);
                if parent_survives {
                    structural.push(TreeEvent::object(
                        parent,
                        "ChildrenChanged",
                        "remove",
                        f.index,
                        0,
                        EventData::Ref(f.node.id),
                    ));
                }
            }
        }
    }

    // Added (or renumbered) nodes, plus changes on surviving nodes.
    for f in &new_flat {
        let node = f.node;
        let prev = old_by_id
            .get(&identity(node))
            .filter(|of| of.node.id == node.id);
        let Some(prev) = prev else {
            structural.push(TreeEvent::CacheAdd { node_id: node.id });
            if let Some(parent) = f.parent {
                let parent_existed = old_flat.iter().any(|p| p.node.id == parent);
                if parent_existed {
                    structural.push(TreeEvent::object(
                        parent,
                        "ChildrenChanged",
                        "add",
                        f.index,
                        0,
                        EventData::Ref(node.id),
                    ));
                }
            }
            continue;
        };
        let o = prev.node;

        // State changes.
        let state_changes: [(&str, bool, bool); 6] = [
            ("focused", o.state.focused, node.state.focused),
            ("checked", o.state.checked, node.state.checked),
            ("selected", o.state.selected, node.state.selected),
            ("expanded", o.state.expanded, node.state.expanded),
            ("enabled", !o.state.disabled, !node.state.disabled),
            ("sensitive", !o.state.disabled, !node.state.disabled),
        ];
        for (name, was, is) in state_changes {
            if was != is {
                detail_events.push(TreeEvent::object(
                    node.id,
                    "StateChanged",
                    name,
                    i32::from(is),
                    0,
                    EventData::None,
                ));
            }
        }

        // Property changes.
        if o.name != node.name {
            detail_events.push(TreeEvent::object(
                node.id,
                "PropertyChange",
                "accessible-name",
                0,
                0,
                EventData::Text(node.name.clone()),
            ));
        }
        if o.value != node.value && node.role != Role::TextField {
            detail_events.push(TreeEvent::object(
                node.id,
                "PropertyChange",
                "accessible-description",
                0,
                0,
                EventData::Text(node.value.clone().unwrap_or_default()),
            ));
        }
        if o.range != node.range {
            if let Some(range) = node.range {
                detail_events.push(TreeEvent::object(
                    node.id,
                    "PropertyChange",
                    "accessible-value",
                    0,
                    0,
                    EventData::Double(range.clamped_value()),
                ));
            }
        }

        // Text changes (insert/delete by common prefix/suffix,
        // character offsets as AT-SPI clients expect).
        if node.role == Role::TextField {
            let old_text = text_of(o);
            let new_text = text_of(node);
            if old_text != new_text {
                let oc: Vec<char> = old_text.chars().collect();
                let nc: Vec<char> = new_text.chars().collect();
                let mut prefix = 0;
                while prefix < oc.len().min(nc.len()) && oc[prefix] == nc[prefix] {
                    prefix += 1;
                }
                let mut suffix = 0;
                while suffix < (oc.len() - prefix).min(nc.len() - prefix)
                    && oc[oc.len() - 1 - suffix] == nc[nc.len() - 1 - suffix]
                {
                    suffix += 1;
                }
                let deleted: String = oc[prefix..oc.len() - suffix].iter().collect();
                let inserted: String = nc[prefix..nc.len() - suffix].iter().collect();
                if !deleted.is_empty() {
                    detail_events.push(TreeEvent::object(
                        node.id,
                        "TextChanged",
                        "delete",
                        prefix as i32,
                        (prefix + deleted.chars().count()) as i32,
                        EventData::Text(deleted),
                    ));
                }
                if !inserted.is_empty() {
                    detail_events.push(TreeEvent::object(
                        node.id,
                        "TextChanged",
                        "insert",
                        prefix as i32,
                        (prefix + inserted.chars().count()) as i32,
                        EventData::Text(inserted),
                    ));
                }
            }
            if o.text_selection != node.text_selection {
                if let Some((start, end)) = node.text_selection {
                    detail_events.push(TreeEvent::object(
                        node.id,
                        "TextCaretMoved",
                        "",
                        end as i32,
                        0,
                        EventData::None,
                    ));
                    if start != end {
                        detail_events.push(TreeEvent::object(
                            node.id,
                            "TextSelectionChanged",
                            "",
                            start as i32,
                            end as i32,
                            EventData::None,
                        ));
                    }
                }
            }
        }

        // Selection container: selected-child identity set changed.
        if matches!(node.role, Role::List | Role::Tree | Role::TabList) {
            let selected = |n: &A11yNode| -> Vec<String> {
                n.children
                    .iter()
                    .filter(|c| c.state.selected)
                    .map(identity)
                    .collect()
            };
            if selected(o) != selected(node) {
                detail_events.push(TreeEvent::object(
                    node.id,
                    "SelectionChanged",
                    "",
                    0,
                    0,
                    EventData::None,
                ));
            }
        }

        // Bounds.
        if o.bounds != node.bounds {
            detail_events.push(TreeEvent::object(
                node.id,
                "BoundsChanged",
                "",
                0,
                0,
                EventData::Bounds(
                    node.bounds.x().round() as i32,
                    node.bounds.y().round() as i32,
                    node.bounds.width().round() as i32,
                    node.bounds.height().round() as i32,
                ),
            ));
        }

        // Live-region announcement.
        if node.live != LiveRegion::None && (o.name != node.name || o.value != node.value) {
            let text = if !node.name.is_empty() {
                node.name.clone()
            } else {
                node.value.clone().unwrap_or_default()
            };
            if !text.is_empty() {
                detail_events.push(TreeEvent::object(
                    node.id,
                    "Announcement",
                    text.clone(),
                    match node.live {
                        LiveRegion::Assertive => 2,
                        _ => 1,
                    },
                    0,
                    EventData::Text(text),
                ));
            }
        }
    }

    let mut events = structural;
    let room = MAX_DIFF_EVENTS.saturating_sub(events.len());
    events.extend(detail_events.into_iter().take(room));
    events.truncate(MAX_DIFF_EVENTS);
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessibility::{A11yState, A11yTreeBuilder};
    use foundation::Rect;
    use platform::dbus::{decode_values, encode_body, signature_of, Endian};

    fn sample_tree() -> A11yNode {
        let mut b = A11yTreeBuilder::new();
        let item = b
            .node(
                Role::ListItem,
                "file.txt",
                Rect::new(240.0, 96.0, 600.0, 36.0),
            )
            .state(A11yState {
                selected: true,
                focused: true,
                ..Default::default()
            });
        let check = b
            .node(
                Role::CheckBox,
                "Show hidden",
                Rect::new(16.0, 500.0, 140.0, 24.0),
            )
            .state(A11yState {
                checked: true,
                ..Default::default()
            });
        let field = b
            .node(
                Role::TextField,
                "Search",
                Rect::new(600.0, 12.0, 236.0, 36.0),
            )
            .value("photo");
        let list = b
            .node(Role::List, "Files", Rect::new(232.0, 96.0, 700.0, 500.0))
            .children(vec![item]);
        b.node(
            Role::Window,
            "CrabbyFiles",
            Rect::new(0.0, 0.0, 1180.0, 760.0),
        )
        .children(vec![list, check, field])
    }

    #[test]
    fn role_mapping_and_names() {
        assert_eq!(AtspiRole::from_role(Role::Window), AtspiRole::Frame);
        assert_eq!(AtspiRole::from_role(Role::Button).value(), 43);
        assert_eq!(AtspiRole::from_role(Role::Button).name(), "push button");
        assert_eq!(AtspiRole::from_role(Role::TextField), AtspiRole::Entry);
        assert_eq!(AtspiRole::from_role(Role::Tab).value(), 37);
        assert_eq!(AtspiRole::from_role(Role::Group), AtspiRole::Grouping);
        // Every UI role maps somewhere with a non-empty name.
        for role in [
            Role::Window,
            Role::Button,
            Role::ToggleButton,
            Role::CheckBox,
            Role::RadioButton,
            Role::TextField,
            Role::Label,
            Role::List,
            Role::ListItem,
            Role::Tree,
            Role::TreeItem,
            Role::Tab,
            Role::TabList,
            Role::Menu,
            Role::MenuItem,
            Role::Dialog,
            Role::ProgressBar,
            Role::ScrollBar,
            Role::Toolbar,
            Role::StatusBar,
            Role::Image,
            Role::Link,
            Role::Group,
        ] {
            assert!(!AtspiRole::from_role(role).name().is_empty());
        }
    }

    #[test]
    fn state_mapping() {
        let tree = sample_tree();
        let list = &tree.children[0];
        let item = &list.children[0];
        let states = states_for(item);
        for expected in [
            AtspiState::Enabled,
            AtspiState::Sensitive,
            AtspiState::Focusable,
            AtspiState::Focused,
            AtspiState::Selectable,
            AtspiState::Selected,
            AtspiState::Showing,
            AtspiState::Visible,
        ] {
            assert!(states.contains(&expected), "missing {expected:?}");
        }
        // Sorted by wire value, no duplicates.
        let values: Vec<u32> = states.iter().map(|s| s.value()).collect();
        let mut sorted = values.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(values, sorted);

        let check = &tree.children[1];
        let states = states_for(check);
        assert!(states.contains(&AtspiState::Checkable));
        assert!(states.contains(&AtspiState::Checked));

        let field = &tree.children[2];
        let states = states_for(field);
        assert!(states.contains(&AtspiState::Editable));
        assert!(states.contains(&AtspiState::SingleLine));

        // Disabled + read-only + empty bounds.
        let mut node = A11yNode::new(99, Role::TextField, "Address", Rect::ZERO);
        node.state = A11yState {
            disabled: true,
            read_only: true,
            ..Default::default()
        };
        let states = states_for(&node);
        assert!(!states.contains(&AtspiState::Enabled));
        assert!(!states.contains(&AtspiState::Sensitive));
        assert!(!states.contains(&AtspiState::Editable));
        assert!(!states.contains(&AtspiState::Showing));
        assert!(states.contains(&AtspiState::Focusable));
    }

    #[test]
    fn reply_payloads_have_atspi_signatures() {
        let tree = sample_tree();
        let bus = ":1.42";
        let cases: Vec<(Value, &str)> = vec![
            (get_role_reply(&tree), "u"),
            (get_role_name_reply(&tree), "s"),
            (get_name_reply(&tree), "s"),
            (property_reply(get_name_reply(&tree)), "v"),
            (get_child_count_reply(&tree), "i"),
            (get_children_reply(&tree, bus), "a(so)"),
            (get_child_at_index_reply(&tree, bus, 0).unwrap(), "(so)"),
            (get_parent_reply(None, bus), "(so)"),
            (get_parent_reply(Some(&tree), bus), "(so)"),
            (get_state_reply(&tree), "au"),
            (get_attributes_reply(&tree), "a{ss}"),
            (get_interfaces_reply(&tree), "as"),
            (get_extents_reply(&tree), "(iiii)"),
        ];
        for (value, expected_sig) in cases {
            assert_eq!(value.signature().unwrap(), expected_sig);
            // And it survives the wire codec.
            let bytes = encode_body(std::slice::from_ref(&value), Endian::Little).unwrap();
            let decoded = decode_values(expected_sig, &bytes, Endian::Little).unwrap();
            assert_eq!(decoded, vec![value]);
        }
        assert_eq!(
            signature_of(&[get_children_reply(&tree, bus)]).unwrap(),
            "a(so)"
        );
    }

    #[test]
    fn children_and_parent_refs() {
        let tree = sample_tree();
        let Value::Array { items, .. } = get_children_reply(&tree, ":1.42") else {
            panic!("children must be an array");
        };
        assert_eq!(items.len(), 3);
        assert_eq!(
            items[0],
            Value::Struct(vec![
                Value::String(":1.42".into()),
                Value::ObjectPath(object_path(tree.children[0].id)),
            ])
        );
        assert!(get_child_at_index_reply(&tree, ":1.42", 3).is_none());
        assert!(get_child_at_index_reply(&tree, ":1.42", -1).is_none());
        assert_eq!(
            get_parent_reply(None, ":1.42"),
            Value::Struct(vec![
                Value::String(String::new()),
                Value::ObjectPath("/org/a11y/atspi/null".into()),
            ])
        );
    }

    #[test]
    fn interfaces_follow_role() {
        let tree = sample_tree();
        assert_eq!(
            interfaces_for(&tree),
            vec![IFACE_ACCESSIBLE, IFACE_COMPONENT]
        );
        let field = &tree.children[2];
        assert!(interfaces_for(field).contains(&IFACE_TEXT));
        assert!(interfaces_for(field).contains(&IFACE_EDITABLE_TEXT));
        let list = &tree.children[0];
        assert!(interfaces_for(list).contains(&IFACE_SELECTION));
        let item = &list.children[0];
        assert!(interfaces_for(item).contains(&IFACE_ACTION));
    }

    #[test]
    fn toggle_multi_selected_and_description() {
        // Toggle button: role 62, checkable + checked + focusable.
        let toggle = A11yNode::new(
            1,
            Role::ToggleButton,
            "Preview",
            Rect::new(0.0, 0.0, 40.0, 30.0),
        )
        .state(A11yState {
            checked: true,
            ..Default::default()
        });
        assert_eq!(AtspiRole::from_role(Role::ToggleButton).value(), 62);
        assert_eq!(
            AtspiRole::from_role(Role::ToggleButton).name(),
            "toggle button"
        );
        let states = states_for(&toggle);
        for expected in [
            AtspiState::Checkable,
            AtspiState::Checked,
            AtspiState::Focusable,
        ] {
            assert!(states.contains(&expected), "missing {expected:?}");
        }
        assert!(toggle.is_focusable());
        assert!(interfaces_for(&toggle).contains(&IFACE_ACTION));
        // ...but Action is not served yet, so it must not be advertised.
        assert_eq!(
            served_interfaces_for(&toggle),
            vec![IFACE_ACCESSIBLE, IFACE_COMPONENT]
        );

        // Active sort header: selected push button keeps Selected.
        let sort = A11yNode::new(
            2,
            Role::Button,
            "Sort by Name",
            Rect::new(0.0, 0.0, 80.0, 30.0),
        )
        .state(A11yState {
            selected: true,
            ..Default::default()
        });
        assert!(states_for(&sort).contains(&AtspiState::Selected));

        // Multi-selectable file list; single-select list stays clean.
        let list = A11yNode::new(3, Role::List, "Files", Rect::new(0.0, 0.0, 400.0, 300.0)).state(
            A11yState {
                multi_selectable: true,
                ..Default::default()
            },
        );
        assert_eq!(AtspiState::MultiSelectable.value(), 18);
        assert!(states_for(&list).contains(&AtspiState::MultiSelectable));
        let single = A11yNode::new(4, Role::List, "Places", Rect::new(0.0, 0.0, 200.0, 300.0));
        assert!(!states_for(&single).contains(&AtspiState::MultiSelectable));

        // Value reaches the wire as Description; absent value is empty.
        let item = A11yNode::new(5, Role::ListItem, "a.txt", Rect::new(0.0, 0.0, 100.0, 30.0))
            .value("Text, 12 B");
        assert_eq!(
            get_description_reply(&item),
            Value::String("Text, 12 B".into())
        );
        assert_eq!(get_description_reply(&single), Value::String(String::new()));
    }

    #[test]
    fn extents_round_bounds() {
        let node = A11yNode::new(1, Role::Button, "Open", Rect::new(10.4, 20.6, 80.2, 29.5));
        assert_eq!(
            get_extents_reply(&node),
            Value::Struct(vec![
                Value::Int32(10),
                Value::Int32(21),
                Value::Int32(80),
                Value::Int32(30),
            ])
        );
    }

    #[test]
    fn action_text_value_selection_payloads() {
        // Action only for actionable (id + enabled) nodes.
        let btn = A11yNode::new(1, Role::Button, "Open", Rect::new(0.0, 0.0, 80.0, 30.0))
            .action_id("nav.open");
        assert_eq!(actions_for(&btn)[0].name, "click");
        assert!(served_interfaces_for(&btn).contains(&IFACE_ACTION));
        let reply = get_actions_reply(&btn);
        assert_eq!(reply.signature().unwrap(), "a(sss)");
        let bytes = encode_body(std::slice::from_ref(&reply), Endian::Little).unwrap();
        assert_eq!(
            decode_values("a(sss)", &bytes, Endian::Little).unwrap(),
            vec![reply]
        );
        let no_id = A11yNode::new(2, Role::Button, "Open", Rect::ZERO);
        assert!(actions_for(&no_id).is_empty());
        assert!(!served_interfaces_for(&no_id).contains(&IFACE_ACTION));
        let disabled = A11yNode::new(3, Role::CheckBox, "Hidden", Rect::ZERO)
            .action_id("toggle.hidden")
            .state(A11yState {
                disabled: true,
                ..Default::default()
            });
        assert!(actions_for(&disabled).is_empty());
        let toggle =
            A11yNode::new(4, Role::ToggleButton, "Preview", Rect::ZERO).action_id("top.preview");
        assert_eq!(actions_for(&toggle)[0].name, "toggle");

        // Text slicing in character offsets (multi-byte safe).
        assert_eq!(text_range("héllo", 1, 3), "él");
        assert_eq!(text_range("abc", 1, -1), "bc");
        assert_eq!(text_range("abc", 5, 9), "");
        assert_eq!(string_at_offset("foo bar baz", 5, 1), ("bar".into(), 4, 7));
        assert_eq!(string_at_offset("foo bar", 3, 0), (" ".into(), 3, 4));
        assert_eq!(string_at_offset("foo bar", 3, 3), ("foo bar".into(), 0, 7));
        assert_eq!(string_at_offset("", 0, 1), (String::new(), 0, 0));

        // Served interfaces: editable field, range, selection container.
        let field = A11yNode::new(5, Role::TextField, "Search", Rect::ZERO)
            .value("photo")
            .action_id("field.search");
        let ifaces = served_interfaces_for(&field);
        assert!(ifaces.contains(&IFACE_TEXT));
        assert!(ifaces.contains(&IFACE_EDITABLE_TEXT));
        assert_eq!(text_of(&field), "photo");
        let ro = A11yNode::new(6, Role::TextField, "Path", Rect::ZERO)
            .action_id("field.path")
            .state(A11yState {
                read_only: true,
                ..Default::default()
            });
        assert!(served_interfaces_for(&ro).contains(&IFACE_TEXT));
        assert!(!served_interfaces_for(&ro).contains(&IFACE_EDITABLE_TEXT));

        let bar = A11yNode::new(7, Role::ScrollBar, "Scroll", Rect::ZERO)
            .action_id("list.scroll")
            .range(crate::accessibility::RangeValue::new(0.25, 0.0, 1.0));
        assert!(served_interfaces_for(&bar).contains(&IFACE_VALUE));
        let bar_no_range = A11yNode::new(8, Role::ProgressBar, "Copy", Rect::ZERO);
        assert!(!served_interfaces_for(&bar_no_range).contains(&IFACE_VALUE));

        let list = A11yNode::new(9, Role::List, "Files", Rect::ZERO).action_id("list.files");
        assert!(served_interfaces_for(&list).contains(&IFACE_SELECTION));
        let list_no_id = A11yNode::new(10, Role::List, "Files", Rect::ZERO);
        assert!(!served_interfaces_for(&list_no_id).contains(&IFACE_SELECTION));
    }
    #[test]
    fn diff_events_cover_structure_state_text_selection_and_live() {
        use crate::accessibility::LiveRegion;
        let r = Rect::new(0.0, 0.0, 100.0, 24.0);
        let old = A11yNode::new(1, Role::Window, "CrabbyFiles", r).children(vec![
            A11yNode::new(2, Role::List, "Files", r)
                .action_id("list.files")
                .children(vec![
                    A11yNode::new(3, Role::ListItem, "a.txt", r)
                        .action_id("row:a")
                        .state(A11yState {
                            selected: true,
                            ..Default::default()
                        }),
                    A11yNode::new(4, Role::ListItem, "b.txt", r).action_id("row:b"),
                ]),
            A11yNode::new(5, Role::TextField, "Search", r)
                .action_id("field.search")
                .value("photo")
                .text_selection(5, 5),
            A11yNode::new(6, Role::StatusBar, "Ready", r)
                .action_id("status")
                .live(LiveRegion::Polite),
            A11yNode::new(7, Role::CheckBox, "Hidden", r).action_id("toggle.hidden"),
        ]);
        let new = A11yNode::new(1, Role::Window, "CrabbyFiles", r).children(vec![
            A11yNode::new(2, Role::List, "Files", r)
                .action_id("list.files")
                .children(vec![
                    A11yNode::new(3, Role::ListItem, "a.txt", r).action_id("row:a"),
                    A11yNode::new(4, Role::ListItem, "b.txt", r)
                        .action_id("row:b")
                        .state(A11yState {
                            selected: true,
                            focused: true,
                            ..Default::default()
                        }),
                    A11yNode::new(8, Role::ListItem, "c.txt", r).action_id("row:c"),
                ]),
            A11yNode::new(5, Role::TextField, "Search", r)
                .action_id("field.search")
                .value("photos")
                .text_selection(0, 6),
            A11yNode::new(6, Role::StatusBar, "3 items copied", r)
                .action_id("status")
                .live(LiveRegion::Polite),
        ]);
        let events = diff_events(Some(&old), Some(&new));
        let has = |member: &str, detail: &str| {
            events.iter().any(|e| {
                matches!(e,
                TreeEvent::Object { member: m, detail: d, .. } if *m == member && d == detail)
            })
        };
        // Added row + removed checkbox: cache + children-changed.
        assert!(events.contains(&TreeEvent::CacheAdd { node_id: 8 }));
        assert!(events.contains(&TreeEvent::CacheRemove { node_id: 7 }));
        assert!(has("ChildrenChanged", "add"));
        assert!(has("ChildrenChanged", "remove"));
        // Selection moved a -> b.
        assert!(has("StateChanged", "selected"));
        assert!(has("StateChanged", "focused"));
        assert!(has("SelectionChanged", ""));
        // Text insert with offsets, caret + selection.
        assert!(events.iter().any(|e| matches!(e,
            TreeEvent::Object { member: "TextChanged", detail, detail1: 5, detail2: 6, data: EventData::Text(s), .. }
            if detail == "insert" && s == "s")));
        assert!(has("TextCaretMoved", ""));
        assert!(has("TextSelectionChanged", ""));
        // Live announcement + name property change.
        assert!(has("Announcement", "3 items copied"));
        assert!(has("PropertyChange", "accessible-name"));
        // Identical snapshots and first publish are silent.
        assert!(diff_events(Some(&new), Some(&new)).is_empty());
        assert!(diff_events(None, Some(&new)).is_empty());
        assert!(diff_events(Some(&old), None).is_empty());
    }

    #[test]
    fn diff_renumbered_node_is_remove_plus_add() {
        let r = Rect::new(0.0, 0.0, 10.0, 10.0);
        let old = A11yNode::new(1, Role::Window, "W", r).children(vec![A11yNode::new(
            2,
            Role::Button,
            "Open",
            r,
        )
        .action_id("nav.open")]);
        let new = A11yNode::new(1, Role::Window, "W", r).children(vec![A11yNode::new(
            9,
            Role::Button,
            "Open",
            r,
        )
        .action_id("nav.open")]);
        let events = diff_events(Some(&old), Some(&new));
        assert!(events.contains(&TreeEvent::CacheRemove { node_id: 2 }));
        assert!(events.contains(&TreeEvent::CacheAdd { node_id: 9 }));
    }

    #[test]
    fn proof43_extents_and_selection_interfaces_are_honest() {
        // Non-finite / negative geometry never reaches AT as
        // saturated i32 extremes.
        let node = A11yNode::new(
            1,
            Role::Button,
            "B",
            Rect::new(f32::INFINITY, f32::NAN, -5.0, 10.0),
        );
        assert_eq!(
            get_extents_reply(&node),
            Value::Struct(vec![
                Value::Int32(0),
                Value::Int32(0),
                Value::Int32(0),
                Value::Int32(10),
            ])
        );
        // Selection is not advertised for an empty/invisible id
        // that no command can address.
        let list = A11yNode::new(2, Role::List, "L", Rect::ZERO).action_id("\u{200b}");
        assert!(!served_interfaces_for(&list).contains(&IFACE_SELECTION));
    }
}
