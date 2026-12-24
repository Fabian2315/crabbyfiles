//! AT-SPI2 runtime server: connects to the accessibility bus, embeds
//! with the registry, and serves the app's accessibility tree snapshot
//! over `org.a11y.atspi.Accessible` / `Component` / `Application` /
//! `Cache`, using the payload builders in [`crate::atspi`] and the
//! D-Bus client in `platform::dbus_client`. Unix only.
//!
//! Object model: `/org/a11y/atspi/accessible/root` is a synthesized
//! Application object; its single child is the tree's window node, and
//! every other node is `/org/a11y/atspi/accessible/<id>`. The app
//! publishes fresh snapshots through [`SharedTree`] whenever it redraws;
//! the server thread answers calls from the latest snapshot and emits
//! focus/state signals when the focused node changes.
//!
//! Discovery follows the usual toolkit path: `$AT_SPI_BUS_ADDRESS` if
//! set, else `org.a11y.Bus.GetAddress` on the session bus (respecting
//! `org.a11y.Status.IsEnabled` unless forced). No bus, no registry, or
//! accessibility disabled all degrade to "thread waits/retries quietly"
//! — the app must never fail because assistive tech is absent.
//!
//! Honest limits (see `docs/ACCESSIBILITY.md`):
//! - Only interfaces that actually answer are advertised:
//!   Accessible + Component everywhere, Application + Cache on the
//!   root, and Action/Text/EditableText/Value/Selection only on
//!   nodes that support them (see `atspi::served_interfaces_for`).
//!   Action/EditableText/Value/Selection/GrabFocus push
//!   `A11yCommand`s to the app, which routes them through the same
//!   paths as keyboard input; a `true` reply means "queued", and
//!   the next snapshot shows the result.
//! - Events come from a snapshot diff (`atspi::diff_events`):
//!   `ChildrenChanged`, `StateChanged`, `PropertyChange`,
//!   `TextChanged`/`TextCaretMoved`/`TextSelectionChanged`,
//!   `SelectionChanged`, `BoundsChanged`, `Announcement` for
//!   live-region nodes, `Cache` Add/RemoveAccessible, plus the
//!   legacy `Event.Focus:focus`. The first snapshot emits only
//!   `Cache.Ready`; clients discover it via `Cache.GetItems`.
//! - Node ids come from the app's tree builder and are only as stable
//!   as the tree shape; a structural change can renumber siblings.
//! - Extents are window coordinates for every `coord_type` (the app
//!   does not track its screen position yet), `GrabFocus` and the
//!   `Set*` component methods return `false`.
//! - Not yet verified against Orca/Accerciser; tested against a fake
//!   a11y bus in-process and the wire codec against a real
//!   `dbus-daemon`.

use crate::accessibility::{A11yCommand, A11yNode, A11yShared, Role, SelectMode};
use crate::atspi::{
    self, AtspiRole, AtspiState, EventData, TreeEvent, IFACE_ACCESSIBLE, IFACE_ACTION,
    IFACE_APPLICATION, IFACE_CACHE, IFACE_COMPONENT, IFACE_EDITABLE_TEXT, IFACE_SELECTION,
    IFACE_SOCKET, IFACE_TEXT, IFACE_VALUE, OBJECT_PATH_PREFIX, ROOT_OBJECT_PATH,
};
use platform::dbus::{Message, MessageType, Value, FLAG_NO_REPLY_EXPECTED};
use platform::dbus_client::{self, BusAddress, ClientError, Connection};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const IFACE_PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const IFACE_INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";
const IFACE_PEER: &str = "org.freedesktop.DBus.Peer";
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";

/// The latest accessibility tree snapshot plus the AT command
/// queue, shared between the app and the server thread. This is
/// [`A11yShared`]; the alias keeps the AT-SPI-era name working.
pub type SharedTree = A11yShared;

/// Server configuration. [`AtspiConfig::from_env`] is the normal path.
#[derive(Clone, Debug)]
pub struct AtspiConfig {
    /// Application name (root object's `Name`).
    pub app_name: String,
    /// `Application.ToolkitName` property.
    pub toolkit_name: String,
    /// `Application.Version` property.
    pub version: String,
    /// Explicit a11y-bus address; overrides discovery.
    pub a11y_address: Option<String>,
    /// Explicit session-bus address for discovery; overrides the env.
    pub session_address: Option<String>,
    /// Connect even if `org.a11y.Status.IsEnabled` is false.
    pub force: bool,
    /// Reconnect (with backoff) if the bus connection drops.
    pub reconnect: bool,
    /// Log connection problems to stderr.
    pub debug: bool,
}

fn env_flag_value(v: &str) -> bool {
    // Exact spellings only: padded/case-repaired values do not
    // enable force/debug.
    matches!(v, "1" | "true" | "yes" | "on")
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| env_flag_value(&v))
}

/// Exact bus address or nothing: a padded address is not
/// trim-repaired into a different endpoint than spelled.
fn env_address(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty() && s.trim() == s)
}

impl AtspiConfig {
    pub fn from_env(app_name: impl Into<String>) -> AtspiConfig {
        AtspiConfig {
            app_name: app_name.into(),
            toolkit_name: "crabby-ui".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            a11y_address: env_address(std::env::var("AT_SPI_BUS_ADDRESS").ok()),
            session_address: None,
            // Explicitly-off values (`=0`, `=false`, empty) must
            // not enable force/debug by mere presence.
            force: env_flag("CRABBY_A11Y_FORCE"),
            reconnect: true,
            debug: env_flag("CRABBY_A11Y_DEBUG"),
        }
    }
}

/// Handle to the server thread. Dropping it asks the thread to stop;
/// [`AtspiServerHandle::stop`] also joins it.
pub struct AtspiServerHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AtspiServerHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for AtspiServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Spawn the AT-SPI server thread serving `shared`.
pub fn spawn(config: AtspiConfig, shared: SharedTree) -> AtspiServerHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("atspi-server".to_string())
        .spawn(move || run(config, shared, thread_stop))
        .ok();
    AtspiServerHandle { stop, thread }
}

fn log(config: &AtspiConfig, message: &str) {
    if config.debug {
        eprintln!("crabbyfiles atspi: {message}");
    }
}

fn run(config: AtspiConfig, shared: SharedTree, stop: Arc<AtomicBool>) {
    let mut backoff = Duration::from_secs(1);
    while !stop.load(Ordering::SeqCst) {
        match serve_once(&config, &shared, &stop) {
            Ok(()) => break, // stopped cleanly
            Err(e) => {
                log(&config, &format!("{e}"));
                if !config.reconnect {
                    break;
                }
                // Interruptible backoff, capped.
                let mut waited = Duration::ZERO;
                while waited < backoff && !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(100));
                    waited += Duration::from_millis(100);
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// Resolve the a11y bus address: explicit/env address, else ask
/// `org.a11y.Bus` on the session bus.
fn discover_a11y_address(config: &AtspiConfig) -> Result<Vec<BusAddress>, ClientError> {
    if let Some(address) = &config.a11y_address {
        return dbus_client::parse_bus_addresses(address);
    }
    let session_addresses = match &config.session_address {
        Some(address) => dbus_client::parse_bus_addresses(address)?,
        None => dbus_client::session_bus_addresses()?,
    };
    let mut session = Connection::connect_any(&session_addresses)?;

    if !config.force {
        // Respect the desktop-wide accessibility switch when present.
        // A missing org.a11y.Bus service is not fatal here: GetAddress
        // below will surface the real error (or autostart it).
        if let Ok(values) = session.call(
            Some("org.a11y.Bus"),
            "/org/a11y/bus",
            Some(IFACE_PROPERTIES),
            "Get",
            &[
                Value::String("org.a11y.Status".to_string()),
                Value::String("IsEnabled".to_string()),
            ],
        ) {
            if let Some(Value::Variant { value, .. }) = values.into_iter().next() {
                if *value == Value::Bool(false) {
                    return Err(ClientError::Unsupported(
                        "accessibility is disabled (org.a11y.Status.IsEnabled=false); \
                         set CRABBY_A11Y_FORCE=1 to connect anyway"
                            .into(),
                    ));
                }
            }
        }
    }

    let values = session.call(
        Some("org.a11y.Bus"),
        "/org/a11y/bus",
        Some("org.a11y.Bus"),
        "GetAddress",
        &[],
    )?;
    match values.into_iter().next() {
        Some(Value::String(address)) => dbus_client::parse_bus_addresses(&address),
        other => Err(ClientError::Codec(platform::dbus::Error::InvalidMessage(
            format!("org.a11y.Bus.GetAddress reply was {other:?}, expected a string"),
        ))),
    }
}

fn root_ref(bus_name: &str) -> Value {
    Value::Struct(vec![
        Value::String(bus_name.to_string()),
        Value::ObjectPath(ROOT_OBJECT_PATH.to_string()),
    ])
}

/// One connection's lifetime: connect, embed, serve until stop/drop.
fn serve_once(
    config: &AtspiConfig,
    shared: &SharedTree,
    stop: &AtomicBool,
) -> Result<(), ClientError> {
    let addresses = discover_a11y_address(config)?;
    let mut conn = Connection::connect_any(&addresses)?;
    let bus_name = conn.unique_name().to_string();
    log(config, &format!("connected to a11y bus as {bus_name}"));

    // Embed with the registry so the desktop object lists us as a
    // child; the reply is the desktop (parent) reference. Failure is
    // non-fatal: clients that know our bus name can still query us.
    let desktop_ref = match conn.call(
        Some("org.a11y.atspi.Registry"),
        ROOT_OBJECT_PATH,
        Some(IFACE_SOCKET),
        "Embed",
        &[root_ref(&bus_name)],
    ) {
        Ok(values) => match values.into_iter().next() {
            Some(value @ Value::Struct(_)) => value,
            _ => atspi::null_ref(),
        },
        Err(e) => {
            log(
                config,
                &format!("registry Embed failed ({e}); serving unembedded"),
            );
            atspi::null_ref()
        }
    };

    // Cache v2: tell clients the cache is ready to query.
    let _ = conn.send_signal(ROOT_OBJECT_PATH, IFACE_CACHE, "Ready", &[]);

    let mut last_version = u64::MAX;
    let mut last_tree: Option<A11yNode> = None;
    while !stop.load(Ordering::SeqCst) {
        match conn.recv_message(Duration::from_millis(200))? {
            Some(message) => {
                if message.message_type == MessageType::MethodCall {
                    let (tree, _) = shared.snapshot();
                    let reply = dispatch(
                        config,
                        tree.as_ref(),
                        &bus_name,
                        &desktop_ref,
                        &message,
                        Some(shared),
                    );
                    if message.flags & FLAG_NO_REPLY_EXPECTED == 0 {
                        if let Some(reply) = reply {
                            let serial = conn.next_serial();
                            let destination = message.fields.sender.as_deref();
                            let out = match reply {
                                Reply::Values(values) => Message::method_return(
                                    serial,
                                    message.serial,
                                    destination,
                                    &values,
                                ),
                                Reply::Error(name, text) => {
                                    Message::error(serial, message.serial, destination, name, &text)
                                }
                            };
                            match out {
                                Ok(out) => conn.send(&out)?,
                                Err(e) => log(config, &format!("building reply failed: {e}")),
                            }
                        }
                    }
                }
                // Signals/replies addressed to us need no action.
            }
            None => {}
        }

        // Events from snapshot diffs (children/state/property/
        // text/selection/bounds/announcement/cache + legacy focus).
        let (tree, version) = shared.snapshot();
        if version != last_version {
            last_version = version;
            let events = atspi::diff_events(last_tree.as_ref(), tree.as_ref());
            if !events.is_empty() {
                emit_tree_events(
                    &mut conn,
                    config,
                    tree.as_ref(),
                    &bus_name,
                    &desktop_ref,
                    &events,
                );
            }
            last_tree = tree;
        }
    }
    Ok(())
}

/// AT-SPI event signal arguments: `(s detail, i detail1, i detail2,
/// v any_data, (so) source)`.
fn event_args(detail: &str, detail1: i32, bus_name: &str, id: u64) -> Vec<Value> {
    vec![
        Value::String(detail.to_string()),
        Value::Int32(detail1),
        Value::Int32(0),
        Value::variant(Value::Int32(0)).expect("variant"),
        atspi::object_ref(bus_name, id),
    ]
}

/// Emit diff events on the wire. Object events use the standard
/// `(s i i v (so))` signature; `StateChanged:focused` gaining
/// focus also emits the legacy `Event.Focus:focus` Orca listens
/// for. Cache events go on the root object.
fn emit_tree_events(
    conn: &mut Connection,
    config: &AtspiConfig,
    tree: Option<&A11yNode>,
    bus_name: &str,
    desktop_ref: &Value,
    events: &[TreeEvent],
) {
    for event in events {
        match event {
            TreeEvent::Object {
                node_id,
                member,
                detail,
                detail1,
                detail2,
                data,
            } => {
                let any_data = match data {
                    EventData::None => Value::Int32(0),
                    EventData::Int(v) => Value::Int32(*v),
                    EventData::Double(v) => Value::Double(*v),
                    EventData::Text(s) => Value::String(s.clone()),
                    EventData::Ref(id) => atspi::object_ref(bus_name, *id),
                    EventData::Bounds(x, y, w, h) => Value::Struct(vec![
                        Value::Int32(*x),
                        Value::Int32(*y),
                        Value::Int32(*w),
                        Value::Int32(*h),
                    ]),
                };
                let args = vec![
                    Value::String(detail.clone()),
                    Value::Int32(*detail1),
                    Value::Int32(*detail2),
                    Value::variant(any_data).expect("event any_data variant"),
                    atspi::object_ref(bus_name, *node_id),
                ];
                let _ = conn.send_signal(
                    &atspi::object_path(*node_id),
                    "org.a11y.atspi.Event.Object",
                    member,
                    &args,
                );
                if *member == "StateChanged" && detail == "focused" && *detail1 == 1 {
                    let _ = conn.send_signal(
                        &atspi::object_path(*node_id),
                        "org.a11y.atspi.Event.Focus",
                        "focus",
                        &event_args("", 0, bus_name, *node_id),
                    );
                }
            }
            TreeEvent::CacheAdd { node_id } => {
                // AddAccessible carries the full cache item struct,
                // built exactly as Cache.GetItems builds it.
                if let Some(item) = tree.and_then(|t| {
                    let ctx = Ctx {
                        config,
                        tree: Some(t),
                        bus_name,
                        desktop_ref,
                        shared: None,
                    };
                    ctx.cache_item_for(*node_id)
                }) {
                    let _ =
                        conn.send_signal(ROOT_OBJECT_PATH, IFACE_CACHE, "AddAccessible", &[item]);
                }
            }
            TreeEvent::CacheRemove { node_id } => {
                let _ = conn.send_signal(
                    ROOT_OBJECT_PATH,
                    IFACE_CACHE,
                    "RemoveAccessible",
                    &[atspi::object_ref(bus_name, *node_id)],
                );
            }
        }
    }
}

/// The deepest focused node (the window node is always "focused" in
/// our tree, so prefer any focused descendant over it). Test helper
/// now that focus events come from the snapshot diff.
#[cfg(test)]
fn focused_node_id(root: &A11yNode) -> Option<u64> {
    fn walk(node: &A11yNode, depth: usize, best: &mut Option<(usize, u64)>) {
        if node.state.focused && best.map_or(true, |(d, _)| depth >= d) {
            *best = Some((depth, node.id));
        }
        for child in &node.children {
            walk(child, depth + 1, best);
        }
    }
    let mut best = None;
    walk(root, 0, &mut best);
    best.map(|(_, id)| id)
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

enum Reply {
    Values(Vec<Value>),
    Error(&'static str, String),
}

fn err(name: &'static str, message: impl Into<String>) -> Reply {
    Reply::Error(name, message.into())
}

/// What a served object path resolves to.
enum Target<'a> {
    /// The synthesized Application root.
    Root,
    /// A tree node, its parent node (None for the window, whose parent
    /// is the root object), and its index within the parent.
    Node {
        node: &'a A11yNode,
        parent: Option<&'a A11yNode>,
        index: i32,
    },
}

fn find_node<'a>(
    node: &'a A11yNode,
    parent: Option<&'a A11yNode>,
    index: i32,
    id: u64,
) -> Option<Target<'a>> {
    if node.id == id {
        return Some(Target::Node {
            node,
            parent,
            index,
        });
    }
    for (i, child) in node.children.iter().enumerate() {
        if let Some(found) = find_node(child, Some(node), i as i32, id) {
            return Some(found);
        }
    }
    None
}

fn resolve<'a>(tree: Option<&'a A11yNode>, path: &str) -> Option<Target<'a>> {
    if path == ROOT_OBJECT_PATH {
        return Some(Target::Root);
    }
    let id_text = path.strip_prefix(OBJECT_PATH_PREFIX)?.strip_prefix('/')?;
    // Canonical decimal only: `+1` / `001` must not alias node 1.
    if id_text.is_empty()
        || !id_text.bytes().all(|b| b.is_ascii_digit())
        || (id_text.len() > 1 && id_text.starts_with('0'))
    {
        return None;
    }
    let id: u64 = id_text.parse().ok()?;
    find_node(tree?, None, 0, id)
}

/// Interfaces we actually serve (no silent advertising).
fn served_interfaces(target: &Target) -> Vec<&'static str> {
    match target {
        Target::Root => vec![
            IFACE_ACCESSIBLE,
            IFACE_COMPONENT,
            IFACE_APPLICATION,
            IFACE_CACHE,
        ],
        Target::Node { node, .. } => atspi::served_interfaces_for(node),
    }
}

fn locale() -> String {
    locale_from(std::env::var("LANG").ok().as_deref())
}

/// Validate a `LANG` value before reporting it to AT: a hostile
/// or malformed locale (format chars, slashes, controls) falls
/// back to `en_US` instead of being echoed verbatim.
fn locale_from(lang: Option<&str>) -> String {
    // Exact POSIX grammar `lang[_territory][.codeset][@modifier]`
    // judged whole: a malformed codeset/modifier/segment is not
    // dropped to repair the rest into a trusted locale.
    let Some(lang) = lang else {
        return "en_US".to_string();
    };
    let fallback = || "en_US".to_string();
    let (rest, modifier) = match lang.split_once('@') {
        Some((rest, modifier)) => (rest, Some(modifier)),
        None => (lang, None),
    };
    if modifier
        .is_some_and(|m| m.is_empty() || m.len() > 20 || !m.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return fallback();
    }
    let (base, codeset) = match rest.split_once('.') {
        Some((base, codeset)) => (base, Some(codeset)),
        None => (rest, None),
    };
    if codeset.is_some_and(|c| {
        c.is_empty()
            || c.len() > 20
            || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || c.starts_with('-')
            || c.ends_with('-')
    }) {
        return fallback();
    }
    let mut segments = base.split('_');
    let language = segments.next().unwrap_or_default();
    let territory = segments.next();
    if segments.next().is_some()
        || !(2..=8).contains(&language.len())
        || !language.bytes().all(|b| b.is_ascii_lowercase())
        || territory.is_some_and(|t| {
            !((t.len() == 2 && t.bytes().all(|b| b.is_ascii_uppercase()))
                || (t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit())))
        })
    {
        return fallback();
    }
    match modifier {
        Some(m) => format!("{base}_{m}"),
        None => base.to_string(),
    }
}

/// Answer one method call from a tree snapshot. Pure apart from
/// reading `LANG`/machine-id, so it is unit-testable without a bus.
fn dispatch(
    config: &AtspiConfig,
    tree: Option<&A11yNode>,
    bus_name: &str,
    desktop_ref: &Value,
    message: &Message,
    shared: Option<&A11yShared>,
) -> Option<Reply> {
    let path = message.fields.path.as_deref().unwrap_or("");
    let interface = message.fields.interface.as_deref().unwrap_or("");
    let member = message.fields.member.as_deref().unwrap_or("");
    let args = match message.body_values() {
        Ok(args) => args,
        Err(e) => return Some(err(ERR_INVALID_ARGS, format!("undecodable body: {e}"))),
    };
    let target = match resolve(tree, path) {
        Some(target) => target,
        None => {
            return Some(err(
                ERR_UNKNOWN_OBJECT,
                format!("no accessible object at {path}"),
            ))
        }
    };
    let ctx = Ctx {
        config,
        tree,
        bus_name,
        desktop_ref,
        shared,
    };
    Some(match interface {
        IFACE_ACCESSIBLE => ctx.accessible(&target, member, &args),
        IFACE_COMPONENT => ctx.component(&target, member, &args),
        IFACE_ACTION => ctx.action(&target, member, &args),
        IFACE_TEXT => ctx.text(&target, member, &args),
        IFACE_EDITABLE_TEXT => ctx.editable_text(&target, member, &args),
        IFACE_VALUE => ctx.value_iface(&target, member, &args),
        IFACE_SELECTION => ctx.selection(&target, member, &args),
        IFACE_APPLICATION => ctx.application(&target, member, &args),
        IFACE_CACHE => ctx.cache(&target, member),
        IFACE_PROPERTIES => ctx.properties(&target, member, &args),
        IFACE_INTROSPECTABLE => match member {
            "Introspect" => Reply::Values(vec![Value::String(introspection_xml(&target))]),
            _ => err(ERR_UNKNOWN_METHOD, format!("{interface}.{member}")),
        },
        IFACE_PEER => match member {
            "Ping" => Reply::Values(vec![]),
            "GetMachineId" => Reply::Values(vec![Value::String(machine_id())]),
            _ => err(ERR_UNKNOWN_METHOD, format!("{interface}.{member}")),
        },
        _ => err(ERR_UNKNOWN_METHOD, format!("{interface}.{member}")),
    })
}

fn machine_id() -> String {
    std::fs::read_to_string("/etc/machine-id")
        .map(|s| parse_machine_id(&s))
        .unwrap_or_default()
}

/// `/etc/machine-id` is 32 hex chars; anything else (extra
/// lines, format chars) is not echoed to AT peers.
fn parse_machine_id(text: &str) -> String {
    // Writer form only: 32 lowercase hex chars, optionally one
    // trailing LF. Padding/CRLF/uppercase is not repaired.
    let id = text.strip_suffix('\n').unwrap_or(text);
    if id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        id.to_string()
    } else {
        String::new()
    }
}

struct Ctx<'a> {
    config: &'a AtspiConfig,
    tree: Option<&'a A11yNode>,
    bus_name: &'a str,
    desktop_ref: &'a Value,
    /// Command sink for Action/EditableText/Value/Selection/
    /// GrabFocus. `None` in pure dispatch tests that do not
    /// exercise commands; command methods then return `false`.
    shared: Option<&'a A11yShared>,
}

impl Ctx<'_> {
    fn name_of(&self, target: &Target) -> String {
        match target {
            Target::Root => self.config.app_name.clone(),
            Target::Node { node, .. } => node.name.clone(),
        }
    }

    fn child_count(&self, target: &Target) -> i32 {
        match target {
            Target::Root => i32::from(self.tree.is_some()),
            Target::Node { node, .. } => node.children.len() as i32,
        }
    }

    fn parent_ref(&self, target: &Target) -> Value {
        match target {
            Target::Root => self.desktop_ref.clone(),
            Target::Node { parent, .. } => match parent {
                Some(parent) => atspi::object_ref(self.bus_name, parent.id),
                None => root_ref(self.bus_name),
            },
        }
    }

    fn children_refs(&self, target: &Target) -> Value {
        match target {
            Target::Root => Value::array(
                "(so)",
                self.tree
                    .map(|window| vec![atspi::object_ref(self.bus_name, window.id)])
                    .unwrap_or_default(),
            ),
            Target::Node { node, .. } => atspi::get_children_reply(node, self.bus_name),
        }
    }

    fn child_at(&self, target: &Target, index: i32) -> Option<Value> {
        match target {
            Target::Root => match (index, self.tree) {
                (0, Some(window)) => Some(atspi::object_ref(self.bus_name, window.id)),
                _ => None,
            },
            Target::Node { node, .. } => {
                atspi::get_child_at_index_reply(node, self.bus_name, index)
            }
        }
    }

    fn bounds(&self, target: &Target) -> (i32, i32, i32, i32) {
        let node = match target {
            Target::Root => self.tree,
            Target::Node { node, .. } => Some(*node),
        };
        match node {
            Some(node) => (
                node.bounds.x().round() as i32,
                node.bounds.y().round() as i32,
                node.bounds.width().round() as i32,
                node.bounds.height().round() as i32,
            ),
            None => (0, 0, 0, 0),
        }
    }

    fn accessible(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        match member {
            "GetRole" => Reply::Values(vec![match target {
                Target::Root => Value::UInt32(AtspiRole::Application.value()),
                Target::Node { node, .. } => atspi::get_role_reply(node),
            }]),
            "GetRoleName" | "GetLocalizedRoleName" => Reply::Values(vec![match target {
                Target::Root => Value::String(AtspiRole::Application.name().to_string()),
                Target::Node { node, .. } => atspi::get_role_name_reply(node),
            }]),
            "GetChildren" => Reply::Values(vec![self.children_refs(target)]),
            "GetChildAtIndex" => match args.first() {
                Some(Value::Int32(index)) => match self.child_at(target, *index) {
                    Some(value) => Reply::Values(vec![value]),
                    None => err(
                        ERR_INVALID_ARGS,
                        format!("child index {index} out of range"),
                    ),
                },
                _ => err(ERR_INVALID_ARGS, "GetChildAtIndex expects (i)"),
            },
            "GetIndexInParent" => Reply::Values(vec![Value::Int32(match target {
                Target::Root => 0,
                Target::Node { index, .. } => *index,
            })]),
            "GetRelationSet" => Reply::Values(vec![Value::array("(ua(so))", vec![])]),
            "GetState" => Reply::Values(vec![match target {
                Target::Root => Value::array(
                    "u",
                    [
                        AtspiState::Enabled,
                        AtspiState::Sensitive,
                        AtspiState::Showing,
                        AtspiState::Visible,
                    ]
                    .iter()
                    .map(|s| Value::UInt32(s.value()))
                    .collect(),
                ),
                Target::Node { node, .. } => atspi::get_state_reply(node),
            }]),
            "GetAttributes" => Reply::Values(vec![match target {
                Target::Root => Value::dict("s", "s", vec![]),
                Target::Node { node, .. } => atspi::get_attributes_reply(node),
            }]),
            "GetApplication" => Reply::Values(vec![root_ref(self.bus_name)]),
            "GetInterfaces" => Reply::Values(vec![Value::array(
                "s",
                served_interfaces(target)
                    .into_iter()
                    .map(|iface| Value::String(iface.to_string()))
                    .collect(),
            )]),
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_ACCESSIBLE}.{member}")),
        }
    }

    fn component(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        let (x, y, w, h) = self.bounds(target);
        match member {
            "GetExtents" => Reply::Values(vec![match target {
                Target::Node { node, .. } => atspi::get_extents_reply(node),
                Target::Root => Value::Struct(vec![
                    Value::Int32(x),
                    Value::Int32(y),
                    Value::Int32(w),
                    Value::Int32(h),
                ]),
            }]),
            "GetPosition" => {
                Reply::Values(vec![Value::Struct(vec![Value::Int32(x), Value::Int32(y)])])
            }
            "GetSize" => Reply::Values(vec![Value::Struct(vec![Value::Int32(w), Value::Int32(h)])]),
            "Contains" => match (args.first(), args.get(1)) {
                (Some(Value::Int32(px)), Some(Value::Int32(py))) => {
                    Reply::Values(vec![Value::Bool(
                        *px >= x && *px < x + w && *py >= y && *py < y + h,
                    )])
                }
                _ => err(ERR_INVALID_ARGS, "Contains expects (iiu)"),
            },
            "GetAccessibleAtPoint" => match (args.first(), args.get(1)) {
                (Some(Value::Int32(px)), Some(Value::Int32(py))) => {
                    let start = match target {
                        Target::Root => self.tree,
                        Target::Node { node, .. } => Some(*node),
                    };
                    let found = start.and_then(|node| deepest_at(node, *px as f32, *py as f32));
                    Reply::Values(vec![match found {
                        Some(node) => atspi::object_ref(self.bus_name, node.id),
                        None => atspi::null_ref(),
                    }])
                }
                _ => err(ERR_INVALID_ARGS, "GetAccessibleAtPoint expects (iiu)"),
            },
            "GetLayer" => Reply::Values(vec![Value::UInt32(match target {
                Target::Root => 7, // WINDOW
                Target::Node { node, .. } => match node.role {
                    Role::Window | Role::Dialog => 7,
                    _ => 3, // WIDGET
                },
            })]),
            "GetMDIZOrder" => Reply::Values(vec![Value::Int32(0)]),
            "GetAlpha" => Reply::Values(vec![Value::Double(1.0)]),
            // GrabFocus/ScrollTo queue a Focus command for nodes
            // with a stable id (the app moves keyboard focus and
            // scrolls the row into view, as Tab/arrows do).
            "GrabFocus" | "ScrollTo" => Reply::Values(vec![Value::Bool(self.queue_focus(target))]),
            // Geometry is the app's layout; AT cannot move it.
            "SetExtents" | "SetPosition" | "SetSize" => Reply::Values(vec![Value::Bool(false)]),
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_COMPONENT}.{member}")),
        }
    }

    fn application(&self, target: &Target, member: &str, _args: &[Value]) -> Reply {
        if !matches!(target, Target::Root) {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_APPLICATION} is only on the root object"),
            );
        }
        match member {
            "GetLocale" => Reply::Values(vec![Value::String(locale())]),
            "GetId" => Reply::Values(vec![Value::Int32(std::process::id() as i32)]),
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_APPLICATION}.{member}")),
        }
    }

    fn cache(&self, target: &Target, member: &str) -> Reply {
        if !matches!(target, Target::Root) || member != "GetItems" {
            return err(ERR_UNKNOWN_METHOD, format!("{IFACE_CACHE}.{member}"));
        }
        let mut items = vec![self.cache_item_root()];
        if let Some(window) = self.tree {
            self.cache_items(window, None, 0, &mut items);
        }
        Reply::Values(vec![Value::array("((so)(so)(so)iiassusau)", items)])
    }

    fn cache_item_root(&self) -> Value {
        Value::Struct(vec![
            root_ref(self.bus_name),
            root_ref(self.bus_name),
            self.desktop_ref.clone(),
            Value::Int32(0),
            Value::Int32(self.child_count(&Target::Root)),
            Value::array(
                "s",
                served_interfaces(&Target::Root)
                    .into_iter()
                    .map(|i| Value::String(i.to_string()))
                    .collect(),
            ),
            Value::String(self.config.app_name.clone()),
            Value::UInt32(AtspiRole::Application.value()),
            Value::String(String::new()),
            Value::array(
                "u",
                [
                    AtspiState::Enabled,
                    AtspiState::Sensitive,
                    AtspiState::Showing,
                    AtspiState::Visible,
                ]
                .iter()
                .map(|s| Value::UInt32(s.value()))
                .collect(),
            ),
        ])
    }

    fn cache_item(&self, node: &A11yNode, parent: Option<&A11yNode>, index: i32) -> Value {
        let target = Target::Node {
            node,
            parent,
            index,
        };
        Value::Struct(vec![
            atspi::object_ref(self.bus_name, node.id),
            root_ref(self.bus_name),
            self.parent_ref(&target),
            Value::Int32(index),
            Value::Int32(node.children.len() as i32),
            Value::array(
                "s",
                served_interfaces(&target)
                    .into_iter()
                    .map(|i| Value::String(i.to_string()))
                    .collect(),
            ),
            Value::String(node.name.clone()),
            atspi::get_role_reply(node),
            atspi::get_description_reply(node),
            atspi::get_state_reply(node),
        ])
    }

    /// Cache item for one node id in the current tree (the
    /// `AddAccessible` payload), or `None` if it already vanished.
    fn cache_item_for(&self, id: u64) -> Option<Value> {
        fn find<'a>(
            node: &'a A11yNode,
            parent: Option<&'a A11yNode>,
            index: i32,
            id: u64,
        ) -> Option<(&'a A11yNode, Option<&'a A11yNode>, i32)> {
            if node.id == id {
                return Some((node, parent, index));
            }
            node.children
                .iter()
                .enumerate()
                .find_map(|(i, c)| find(c, Some(node), i as i32, id))
        }
        let (node, parent, index) = find(self.tree?, None, 0, id)?;
        Some(self.cache_item(node, parent, index))
    }

    fn cache_items(
        &self,
        node: &A11yNode,
        parent: Option<&A11yNode>,
        index: i32,
        out: &mut Vec<Value>,
    ) {
        out.push(self.cache_item(node, parent, index));
        for (i, child) in node.children.iter().enumerate() {
            self.cache_items(child, Some(node), i as i32, out);
        }
    }

    fn node_of<'t>(&self, target: &Target<'t>) -> Option<&'t A11yNode> {
        match target {
            Target::Node { node, .. } => Some(node),
            Target::Root => None,
        }
    }

    fn queue(&self, command: A11yCommand) -> bool {
        match self.shared {
            Some(shared) => {
                shared.push_command(command);
                true
            }
            None => false,
        }
    }

    fn queue_focus(&self, target: &Target) -> bool {
        match self.node_of(target).and_then(|n| n.action_id.clone()) {
            Some(action_id)
                if self
                    .node_of(target)
                    .map(|n| n.is_focusable())
                    .unwrap_or(false) =>
            {
                self.queue(A11yCommand::Focus { action_id })
            }
            _ => false,
        }
    }

    fn action(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        let Some(node) = self.node_of(target) else {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_ACTION} is not on the root"),
            );
        };
        let actions = atspi::actions_for(node);
        let index = match args.first() {
            Some(Value::Int32(i)) => *i,
            _ => -1,
        };
        let at = |i: i32| usize::try_from(i).ok().and_then(|i| actions.get(i));
        match member {
            "GetActions" => Reply::Values(vec![atspi::get_actions_reply(node)]),
            "GetName" | "GetLocalizedName" => match at(index) {
                Some(a) => Reply::Values(vec![Value::String(a.name.to_string())]),
                None => err(
                    ERR_INVALID_ARGS,
                    format!("action index {index} out of range"),
                ),
            },
            "GetDescription" => match at(index) {
                Some(a) => Reply::Values(vec![Value::String(a.description.to_string())]),
                None => err(
                    ERR_INVALID_ARGS,
                    format!("action index {index} out of range"),
                ),
            },
            "GetKeyBinding" => match at(index) {
                Some(a) => Reply::Values(vec![Value::String(a.keybinding.to_string())]),
                None => err(
                    ERR_INVALID_ARGS,
                    format!("action index {index} out of range"),
                ),
            },
            "DoAction" => {
                let ok = at(index).is_some()
                    && node
                        .action_id
                        .clone()
                        .map(|action_id| self.queue(A11yCommand::Activate { action_id }))
                        .unwrap_or(false);
                Reply::Values(vec![Value::Bool(ok)])
            }
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_ACTION}.{member}")),
        }
    }

    fn text(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        let Some(node) = self.node_of(target) else {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_TEXT} is not on the root"),
            );
        };
        if node.role != Role::TextField {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_TEXT} only on text fields"),
            );
        }
        let text = atspi::text_of(node);
        let char_count = text.chars().count() as i32;
        let int_arg = |i: usize| match args.get(i) {
            Some(Value::Int32(v)) => Some(*v),
            _ => None,
        };
        let uint_arg = |i: usize| match args.get(i) {
            Some(Value::UInt32(v)) => Some(*v),
            _ => None,
        };
        let (sel_start, sel_end) = node
            .text_selection
            .map(|(a, b)| (a as i32, b as i32))
            .unwrap_or((char_count, char_count));
        match member {
            "GetText" => match (int_arg(0), int_arg(1)) {
                (Some(start), Some(end)) => {
                    Reply::Values(vec![Value::String(atspi::text_range(&text, start, end))])
                }
                _ => err(ERR_INVALID_ARGS, "GetText expects (ii)"),
            },
            "GetCharacterAtOffset" => match int_arg(0) {
                Some(offset) => Reply::Values(vec![Value::String(atspi::text_range(
                    &text,
                    offset,
                    offset + 1,
                ))]),
                None => err(ERR_INVALID_ARGS, "GetCharacterAtOffset expects (i)"),
            },
            "GetStringAtOffset" | "GetTextAtOffset" => match (int_arg(0), uint_arg(1)) {
                (Some(offset), Some(granularity)) => {
                    let (s, start, end) = atspi::string_at_offset(&text, offset, granularity);
                    Reply::Values(vec![
                        Value::String(s),
                        Value::Int32(start),
                        Value::Int32(end),
                    ])
                }
                _ => err(ERR_INVALID_ARGS, "GetStringAtOffset expects (iu)"),
            },
            // Deprecated before/after variants: text before/after the
            // unit at offset (word granularity approximation).
            "GetTextBeforeOffset" | "GetTextAfterOffset" => match (int_arg(0), uint_arg(1)) {
                (Some(offset), Some(granularity)) => {
                    let (_, start, end) = atspi::string_at_offset(&text, offset, granularity);
                    let (s, a, b) = if member == "GetTextBeforeOffset" {
                        (atspi::text_range(&text, 0, start), 0, start)
                    } else {
                        (atspi::text_range(&text, end, -1), end, char_count)
                    };
                    Reply::Values(vec![Value::String(s), Value::Int32(a), Value::Int32(b)])
                }
                _ => err(ERR_INVALID_ARGS, "GetTextBefore/AfterOffset expects (iu)"),
            },
            "SetCaretOffset" => match int_arg(0) {
                Some(offset) => {
                    let offset = offset.clamp(0, char_count) as usize;
                    let ok = node
                        .action_id
                        .clone()
                        .map(|action_id| {
                            self.queue(A11yCommand::SetTextSelection {
                                action_id,
                                start: offset,
                                end: offset,
                            })
                        })
                        .unwrap_or(false);
                    Reply::Values(vec![Value::Bool(ok)])
                }
                None => err(ERR_INVALID_ARGS, "SetCaretOffset expects (i)"),
            },
            "GetNSelections" => Reply::Values(vec![Value::Int32(i32::from(sel_start != sel_end))]),
            "GetSelection" => Reply::Values(vec![Value::Int32(sel_start), Value::Int32(sel_end)]),
            "AddSelection" | "SetSelection" => {
                // SetSelection(selection_num, start, end);
                // AddSelection(start, end). Single-selection fields:
                // both replace the one selection.
                let pair = if member == "SetSelection" {
                    (int_arg(1), int_arg(2))
                } else {
                    (int_arg(0), int_arg(1))
                };
                match pair {
                    (Some(start), Some(end)) => {
                        let ok = node
                            .action_id
                            .clone()
                            .map(|action_id| {
                                self.queue(A11yCommand::SetTextSelection {
                                    action_id,
                                    start: start.clamp(0, char_count) as usize,
                                    end: end.clamp(0, char_count) as usize,
                                })
                            })
                            .unwrap_or(false);
                        Reply::Values(vec![Value::Bool(ok)])
                    }
                    _ => err(ERR_INVALID_ARGS, "selection expects offsets"),
                }
            }
            "RemoveSelection" => {
                let ok = node
                    .action_id
                    .clone()
                    .map(|action_id| {
                        self.queue(A11yCommand::SetTextSelection {
                            action_id,
                            start: sel_end as usize,
                            end: sel_end as usize,
                        })
                    })
                    .unwrap_or(false);
                Reply::Values(vec![Value::Bool(ok)])
            }
            "GetCharacterExtents" | "GetRangeExtents" => {
                // No per-glyph geometry in the tree: report the
                // field's extents (better than failing magnifiers
                // outright, documented in ACCESSIBILITY.md).
                Reply::Values(vec![atspi::get_extents_reply(node)])
            }
            "GetOffsetAtPoint" => Reply::Values(vec![Value::Int32(sel_end)]),
            "GetAttributeValue" => Reply::Values(vec![Value::String(String::new())]),
            "GetAttributes" => Reply::Values(vec![
                Value::dict("s", "s", vec![]),
                Value::Int32(0),
                Value::Int32(char_count),
            ]),
            "GetDefaultAttributes" => Reply::Values(vec![Value::dict("s", "s", vec![])]),
            "ScrollSubstringTo" | "ScrollSubstringToPoint" => {
                Reply::Values(vec![Value::Bool(self.queue_focus(target))])
            }
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_TEXT}.{member}")),
        }
    }

    fn editable_text(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        let Some(node) = self.node_of(target) else {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_EDITABLE_TEXT} is not on the root"),
            );
        };
        if node.role != Role::TextField || node.state.read_only || !node.is_actionable() {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_EDITABLE_TEXT} only on editable fields"),
            );
        }
        let action_id = node.action_id.clone().unwrap_or_default();
        let text = atspi::text_of(node);
        let set_text = |ctx: &Self, new_text: String| {
            Reply::Values(vec![Value::Bool(ctx.queue(A11yCommand::SetText {
                action_id: action_id.clone(),
                text: new_text,
            }))])
        };
        match member {
            "SetTextContents" => match args.first() {
                Some(Value::String(s)) => set_text(self, s.clone()),
                _ => err(ERR_INVALID_ARGS, "SetTextContents expects (s)"),
            },
            "InsertText" => match (args.first(), args.get(1)) {
                (Some(Value::Int32(pos)), Some(Value::String(insert))) => {
                    let chars: Vec<char> = text.chars().collect();
                    let pos = (*pos).clamp(0, chars.len() as i32) as usize;
                    let mut out: String = chars[..pos].iter().collect();
                    out.push_str(insert);
                    out.extend(&chars[pos..]);
                    set_text(self, out)
                }
                _ => err(ERR_INVALID_ARGS, "InsertText expects (isi)"),
            },
            "DeleteText" => match (args.first(), args.get(1)) {
                (Some(Value::Int32(start)), Some(Value::Int32(end))) => {
                    let chars: Vec<char> = text.chars().collect();
                    let start = (*start).clamp(0, chars.len() as i32) as usize;
                    let end = (*end).clamp(start as i32, chars.len() as i32) as usize;
                    let out: String = chars[..start].iter().chain(chars[end..].iter()).collect();
                    set_text(self, out)
                }
                _ => err(ERR_INVALID_ARGS, "DeleteText expects (ii)"),
            },
            // Clipboard access lives in the app/window layer, not
            // the server thread; say so instead of faking a copy.
            "CopyText" | "CutText" | "PasteText" => Reply::Values(vec![Value::Bool(false)]),
            _ => err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_EDITABLE_TEXT}.{member}"),
            ),
        }
    }

    fn value_iface(&self, target: &Target, member: &str, _args: &[Value]) -> Reply {
        // Value is property-only in AT-SPI; methods arrive via
        // org.freedesktop.DBus.Properties (see `property`/`properties`).
        let _ = target;
        err(ERR_UNKNOWN_METHOD, format!("{IFACE_VALUE}.{member}"))
    }

    fn selection(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        let Some(node) = self.node_of(target) else {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_SELECTION} is not on the root"),
            );
        };
        if !matches!(node.role, Role::List | Role::Tree | Role::TabList) || node.action_id.is_none()
        {
            return err(
                ERR_UNKNOWN_METHOD,
                format!("{IFACE_SELECTION} only on selection containers"),
            );
        }
        let action_id = node.action_id.clone().unwrap_or_default();
        let index = match args.first() {
            Some(Value::Int32(i)) => *i,
            _ => -1,
        };
        let selected: Vec<usize> = node
            .children
            .iter()
            .enumerate()
            .filter(|(_, c)| c.state.selected)
            .map(|(i, _)| i)
            .collect();
        let select_child = |ctx: &Self, mode: SelectMode| {
            let ok = usize::try_from(index)
                .ok()
                .filter(|i| *i < node.children.len())
                .map(|index| {
                    ctx.queue(A11yCommand::SelectChild {
                        action_id: action_id.clone(),
                        index,
                        mode,
                    })
                })
                .unwrap_or(false);
            Reply::Values(vec![Value::Bool(ok)])
        };
        match member {
            "GetSelectedChild" => match usize::try_from(index)
                .ok()
                .and_then(|i| selected.get(i))
                .and_then(|i| node.children.get(*i))
            {
                Some(child) => Reply::Values(vec![atspi::object_ref(self.bus_name, child.id)]),
                None => Reply::Values(vec![atspi::null_ref()]),
            },
            "SelectChild" => select_child(self, SelectMode::Replace),
            "DeselectChild" => select_child(self, SelectMode::Remove),
            "DeselectSelectedChild" => {
                // Index into the selected set, not the child list.
                match usize::try_from(index).ok().and_then(|i| selected.get(i)) {
                    Some(child_index) => {
                        Reply::Values(vec![Value::Bool(self.queue(A11yCommand::SelectChild {
                            action_id,
                            index: *child_index,
                            mode: SelectMode::Remove,
                        }))])
                    }
                    None => Reply::Values(vec![Value::Bool(false)]),
                }
            }
            "IsChildSelected" => Reply::Values(vec![Value::Bool(
                usize::try_from(index)
                    .ok()
                    .and_then(|i| node.children.get(i))
                    .map(|c| c.state.selected)
                    .unwrap_or(false),
            )]),
            "SelectAll" => Reply::Values(vec![Value::Bool(
                self.queue(A11yCommand::SelectAll { action_id }),
            )]),
            "ClearSelection" => Reply::Values(vec![Value::Bool(
                self.queue(A11yCommand::ClearSelection { action_id }),
            )]),
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_SELECTION}.{member}")),
        }
    }

    fn property(&self, target: &Target, interface: &str, name: &str) -> Option<Value> {
        match (interface, name) {
            (IFACE_ACCESSIBLE, "Name") => Some(Value::String(self.name_of(target))),
            // Description carries the node's value (kind/size, path,
            // field contents); HelpText has no source yet.
            (IFACE_ACCESSIBLE, "Description") => Some(match target {
                Target::Root => Value::String(String::new()),
                Target::Node { node, .. } => atspi::get_description_reply(node),
            }),
            (IFACE_ACCESSIBLE, "HelpText") => Some(Value::String(String::new())),
            (IFACE_ACCESSIBLE, "Parent") => Some(self.parent_ref(target)),
            (IFACE_ACCESSIBLE, "ChildCount") => Some(Value::Int32(self.child_count(target))),
            (IFACE_ACCESSIBLE, "Locale") => Some(Value::String(locale())),
            (IFACE_ACCESSIBLE, "AccessibleId") => Some(Value::String(match target {
                Target::Root => "root".to_string(),
                // Stable semantic id when the node has one; the
                // positional numeric id only as a fallback.
                Target::Node { node, .. } => node
                    .action_id
                    .clone()
                    .unwrap_or_else(|| node.id.to_string()),
            })),
            (IFACE_ACTION, "NActions") => self
                .node_of(target)
                .map(|node| Value::Int32(atspi::actions_for(node).len() as i32)),
            (IFACE_TEXT, "CharacterCount") => self
                .node_of(target)
                .filter(|node| node.role == Role::TextField)
                .map(|node| Value::Int32(atspi::text_of(node).chars().count() as i32)),
            (IFACE_TEXT, "CaretOffset") => self
                .node_of(target)
                .filter(|node| node.role == Role::TextField)
                .map(|node| {
                    Value::Int32(
                        node.text_selection
                            .map(|(_, end)| end as i32)
                            .unwrap_or_else(|| atspi::text_of(node).chars().count() as i32),
                    )
                }),
            (IFACE_VALUE, "CurrentValue") => self
                .node_of(target)
                .and_then(|node| node.range)
                .map(|range| Value::Double(range.clamped_value())),
            (IFACE_VALUE, "MinimumValue") => self
                .node_of(target)
                .and_then(|node| node.range)
                .map(|range| Value::Double(range.sanitized().min)),
            (IFACE_VALUE, "MaximumValue") => self
                .node_of(target)
                .and_then(|node| node.range)
                .map(|range| Value::Double(range.sanitized().max)),
            (IFACE_VALUE, "MinimumIncrement") => self
                .node_of(target)
                .and_then(|node| node.range)
                .map(|range| Value::Double(range.sanitized().step)),
            (IFACE_VALUE, "Text") => self
                .node_of(target)
                .and_then(|node| node.range.map(|range| (node, range)))
                .map(|(node, range)| {
                    Value::String(
                        node.value
                            .clone()
                            .unwrap_or_else(|| format!("{}", range.clamped_value())),
                    )
                }),
            (IFACE_SELECTION, "NSelectedChildren") => self.node_of(target).map(|node| {
                Value::Int32(node.children.iter().filter(|c| c.state.selected).count() as i32)
            }),
            (IFACE_APPLICATION, "ToolkitName") if matches!(target, Target::Root) => {
                Some(Value::String(self.config.toolkit_name.clone()))
            }
            (IFACE_APPLICATION, "Version") if matches!(target, Target::Root) => {
                Some(Value::String(self.config.version.clone()))
            }
            (IFACE_APPLICATION, "AtspiVersion") if matches!(target, Target::Root) => {
                Some(Value::String("2.1".to_string()))
            }
            // Cache interface version 2 (Ready signal + GetItems
            // struct form we serve).
            (IFACE_CACHE, "version") if matches!(target, Target::Root) => Some(Value::UInt32(2)),
            _ => None,
        }
    }

    fn properties(&self, target: &Target, member: &str, args: &[Value]) -> Reply {
        let string_arg = |i: usize| match args.get(i) {
            Some(Value::String(s)) => Some(s.as_str()),
            _ => None,
        };
        match member {
            "Get" => match (string_arg(0), string_arg(1)) {
                (Some(interface), Some(name)) => match self.property(target, interface, name) {
                    Some(value) => Reply::Values(vec![atspi::property_reply(value)]),
                    None => err(
                        ERR_UNKNOWN_PROPERTY,
                        format!("no property {interface}.{name}"),
                    ),
                },
                _ => err(ERR_INVALID_ARGS, "Properties.Get expects (ss)"),
            },
            "GetAll" => match string_arg(0) {
                Some(interface) => {
                    let names: &[&str] = match interface {
                        IFACE_ACCESSIBLE => &[
                            "Name",
                            "Description",
                            "Parent",
                            "ChildCount",
                            "Locale",
                            "AccessibleId",
                            "HelpText",
                        ],
                        IFACE_APPLICATION => &["ToolkitName", "Version", "AtspiVersion"],
                        IFACE_ACTION => &["NActions"],
                        IFACE_TEXT => &["CharacterCount", "CaretOffset"],
                        IFACE_VALUE => &[
                            "CurrentValue",
                            "MinimumValue",
                            "MaximumValue",
                            "MinimumIncrement",
                            "Text",
                        ],
                        IFACE_SELECTION => &["NSelectedChildren"],
                        IFACE_CACHE => &["version"],
                        _ => &[],
                    };
                    let entries = names
                        .iter()
                        .filter_map(|name| {
                            self.property(target, interface, name).map(|value| {
                                (
                                    Value::String(name.to_string()),
                                    atspi::property_reply(value),
                                )
                            })
                        })
                        .collect();
                    Reply::Values(vec![Value::dict("s", "v", entries)])
                }
                None => err(ERR_INVALID_ARGS, "Properties.GetAll expects (s)"),
            },
            "Set" => match (string_arg(0), string_arg(1), args.get(2)) {
                (Some(IFACE_VALUE), Some("CurrentValue"), Some(Value::Variant { value, .. })) => {
                    let new_value = match value.as_ref() {
                        Value::Double(v) => Some(*v),
                        Value::Int32(v) => Some(*v as f64),
                        _ => None,
                    };
                    match (
                        new_value,
                        self.node_of(target).and_then(|n| n.action_id.clone()),
                    ) {
                        (Some(value), Some(action_id))
                            if self.queue(A11yCommand::SetValue {
                                action_id: action_id.clone(),
                                value,
                            }) =>
                        {
                            Reply::Values(vec![])
                        }
                        _ => err(ERR_PROPERTY_READ_ONLY, "CurrentValue is not settable here"),
                    }
                }
                _ => err(ERR_PROPERTY_READ_ONLY, "properties are read-only"),
            },
            _ => err(ERR_UNKNOWN_METHOD, format!("{IFACE_PROPERTIES}.{member}")),
        }
    }
}

fn deepest_at<'a>(node: &'a A11yNode, px: f32, py: f32) -> Option<&'a A11yNode> {
    if !node.bounds.contains(foundation::Point::new(px, py)) {
        return None;
    }
    for child in &node.children {
        if let Some(found) = deepest_at(child, px, py) {
            return Some(found);
        }
    }
    Some(node)
}

fn introspection_xml(target: &Target) -> String {
    let mut xml = String::from(
        "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" \
         \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>\n",
    );
    for interface in served_interfaces(target) {
        xml.push_str(&format!("  <interface name=\"{interface}\"/>\n"));
    }
    xml.push_str(
        "  <interface name=\"org.freedesktop.DBus.Properties\"/>\n  \
         <interface name=\"org.freedesktop.DBus.Introspectable\"/>\n  \
         <interface name=\"org.freedesktop.DBus.Peer\"/>\n</node>\n",
    );
    xml
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessibility::{A11yCommand, A11yState, A11yTreeBuilder, RangeValue, SelectMode};
    use foundation::Rect;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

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
        let list = b
            .node(Role::List, "Files", Rect::new(240.0, 96.0, 600.0, 400.0))
            .children(vec![item]);
        b.node(
            Role::Window,
            "CrabbyFiles — /home",
            Rect::new(0.0, 0.0, 1180.0, 760.0),
        )
        .state(A11yState {
            focused: true,
            ..Default::default()
        })
        .children(vec![list])
    }

    fn config() -> AtspiConfig {
        AtspiConfig {
            app_name: "CrabbyFiles".into(),
            toolkit_name: "crabby-ui".into(),
            version: "0.1.0".into(),
            a11y_address: None,
            session_address: None,
            force: true,
            reconnect: false,
            debug: false,
        }
    }

    fn call(tree: &A11yNode, path: &str, interface: &str, member: &str, args: &[Value]) -> Reply {
        let message =
            Message::method_call(1, Some(":1.42"), path, Some(interface), member, args).unwrap();
        dispatch(
            &config(),
            Some(tree),
            ":1.42",
            &atspi::null_ref(),
            &message,
            None,
        )
        .unwrap()
    }

    fn values(reply: Reply) -> Vec<Value> {
        match reply {
            Reply::Values(values) => values,
            Reply::Error(name, text) => panic!("expected values, got {name}: {text}"),
        }
    }

    #[test]
    fn dispatch_root_and_nodes() {
        let tree = sample_tree();
        let window_id = tree.id;
        let list_id = tree.children[0].id;
        let item_id = tree.children[0].children[0].id;

        // Root: application role/name, one child (the window).
        assert_eq!(
            values(call(
                &tree,
                ROOT_OBJECT_PATH,
                IFACE_ACCESSIBLE,
                "GetRole",
                &[]
            )),
            vec![Value::UInt32(75)]
        );
        assert_eq!(
            values(call(
                &tree,
                ROOT_OBJECT_PATH,
                IFACE_ACCESSIBLE,
                "GetRoleName",
                &[]
            )),
            vec![Value::String("application".into())]
        );
        assert_eq!(
            values(call(
                &tree,
                ROOT_OBJECT_PATH,
                IFACE_ACCESSIBLE,
                "GetChildren",
                &[]
            )),
            vec![Value::array(
                "(so)",
                vec![atspi::object_ref(":1.42", window_id)]
            )]
        );
        // Application properties.
        let toolkit = values(call(
            &tree,
            ROOT_OBJECT_PATH,
            IFACE_PROPERTIES,
            "Get",
            &[
                Value::String(IFACE_APPLICATION.into()),
                Value::String("ToolkitName".into()),
            ],
        ));
        assert_eq!(
            toolkit,
            vec![atspi::property_reply(Value::String("crabby-ui".into()))]
        );

        // Window: parent is the root object; name via property.
        let parent = values(call(
            &tree,
            &atspi::object_path(window_id),
            IFACE_PROPERTIES,
            "Get",
            &[
                Value::String(IFACE_ACCESSIBLE.into()),
                Value::String("Parent".into()),
            ],
        ));
        assert_eq!(parent, vec![atspi::property_reply(root_ref(":1.42"))]);

        // List item: role, children of list, extents, index, state.
        assert_eq!(
            values(call(
                &tree,
                &atspi::object_path(item_id),
                IFACE_ACCESSIBLE,
                "GetRole",
                &[]
            )),
            vec![Value::UInt32(AtspiRole::ListItem.value())]
        );
        assert_eq!(
            values(call(
                &tree,
                &atspi::object_path(list_id),
                IFACE_ACCESSIBLE,
                "GetChildAtIndex",
                &[Value::Int32(0)]
            )),
            vec![atspi::object_ref(":1.42", item_id)]
        );
        assert_eq!(
            values(call(
                &tree,
                &atspi::object_path(item_id),
                IFACE_COMPONENT,
                "GetExtents",
                &[Value::UInt32(1)]
            )),
            vec![Value::Struct(vec![
                Value::Int32(240),
                Value::Int32(96),
                Value::Int32(600),
                Value::Int32(36),
            ])]
        );
        assert_eq!(
            values(call(
                &tree,
                &atspi::object_path(item_id),
                IFACE_ACCESSIBLE,
                "GetIndexInParent",
                &[]
            )),
            vec![Value::Int32(0)]
        );

        // Interfaces advertised are only the served ones.
        let ifaces = values(call(
            &tree,
            &atspi::object_path(item_id),
            IFACE_ACCESSIBLE,
            "GetInterfaces",
            &[],
        ));
        assert_eq!(
            ifaces,
            vec![Value::array(
                "s",
                vec![
                    Value::String(IFACE_ACCESSIBLE.into()),
                    Value::String(IFACE_COMPONENT.into()),
                ]
            )]
        );

        // Cache.GetItems: root + window + list + item, wire signature ok.
        let items = values(call(&tree, ROOT_OBJECT_PATH, IFACE_CACHE, "GetItems", &[]));
        assert_eq!(
            platform::dbus::signature_of(&items).unwrap(),
            "a((so)(so)(so)iiassusau)"
        );
        match &items[0] {
            Value::Array { items, .. } => assert_eq!(items.len(), 4),
            other => panic!("GetItems reply was {other:?}"),
        }

        // Errors: unknown object, unknown method, bad index.
        match call(
            &tree,
            "/org/a11y/atspi/accessible/9999",
            IFACE_ACCESSIBLE,
            "GetRole",
            &[],
        ) {
            Reply::Error(name, _) => assert_eq!(name, ERR_UNKNOWN_OBJECT),
            _ => panic!("expected UnknownObject"),
        }
        match call(&tree, ROOT_OBJECT_PATH, IFACE_ACCESSIBLE, "Frobnicate", &[]) {
            Reply::Error(name, _) => assert_eq!(name, ERR_UNKNOWN_METHOD),
            _ => panic!("expected UnknownMethod"),
        }
        match call(
            &tree,
            &atspi::object_path(list_id),
            IFACE_ACCESSIBLE,
            "GetChildAtIndex",
            &[Value::Int32(5)],
        ) {
            Reply::Error(name, _) => assert_eq!(name, ERR_INVALID_ARGS),
            _ => panic!("expected InvalidArgs"),
        }
    }

    #[test]
    fn description_property_carries_node_value() {
        let mut b = A11yTreeBuilder::new();
        let item = b
            .node(Role::ListItem, "file.txt", Rect::new(0.0, 0.0, 100.0, 30.0))
            .value("Text, 12 B");
        let item_id = item.id;
        let tree = b
            .node(
                Role::Window,
                "CrabbyFiles",
                Rect::new(0.0, 0.0, 800.0, 600.0),
            )
            .children(vec![item]);
        let desc = values(call(
            &tree,
            &atspi::object_path(item_id),
            IFACE_PROPERTIES,
            "Get",
            &[
                Value::String(IFACE_ACCESSIBLE.into()),
                Value::String("Description".into()),
            ],
        ));
        assert_eq!(
            desc,
            vec![atspi::property_reply(Value::String("Text, 12 B".into()))]
        );
        // Cache item description field carries it too.
        let items = values(call(&tree, ROOT_OBJECT_PATH, IFACE_CACHE, "GetItems", &[]));
        let Value::Array { items, .. } = &items[0] else {
            panic!("array")
        };
        let Value::Struct(fields) = &items[2] else {
            panic!("struct")
        };
        assert_eq!(fields[8], Value::String("Text, 12 B".into()));
    }

    #[test]
    fn focused_node_prefers_deepest() {
        let tree = sample_tree();
        let item_id = tree.children[0].children[0].id;
        assert_eq!(focused_node_id(&tree), Some(item_id));
    }

    /// Fake a11y bus: accepts one connection, does auth/Hello/Embed,
    /// then plays an AT client calling GetRole/GetName/GetChildren/
    /// GetExtents on the server and checks the replies. Also captures
    /// the focus signals emitted after a snapshot update.
    #[test]
    fn fake_a11y_bus_end_to_end() {
        let dir = std::env::temp_dir().join(format!("crabby-atspi-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("a11y-bus");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let shared = SharedTree::new();
        let tree = sample_tree();
        let window_id = tree.id;
        let item_id = tree.children[0].children[0].id;
        shared.set(tree);

        let mut cfg = config();
        cfg.a11y_address = Some(format!("unix:path={}", socket_path.display()));
        let handle = spawn(cfg, shared.clone());

        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        // Auth.
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).unwrap();
        assert!(String::from_utf8_lossy(&line).contains("AUTH EXTERNAL"));
        writer
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .unwrap();
        line.clear();
        reader.read_until(b'\n', &mut line).unwrap();
        assert_eq!(line, b"BEGIN\r\n");

        let mut buf: Vec<u8> = Vec::new();
        let mut serial = 100u32;
        let recv = |reader: &mut BufReader<UnixStream>, buf: &mut Vec<u8>| -> Message {
            loop {
                if !buf.is_empty() {
                    if let Ok((message, consumed)) = Message::decode(buf) {
                        buf.drain(..consumed);
                        return message;
                    }
                }
                let mut chunk = [0u8; 8192];
                let n = reader.read(&mut chunk).unwrap();
                assert!(n > 0, "server closed connection");
                buf.extend_from_slice(&chunk[..n]);
            }
        };
        let send = |writer: &mut UnixStream, message: &Message| {
            writer.write_all(&message.encode().unwrap()).unwrap();
        };

        // Hello -> unique name :1.42.
        let hello = recv(&mut reader, &mut buf);
        assert_eq!(hello.fields.member.as_deref(), Some("Hello"));
        send(
            &mut writer,
            &Message::method_return(1, hello.serial, None, &[Value::String(":1.42".into())])
                .unwrap(),
        );

        // Embed(root ref) -> desktop ref.
        let embed = recv(&mut reader, &mut buf);
        assert_eq!(embed.fields.member.as_deref(), Some("Embed"));
        assert_eq!(embed.fields.interface.as_deref(), Some(IFACE_SOCKET));
        assert_eq!(embed.body_values().unwrap(), vec![root_ref(":1.42")]);
        let desktop = Value::Struct(vec![
            Value::String("org.a11y.atspi.Registry".into()),
            Value::ObjectPath(ROOT_OBJECT_PATH.into()),
        ]);
        send(
            &mut writer,
            &Message::method_return(2, embed.serial, None, &[desktop]).unwrap(),
        );

        // Act as an AT client. Replies may be preceded by focus
        // signals from the initial snapshot; skip signals.
        let mut client_call = |writer: &mut UnixStream,
                               reader: &mut BufReader<UnixStream>,
                               buf: &mut Vec<u8>,
                               path: &str,
                               interface: &str,
                               member: &str,
                               args: &[Value]|
         -> Vec<Value> {
            serial += 1;
            let message =
                Message::method_call(serial, Some(":1.42"), path, Some(interface), member, args)
                    .unwrap();
            send(writer, &message);
            loop {
                let reply = recv(reader, buf);
                if reply.message_type == MessageType::Signal {
                    continue;
                }
                assert_eq!(reply.fields.reply_serial, Some(serial));
                assert_eq!(
                    reply.message_type,
                    MessageType::MethodReturn,
                    "expected return, got {reply:?}"
                );
                return reply.body_values().unwrap();
            }
        };

        assert_eq!(
            client_call(
                &mut writer,
                &mut reader,
                &mut buf,
                ROOT_OBJECT_PATH,
                IFACE_ACCESSIBLE,
                "GetRole",
                &[]
            ),
            vec![Value::UInt32(75)]
        );
        // Name property of the window.
        assert_eq!(
            client_call(
                &mut writer,
                &mut reader,
                &mut buf,
                &atspi::object_path(window_id),
                IFACE_PROPERTIES,
                "Get",
                &[
                    Value::String(IFACE_ACCESSIBLE.into()),
                    Value::String("Name".into()),
                ]
            ),
            vec![atspi::property_reply(Value::String(
                "CrabbyFiles — /home".into()
            ))]
        );
        // Children of the root = [window].
        assert_eq!(
            client_call(
                &mut writer,
                &mut reader,
                &mut buf,
                ROOT_OBJECT_PATH,
                IFACE_ACCESSIBLE,
                "GetChildren",
                &[]
            ),
            vec![Value::array(
                "(so)",
                vec![atspi::object_ref(":1.42", window_id)]
            )]
        );
        // Parent of the root = desktop ref from Embed.
        assert_eq!(
            client_call(
                &mut writer,
                &mut reader,
                &mut buf,
                ROOT_OBJECT_PATH,
                IFACE_PROPERTIES,
                "Get",
                &[
                    Value::String(IFACE_ACCESSIBLE.into()),
                    Value::String("Parent".into()),
                ]
            ),
            vec![atspi::property_reply(Value::Struct(vec![
                Value::String("org.a11y.atspi.Registry".into()),
                Value::ObjectPath(ROOT_OBJECT_PATH.into()),
            ]))]
        );
        // Extents of the item.
        assert_eq!(
            client_call(
                &mut writer,
                &mut reader,
                &mut buf,
                &atspi::object_path(item_id),
                IFACE_COMPONENT,
                "GetExtents",
                &[Value::UInt32(0)]
            ),
            vec![Value::Struct(vec![
                Value::Int32(240),
                Value::Int32(96),
                Value::Int32(600),
                Value::Int32(36),
            ])]
        );

        // Focus change + a new row -> StateChanged, Event.Focus,
        // ChildrenChanged and Cache.AddAccessible signals. Same
        // numeric ids as sample_tree (item 0, list 1, window 2),
        // plus the added row at id 4.
        let tree2 = A11yNode::new(
            window_id,
            Role::Window,
            "CrabbyFiles — /home",
            Rect::new(0.0, 0.0, 1180.0, 760.0),
        )
        .children(vec![A11yNode::new(
            window_id - 1,
            Role::List,
            "Files",
            Rect::new(240.0, 96.0, 600.0, 400.0),
        )
        .state(A11yState {
            focused: true,
            ..Default::default()
        })
        .children(vec![
            A11yNode::new(
                item_id,
                Role::ListItem,
                "file.txt",
                Rect::new(240.0, 96.0, 600.0, 36.0),
            ),
            A11yNode::new(
                4,
                Role::ListItem,
                "new.txt",
                Rect::new(240.0, 132.0, 600.0, 36.0),
            ),
        ])]);
        shared.set(tree2);

        let mut saw_focus_event = false;
        let mut saw_state_changed = false;
        let mut saw_children_changed = false;
        let mut saw_cache_add = false;
        for _ in 0..16 {
            if saw_focus_event && saw_state_changed && saw_children_changed && saw_cache_add {
                break;
            }
            let message = recv(&mut reader, &mut buf);
            if message.message_type != MessageType::Signal {
                continue;
            }
            match (
                message.fields.interface.as_deref(),
                message.fields.member.as_deref(),
            ) {
                (Some("org.a11y.atspi.Event.Focus"), Some("focus")) => {
                    saw_focus_event = true;
                    let args = message.body_values().unwrap();
                    assert_eq!(args.len(), 5);
                }
                (Some("org.a11y.atspi.Event.Object"), Some("StateChanged")) => {
                    saw_state_changed = true;
                }
                (Some("org.a11y.atspi.Event.Object"), Some("ChildrenChanged")) => {
                    saw_children_changed = true;
                    let args = message.body_values().unwrap();
                    assert_eq!(args.len(), 5);
                    assert_eq!(args[0], Value::String("add".into()));
                }
                (Some(IFACE_CACHE), Some("AddAccessible")) => {
                    saw_cache_add = true;
                    let args = message.body_values().unwrap();
                    assert_eq!(args.len(), 1);
                    // Full cache item struct ((so)(so)(so)iiassusau).
                    assert_eq!(args[0].signature().unwrap(), "((so)(so)(so)iiassusau)");
                }
                _ => {}
            }
        }
        assert!(saw_focus_event, "no Event.Focus signal");
        assert!(saw_state_changed, "no StateChanged signal");
        assert!(saw_children_changed, "no ChildrenChanged signal");
        assert!(saw_cache_add, "no Cache.AddAccessible signal");

        handle.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_action_text_value_selection_commands() {
        use crate::atspi::{
            IFACE_ACTION, IFACE_EDITABLE_TEXT, IFACE_SELECTION, IFACE_TEXT, IFACE_VALUE,
        };
        let mut b = A11yTreeBuilder::new();
        let item = b
            .node(
                Role::ListItem,
                "file.txt",
                foundation::Rect::new(0.0, 40.0, 200.0, 30.0),
            )
            .action_id("row:/home/file.txt")
            .state(A11yState {
                selected: true,
                ..Default::default()
            });
        let list = b
            .node(
                Role::List,
                "Files",
                foundation::Rect::new(0.0, 40.0, 200.0, 300.0),
            )
            .action_id("list.files")
            .state(A11yState {
                multi_selectable: true,
                ..Default::default()
            })
            .children(vec![item]);
        let field = b
            .node(
                Role::TextField,
                "Search",
                foundation::Rect::new(0.0, 0.0, 200.0, 30.0),
            )
            .value("photo")
            .action_id("field.search")
            .text_selection(2, 5);
        let mut range = RangeValue::new(0.25, 0.0, 1.0);
        range.step = 0.05;
        let bar = b
            .node(
                Role::ScrollBar,
                "Scroll",
                foundation::Rect::new(200.0, 40.0, 14.0, 300.0),
            )
            .action_id("list.scroll")
            .range(range);
        let tree = b
            .node(
                Role::Window,
                "CrabbyFiles",
                foundation::Rect::new(0.0, 0.0, 800.0, 600.0),
            )
            .children(vec![list, field, bar]);
        let shared = A11yShared::new();
        shared.set(tree.clone());
        let list_id = tree.children[0].id;
        let item_id = tree.children[0].children[0].id;
        let field_id = tree.children[1].id;
        let bar_id = tree.children[2].id;
        let call_shared = |path: &str, interface: &str, member: &str, args: &[Value]| {
            let message =
                Message::method_call(1, Some(":1.42"), path, Some(interface), member, args)
                    .unwrap();
            values(
                dispatch(
                    &config(),
                    Some(&tree),
                    ":1.42",
                    &atspi::null_ref(),
                    &message,
                    Some(&shared),
                )
                .unwrap(),
            )
        };

        // Interfaces advertised per node.
        let ifaces = call_shared(
            &atspi::object_path(item_id),
            IFACE_ACCESSIBLE,
            "GetInterfaces",
            &[],
        );
        let Value::Array { items, .. } = &ifaces[0] else {
            panic!("interfaces array");
        };
        assert!(items.contains(&Value::String(IFACE_ACTION.into())));
        // AccessibleId is the stable action id.
        let accessible_id = call_shared(
            &atspi::object_path(item_id),
            IFACE_PROPERTIES,
            "Get",
            &[
                Value::String(IFACE_ACCESSIBLE.into()),
                Value::String("AccessibleId".into()),
            ],
        );
        assert_eq!(
            accessible_id,
            vec![atspi::property_reply(Value::String(
                "row:/home/file.txt".into()
            ))]
        );

        // Action: name + DoAction queues Activate.
        assert_eq!(
            call_shared(
                &atspi::object_path(item_id),
                IFACE_ACTION,
                "GetName",
                &[Value::Int32(0)]
            ),
            vec![Value::String("activate".into())]
        );
        assert_eq!(
            call_shared(
                &atspi::object_path(item_id),
                IFACE_ACTION,
                "DoAction",
                &[Value::Int32(0)]
            ),
            vec![Value::Bool(true)]
        );
        assert_eq!(
            call_shared(
                &atspi::object_path(item_id),
                IFACE_ACTION,
                "DoAction",
                &[Value::Int32(9)]
            ),
            vec![Value::Bool(false)]
        );

        // Text: contents, caret, selection; EditableText edits queue SetText.
        assert_eq!(
            call_shared(
                &atspi::object_path(field_id),
                IFACE_TEXT,
                "GetText",
                &[Value::Int32(0), Value::Int32(-1)]
            ),
            vec![Value::String("photo".into())]
        );
        let caret = call_shared(
            &atspi::object_path(field_id),
            IFACE_PROPERTIES,
            "Get",
            &[
                Value::String(IFACE_TEXT.into()),
                Value::String("CaretOffset".into()),
            ],
        );
        assert_eq!(caret, vec![atspi::property_reply(Value::Int32(5))]);
        assert_eq!(
            call_shared(
                &atspi::object_path(field_id),
                IFACE_EDITABLE_TEXT,
                "InsertText",
                &[Value::Int32(5), Value::String("s".into()), Value::Int32(1)]
            ),
            vec![Value::Bool(true)]
        );
        assert_eq!(
            call_shared(
                &atspi::object_path(field_id),
                IFACE_TEXT,
                "SetCaretOffset",
                &[Value::Int32(0)]
            ),
            vec![Value::Bool(true)]
        );

        // Value: properties + CurrentValue write queues SetValue.
        let current = call_shared(
            &atspi::object_path(bar_id),
            IFACE_PROPERTIES,
            "Get",
            &[
                Value::String(IFACE_VALUE.into()),
                Value::String("CurrentValue".into()),
            ],
        );
        assert_eq!(current, vec![atspi::property_reply(Value::Double(0.25))]);
        assert_eq!(
            call_shared(
                &atspi::object_path(bar_id),
                IFACE_PROPERTIES,
                "Set",
                &[
                    Value::String(IFACE_VALUE.into()),
                    Value::String("CurrentValue".into()),
                    atspi::property_reply(Value::Double(0.5)),
                ]
            ),
            Vec::<Value>::new()
        );

        // Selection: selected child, IsChildSelected, SelectChild queues.
        assert_eq!(
            call_shared(
                &atspi::object_path(list_id),
                IFACE_SELECTION,
                "IsChildSelected",
                &[Value::Int32(0)]
            ),
            vec![Value::Bool(true)]
        );
        assert_eq!(
            call_shared(
                &atspi::object_path(list_id),
                IFACE_SELECTION,
                "SelectChild",
                &[Value::Int32(0)]
            ),
            vec![Value::Bool(true)]
        );
        // GrabFocus queues Focus for the row.
        assert_eq!(
            call_shared(
                &atspi::object_path(item_id),
                IFACE_COMPONENT,
                "GrabFocus",
                &[Value::UInt32(0)]
            ),
            vec![Value::Bool(true)]
        );

        assert_eq!(
            shared.drain_commands(),
            vec![
                A11yCommand::Activate {
                    action_id: "row:/home/file.txt".into()
                },
                A11yCommand::SetText {
                    action_id: "field.search".into(),
                    text: "photos".into()
                },
                A11yCommand::SetTextSelection {
                    action_id: "field.search".into(),
                    start: 0,
                    end: 0
                },
                A11yCommand::SetValue {
                    action_id: "list.scroll".into(),
                    value: 0.5
                },
                A11yCommand::SelectChild {
                    action_id: "list.files".into(),
                    index: 0,
                    mode: SelectMode::Replace
                },
                A11yCommand::Focus {
                    action_id: "row:/home/file.txt".into()
                },
            ]
        );
    }

    #[test]
    fn proof43_canonical_object_path_env_flags_and_locale() {
        let tree = sample_tree();
        let item_id = tree.children[0].children[0].id;
        // Non-canonical ids must not alias a node.
        for alias in [
            format!("{OBJECT_PATH_PREFIX}/+{item_id}"),
            format!("{OBJECT_PATH_PREFIX}/0{item_id}"),
            format!("{OBJECT_PATH_PREFIX}/{item_id}/"),
            format!("{OBJECT_PATH_PREFIX}/ {item_id}"),
        ] {
            assert!(resolve(Some(&tree), &alias).is_none(), "{alias}");
        }
        assert!(resolve(Some(&tree), &atspi::object_path(item_id)).is_some());
        // Explicitly-off env flags do not force/debug.
        std::env::set_var("CRABBY_A11Y_FORCE", "0");
        std::env::set_var("CRABBY_A11Y_DEBUG", "false");
        std::env::set_var("AT_SPI_BUS_ADDRESS", "   ");
        let config = AtspiConfig::from_env("CrabbyFiles");
        std::env::remove_var("CRABBY_A11Y_FORCE");
        std::env::remove_var("CRABBY_A11Y_DEBUG");
        std::env::remove_var("AT_SPI_BUS_ADDRESS");
        assert!(!config.force);
        assert!(!config.debug);
        assert_eq!(config.a11y_address, None);
        // Hostile LANG never reaches AT as a locale string.
        let old = std::env::var("LANG").ok();
        std::env::set_var("LANG", "en_US\u{202e}evil.UTF-8");
        let got = locale();
        match old {
            Some(v) => std::env::set_var("LANG", v),
            None => std::env::remove_var("LANG"),
        }
        assert_eq!(got, "en_US");
    }

    #[test]
    fn proof167_locale_and_machine_id_exact_grammar() {
        for (lang, want) in [
            ("en_US.UTF-8", "en_US"),
            ("de_DE.UTF-8@euro", "de_DE_euro"),
            ("es_419.UTF-8", "es_419"),
            ("fil_PH.UTF-8", "fil_PH"),
            ("en_US.utf8", "en_US"),
        ] {
            assert_eq!(locale_from(Some(lang)), want, "{lang}");
        }
        // Malformed encodings/modifiers/segments are not repaired
        // into a locale AT peers would trust.
        for lang in [
            "en_US.UTF-8/evil",
            "en_US.",
            "en_US..UTF-8",
            "en_@euro",
            "en_US_foo",
            "EN_US",
            "en_us",
            "e1_US",
            "en_US@euro@x",
            "en_US.UTF_8",
            "en_US@",
            "en_US.UTF-8@",
            " en_US.UTF-8",
            "en_US.UTF-8 ",
            "C.UTF-8",
        ] {
            assert_eq!(locale_from(Some(lang)), "en_US", "{lang}");
        }
        assert!(env_flag_value("true"));
        assert!(!env_flag_value(" TRUE "));
        assert!(!env_flag_value("True"));
        assert_eq!(
            env_address(Some("unix:path=/tmp/x".into())).as_deref(),
            Some("unix:path=/tmp/x")
        );
        assert_eq!(env_address(Some(" unix:path=/tmp/x ".into())), None);
        assert_eq!(env_address(Some("   ".into())), None);
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(parse_machine_id(&format!("{id}\n")), id);
        assert_eq!(parse_machine_id(id), id);
        for bad in [
            format!(" {id}\n"),
            format!("{id} \n"),
            format!("{id}\r\n"),
            format!("{id}\n\n"),
            id.to_uppercase(),
            format!("{id}\n{id}\n"),
        ] {
            assert_eq!(parse_machine_id(&bad), "", "{bad:?}");
        }
    }
}
