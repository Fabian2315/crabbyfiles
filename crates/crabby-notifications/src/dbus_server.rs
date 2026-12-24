//! Real freedesktop.org notification server (`org.freedesktop.Notifications`)
//! over Crabby's own pure-Rust D-Bus wire codec (`platform::dbus` /
//! `platform::dbus_client`) — the transport `platform_bridge`
//! used to call a stub.
//!
//! Implemented: `Notify` (actions as flat key/label pairs,
//! `replaces_id`, urgency/category/desktop-entry/transient/resident
//! hints, expire_timeout semantics), `CloseNotification`,
//! `GetCapabilities`, `GetServerInformation`, standard
//! `Introspectable.Introspect` + `Properties.GetAll`, and the two
//! signals clients actually wait on: `ActionInvoked(id, action_key)`
//! and `NotificationClosed(id, reason)` (1 expired, 2 dismissed,
//! 3 closed by call / action, 4 undefined).
//!
//! Honest limits:
//! - Owning the name is opt-in and polite: [`serve`] requests it
//!   with `DO_NOT_QUEUE` and never `REPLACE_EXISTING`, so a running
//!   GNOME/KDE/mako daemon keeps the name and we report that
//!   instead of stealing notifications from the user's desktop.
//! - Icons/image-data hints are accepted and ignored; capabilities
//!   do not advertise `icon-static`/`body-markup`.
//!   `suppress-sound`/`sound-name` hints feed the recorded
//!   per-app sound decision, which the sound engine
//!   (`crate::sound`) plays when one is attached
//!   (`--serve-dbus` attaches it unless `--no-sound`); the
//!   `sound` capability is advertised only then, and only
//!   when an allowlisted player exists on the host.
//! - A suppressed notification (per-app permission) returns id 0;
//!   there is no live notification to close or invoke.
//! - `resident` notifications stay live after a non-default action
//!   (signal only); other actions close into history, per spec.
//! - The GUI binary does not serve yet (its center is separate);
//!   `crabby-notifications --serve-dbus` runs this server headless
//!   so the wire path is exercised end to end. Merging the GUI
//!   center and the server center is the next slice.
//! - Sender identity: `Notify`/`CloseNotification` require the
//!   bus-authenticated unique sender name (`:1.N`, set by the
//!   bus daemon in the header, not claimable in the body).
//!   The creating connection owns its notification: only it
//!   may `replaces_id` or `CloseNotification` that id, so one
//!   bus client cannot close or hijack another's notification
//!   by guessing ids or copying its `app_name`.
//! - App identity for *new* notifications is verified against
//!   the sender connection's credentials: the transport asks
//!   the bus daemon for the sender's PID
//!   (`org.freedesktop.DBus.GetConnectionUnixProcessID`, set by
//!   the daemon from the socket credentials, not claimable in
//!   the body) and reads that process's executable
//!   (`/proc/<pid>/exe` on Linux, start-time checked against
//!   PID reuse). Only when the executable name matches the
//!   claimed `app_name`/`desktop-entry` does the notification
//!   keep the claimed app identity (and with it that app's
//!   permission row). A mismatch, a known proxy/interpreter
//!   executable (`notify-send`, `python3`, portals — the real
//!   app behind them is not knowable from the connection), or
//!   unavailable credentials fail closed: the notification is
//!   still delivered, but under an `unverified-<exe>` app id
//!   with `(unverified)` in the display name, so it neither
//!   inherits the claimed app's privileges (focus allow-list,
//!   banner settings) nor pollutes its permission row, and
//!   the user can block the unverified identity itself.
//!   Honest limits: this is name matching, not authentication
//!   — a same-user process can copy/rename its executable to
//!   match a claim, legitimate variants (`firefox-esr`
//!   claiming `firefox`) and proxy-posted notifications land
//!   as unverified, there is no `.desktop` file / package
//!   ownership check, and on non-Linux Unix there is no
//!   `/proc`, so identity there is always unverified. The
//!   freedesktop spec has no app authentication; this stops
//!   casual impersonation and privilege inheritance, it does
//!   not prove provenance.
//!   Notifications loaded from the shared store have no owner
//!   connection, so bus clients cannot close/replace them.

use crate::model::{sanitize_text, Center, CloseReason, NewNotification};

/// Caps for sender-controlled Notify payloads and server-side
/// queues: a hostile bus client must not grow server memory
/// or flood the event log / signal queue.
pub const MAX_NOTIFY_ACTIONS: usize = 16; // flat key/label strings
pub const MAX_NOTIFY_HINTS: usize = 64;
pub const MAX_EVENT_LOG: usize = 256;
pub const MAX_PENDING_SIGNALS: usize = 1024;
use crate::platform_bridge::{
    dbus_capabilities, dbus_notify_to_new, DBusNotifyParams, DBUS_INTERFACE, DBUS_OBJECT_PATH,
    SERVER_NAME, SERVER_VENDOR, SERVER_VERSION, SPEC_VERSION,
};
use platform::dbus::{Message, MessageType, Value};
use std::collections::{HashMap, HashSet};

pub const INTROSPECTION_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.Notifications">
    <method name="Notify">
      <arg name="app_name" type="s" direction="in"/>
      <arg name="replaces_id" type="u" direction="in"/>
      <arg name="app_icon" type="s" direction="in"/>
      <arg name="summary" type="s" direction="in"/>
      <arg name="body" type="s" direction="in"/>
      <arg name="actions" type="as" direction="in"/>
      <arg name="hints" type="a{sv}" direction="in"/>
      <arg name="expire_timeout" type="i" direction="in"/>
      <arg name="id" type="u" direction="out"/>
    </method>
    <method name="CloseNotification">
      <arg name="id" type="u" direction="in"/>
    </method>
    <method name="GetCapabilities">
      <arg name="capabilities" type="as" direction="out"/>
    </method>
    <method name="GetServerInformation">
      <arg name="name" type="s" direction="out"/>
      <arg name="vendor" type="s" direction="out"/>
      <arg name="version" type="s" direction="out"/>
      <arg name="spec_version" type="s" direction="out"/>
    </method>
    <signal name="NotificationClosed">
      <arg name="id" type="u"/>
      <arg name="reason" type="u"/>
    </signal>
    <signal name="ActionInvoked">
      <arg name="id" type="u"/>
      <arg name="action_key" type="s"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml_data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
  </interface>
</node>
"#;

/// A signal the transport must emit, in order.
#[derive(Clone, Debug, PartialEq)]
pub struct OutgoingSignal {
    pub member: &'static str,
    pub args: Vec<Value>,
}

/// What to reply to one method call. The transport assigns the
/// outgoing serial; dispatch stays pure and unit-testable.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Return(Vec<Value>),
    Error {
        name: &'static str,
        message: String,
    },
    /// Not a method call for us (signal, stray reply, other path
    /// with no-reply semantics handled by the caller).
    None,
}

fn invalid_args(message: impl Into<String>) -> Reply {
    Reply::Error {
        name: "org.freedesktop.DBus.Error.InvalidArgs",
        message: message.into(),
    }
}

fn access_denied(message: impl Into<String>) -> Reply {
    Reply::Error {
        name: "org.freedesktop.DBus.Error.AccessDenied",
        message: message.into(),
    }
}

/// A bus-assigned unique connection name (`:1.42`). The bus
/// daemon sets the sender header itself; a well-known name or
/// free-form string there is a forgery attempt (or a direct
/// in-process caller that never went through a bus).
pub fn is_unique_sender_name(name: &str) -> bool {
    if name.len() > 64 {
        return false;
    }
    let Some(rest) = name.strip_prefix(':') else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(major), Some(minor), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    // Canonical bus spelling only: no leading zeros, and the
    // major component is never 0 (`:01.042` is not a name the
    // bus daemon stamps).
    let canonical = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    canonical(major) && canonical(minor) && major != "0"
}

fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

fn hint<'a>(hints: &'a [Value], key: &str) -> Option<&'a Value> {
    hints.iter().find_map(|item| match item {
        Value::DictEntry(k, v) if as_str(k) == Some(key) => match &**v {
            Value::Variant { value, .. } => Some(&**value),
            other => Some(other),
        },
        _ => None,
    })
}

/// Bus-daemon-reported credentials for one sender connection:
/// the PID the daemon recorded from the socket credentials
/// (`GetConnectionUnixProcessID`) and, where the OS exposes
/// it, that process's executable path (`/proc/<pid>/exe`).
/// `exe_path: None` means the executable could not be read
/// (process exited, hidepid, non-Linux Unix) — identity is
/// then unverified, never assumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderCredentials {
    pub pid: u32,
    pub exe_path: Option<String>,
}

/// Outcome of checking a claimed app identity against the
/// sender connection's executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityVerdict {
    /// Executable name matches the claimed app identity.
    Verified,
    /// Executable is known and is a different app than claimed.
    Mismatch,
    /// No usable credentials, or the executable is a known
    /// proxy/interpreter whose real client is unknowable.
    Unverified,
}

impl IdentityVerdict {
    pub fn label(self) -> &'static str {
        match self {
            IdentityVerdict::Verified => "verified",
            IdentityVerdict::Mismatch => "mismatch",
            IdentityVerdict::Unverified => "unverified",
        }
    }
}

/// Slug of an executable path's file name: `/usr/lib/firefox/firefox`
/// -> `firefox`, `/usr/bin/notify-send` -> `notify-send`.
/// A trailing ` (deleted)` (Linux `/proc/<pid>/exe` for a
/// replaced binary) and a `.exe` suffix are stripped.
pub fn exe_slug(exe_path: &str) -> Option<String> {
    let base = exe_path.rsplit('/').next().unwrap_or(exe_path);
    let base = base.strip_suffix(" (deleted)").unwrap_or(base);
    let base = base.strip_suffix(".exe").unwrap_or(base);
    if base.trim().is_empty() {
        return None;
    }
    let slug = crate::platform_bridge::slugify_app_id(&crate::platform_bridge::bounded(base, 256));
    if slug == "unknown-app" {
        None
    } else {
        Some(slug)
    }
}

/// Executables that post on behalf of other apps/scripts, so
/// their name proves nothing about the claimed app. Exact
/// slugs, plus interpreter families matched by prefix
/// (`python3`, `python3-12` after slugifying `python3.12`).
fn is_proxy_exe(slug: &str) -> bool {
    const PROXIES: &[&str] = &[
        "notify-send",
        "gdbus",
        "dbus-send",
        "busctl",
        "xdg-desktop-portal",
        "xdg-desktop-portal-gtk",
        "xdg-desktop-portal-kde",
        "snapd-desktop-integration",
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "env",
        "flatpak",
        "snap",
    ];
    if PROXIES.contains(&slug) {
        return true;
    }
    ["python", "perl", "ruby", "node", "php", "lua", "tclsh"]
        .iter()
        .any(|family| {
            slug == *family
                || slug
                    .strip_prefix(family)
                    .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '-'))
        })
}

/// Check a claimed identity against sender credentials.
/// Verified only on an exact executable-name match with one
/// of: the claimed app id, the `app_name` slug, the
/// `desktop-entry` slug, or the desktop-entry's last
/// dot-component (`org.mozilla.firefox` -> `firefox`).
/// Suffix/prefix lookalikes (`evil-firefox`, `firefox-esr`
/// claiming `firefox`) do not verify.
pub fn classify_sender_identity(
    claimed_app_id: &str,
    claimed_app_name: &str,
    desktop_entry: Option<&str>,
    credentials: Option<&SenderCredentials>,
) -> IdentityVerdict {
    let Some(credentials) = credentials else {
        return IdentityVerdict::Unverified;
    };
    if credentials.pid == 0 {
        return IdentityVerdict::Unverified;
    }
    let Some(exe) = credentials.exe_path.as_deref().and_then(exe_slug) else {
        return IdentityVerdict::Unverified;
    };
    let mut candidates: Vec<String> = vec![
        claimed_app_id.to_string(),
        crate::platform_bridge::slugify_app_id(claimed_app_name),
    ];
    if let Some(entry) = desktop_entry {
        // Exact desktop-entry id grammar only: padded, path-
        // like, empty-component, or double-suffix spellings are
        // not trim-repaired into a verified identity.
        let stripped = entry.strip_suffix(".desktop").unwrap_or(entry);
        let well_formed = !stripped.is_empty()
            && stripped.len() <= 255
            && !stripped.ends_with(".desktop")
            && stripped.split('.').all(|segment| {
                !segment.is_empty()
                    && !segment.starts_with('-')
                    && !segment.ends_with('-')
                    && segment
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            });
        if well_formed {
            candidates.push(crate::platform_bridge::slugify_app_id(stripped));
            if let Some(last) = stripped.rsplit('.').next() {
                candidates.push(crate::platform_bridge::slugify_app_id(last));
            }
        }
    }
    if candidates.iter().any(|c| c == &exe) {
        IdentityVerdict::Verified
    } else if is_proxy_exe(&exe) {
        IdentityVerdict::Unverified
    } else {
        IdentityVerdict::Mismatch
    }
}

/// Apply the identity verdict to a new notification. Verified
/// keeps the claimed identity. Anything else is rewritten to
/// an `unverified-<exe>` app id (or `unverified-unknown`) with
/// `(unverified)` appended to the display name, so delivery
/// continues without inheriting the claimed app's permission
/// row or privileges. Returns the verdict for logging.
fn apply_sender_identity(
    new: &mut NewNotification,
    desktop_entry: Option<&str>,
    credentials: Option<&SenderCredentials>,
) -> IdentityVerdict {
    let verdict = classify_sender_identity(&new.app_id, &new.app_name, desktop_entry, credentials);
    if verdict != IdentityVerdict::Verified {
        let exe = credentials
            .and_then(|c| c.exe_path.as_deref())
            .and_then(exe_slug)
            .unwrap_or_else(|| "unknown".to_string());
        let mut app_id = format!("unverified-{exe}");
        app_id.truncate(128);
        new.app_id = app_id;
        // Keep the suffix inside the model's 60-char app-name
        // cap so truncation can never hide the marker.
        let claimed: String = new.app_name.trim().chars().take(47).collect();
        new.app_name = if claimed.is_empty() {
            "Unknown app (unverified)".to_string()
        } else {
            format!("{claimed} (unverified)")
        };
    }
    verdict
}

/// Upper bound on cached per-connection credentials; unique
/// sender names are never reused within a bus lifetime, so a
/// cached verdict stays valid for that connection. Cleared
/// wholesale when full (next posts re-resolve), never grown
/// by a connection flood.
pub const MAX_CACHED_CREDENTIALS: usize = 512;

/// Who created a live notification, bound to the item's
/// identity at creation/last owner replace. The identity
/// check matters after a shared-store merge reassigns a
/// colliding local id: the old id may then name a different
/// (disk) notification, which the original sender must not
/// suddenly own.
struct OwnerRecord {
    sender: String,
    app_id: String,
    title: String,
    // Body/actions are part of the identity: a merge collision
    // that keeps app/title/created but swaps the body (or its
    // actions) is a different notification, and ownership must
    // not transfer to it.
    body: String,
    actions: Vec<(String, String)>,
    created_unix: i64,
}

pub struct NotificationServer {
    pub center: Center,
    pending_signals: Vec<OutgoingSignal>,
    resident_ids: HashSet<u64>,
    /// Live notification id -> bus-authenticated unique sender
    /// name of the connection that created it. Session-scoped:
    /// unique names are meaningless across server restarts, so
    /// this is deliberately not persisted.
    owners: HashMap<u64, OwnerRecord>,
    /// Sender unique name -> resolved credentials (`None` =
    /// resolution failed; cached too, so a sender cannot force
    /// a bus round-trip per notification — fail-closed either
    /// way). Bounded by [`MAX_CACHED_CREDENTIALS`].
    credentials: HashMap<String, Option<SenderCredentials>>,
    /// Human log lines (Notify/close/action) for the headless
    /// `--serve-dbus` CLI; drained by the caller.
    pub event_log: Vec<String>,
    /// Sound engine honouring each post's recorded decision.
    /// `None` (the default) plays nothing and does not
    /// advertise the `sound` capability; `--serve-dbus`
    /// attaches one unless `--no-sound`.
    sound: Option<crate::sound::SoundEngine>,
}

impl Default for NotificationServer {
    fn default() -> Self {
        NotificationServer {
            center: Center::default(),
            pending_signals: Vec::new(),
            resident_ids: HashSet::new(),
            owners: HashMap::new(),
            credentials: HashMap::new(),
            event_log: Vec::new(),
            sound: None,
        }
    }
}

impl NotificationServer {
    pub fn new(center: Center) -> Self {
        NotificationServer {
            center,
            ..Default::default()
        }
    }

    /// Attach the sound engine that plays each Notify post's
    /// recorded sound decision (theme sound or chime).
    pub fn with_sound(mut self, sound: crate::sound::SoundEngine) -> Self {
        self.sound = Some(sound);
        self
    }

    /// Whether the `sound` capability claim is honest here.
    pub fn sound_capability(&self) -> bool {
        self.sound
            .as_ref()
            .map(|engine| engine.capability_honest())
            .unwrap_or(false)
    }

    pub fn drain_signals(&mut self) -> Vec<OutgoingSignal> {
        std::mem::take(&mut self.pending_signals)
    }

    /// Cached credentials for a sender connection, if the
    /// transport already resolved them. Outer `None` = not
    /// resolved yet; inner `None` = resolution failed.
    pub fn cached_sender_credentials(&self, sender: &str) -> Option<Option<SenderCredentials>> {
        self.credentials.get(sender).cloned()
    }

    /// Record resolved (or failed) credentials for a sender
    /// connection, bounded by [`MAX_CACHED_CREDENTIALS`].
    pub fn store_sender_credentials(
        &mut self,
        sender: &str,
        credentials: Option<SenderCredentials>,
    ) {
        if !is_unique_sender_name(sender) {
            return;
        }
        if self.credentials.len() >= MAX_CACHED_CREDENTIALS
            && !self.credentials.contains_key(sender)
        {
            self.credentials.clear();
        }
        self.credentials.insert(sender.to_string(), credentials);
    }

    fn push_signal(&mut self, signal: OutgoingSignal) {
        if self.pending_signals.len() >= MAX_PENDING_SIGNALS {
            self.pending_signals
                .drain(..self.pending_signals.len() - (MAX_PENDING_SIGNALS - 1));
        }
        self.pending_signals.push(signal);
    }

    /// Bounded, redacted event log: callers pass ids/app slugs
    /// only, never summaries or bodies.
    fn push_log(&mut self, line: String) {
        if self.event_log.len() >= MAX_EVENT_LOG {
            self.event_log
                .drain(..self.event_log.len() - (MAX_EVENT_LOG - 1));
        }
        self.event_log.push(sanitize_text(&line, 240, false));
    }

    fn queue_closed(&mut self, id: u64, reason: &CloseReason) {
        self.resident_ids.remove(&id);
        self.owners.remove(&id);
        self.push_signal(OutgoingSignal {
            member: "NotificationClosed",
            args: vec![
                Value::UInt32(u32::try_from(id).unwrap_or(0)),
                Value::UInt32(reason.dbus_code()),
            ],
        });
    }

    /// Drop owner/resident bookkeeping for ids no longer live
    /// (external store merge, clear-all, cap eviction), so the
    /// maps stay bounded by the live inbox.
    pub fn retain_live(&mut self) {
        let live: HashSet<u64> = self.center.items().iter().map(|n| n.id).collect();
        self.resident_ids.retain(|id| live.contains(id));
        self.owners.retain(|id, _| live.contains(id));
    }

    fn sender_owns(&self, id: u64, sender: &str) -> bool {
        match (self.owners.get(&id), self.center.get(id)) {
            (Some(owner), Some(item)) => {
                owner.sender == sender
                    && owner.app_id == item.app_id
                    && owner.title == item.title
                    && owner.body == item.body
                    && owner.actions
                        == item
                            .actions
                            .iter()
                            .map(|a| (a.id.clone(), a.label.clone()))
                            .collect::<Vec<_>>()
                    && owner.created_unix == item.created_unix
            }
            _ => false,
        }
    }

    /// User clicked an action in the UI. Emits `ActionInvoked`
    /// first, then `NotificationClosed` unless the notification
    /// is resident and the action is not `default`.
    pub fn invoke_action(&mut self, id: u64, action_id: &str, now_unix: i64) -> Result<(), String> {
        let exists = self
            .center
            .get(id)
            .ok_or_else(|| format!("no live notification with id {id}"))?
            .actions
            .iter()
            .any(|a| a.id == action_id);
        if !exists {
            return Err(format!(
                "notification {id} has no action {:?}",
                sanitize_text(action_id, 64, false)
            ));
        }
        if self.resident_ids.contains(&id) && action_id != "default" {
            self.push_signal(OutgoingSignal {
                member: "ActionInvoked",
                args: vec![
                    Value::UInt32(u32::try_from(id).unwrap_or(0)),
                    Value::String(action_id.to_string()),
                ],
            });
            self.push_log(format!(
                "action {:?} invoked on notification {id}",
                sanitize_text(action_id, 64, false)
            ));
            return Ok(()); // resident: stays live, signal only
        }
        // Close first: a signal must never claim an action that
        // the center then refused.
        self.center.invoke_action(id, action_id, now_unix)?;
        self.push_signal(OutgoingSignal {
            member: "ActionInvoked",
            args: vec![
                Value::UInt32(u32::try_from(id).unwrap_or(0)),
                Value::String(action_id.to_string()),
            ],
        });
        self.push_log(format!(
            "action {:?} invoked on notification {id}",
            sanitize_text(action_id, 64, false)
        ));
        self.queue_closed(id, &CloseReason::ActionInvoked(action_id.to_string()));
        Ok(())
    }

    /// User dismissed it in the UI: reason 2.
    pub fn dismiss(&mut self, id: u64, now_unix: i64) -> bool {
        let closed = self.center.dismiss(id, now_unix);
        if closed {
            self.queue_closed(id, &CloseReason::Dismissed);
            self.push_log(format!("notification {id} dismissed"));
        }
        closed
    }

    /// Expire due notifications: reason 1 each. Returns count.
    pub fn expire_due(&mut self, now_unix: i64) -> usize {
        let ids = self.center.expire_due_ids(now_unix);
        for id in &ids {
            self.queue_closed(*id, &CloseReason::Expired);
            self.push_log(format!("notification {id} expired"));
        }
        ids.len()
    }

    fn notify(
        &mut self,
        sender: &str,
        args: &[Value],
        now_unix: i64,
        credentials: Option<&SenderCredentials>,
    ) -> Reply {
        if args.len() != 8 {
            return invalid_args(format!("Notify takes 8 arguments, got {}", args.len()));
        }
        let (Some(app_name), Some(replaces_id), Some(app_icon), Some(summary), Some(body)) = (
            as_str(&args[0]),
            match &args[1] {
                Value::UInt32(v) => Some(*v),
                _ => None,
            },
            as_str(&args[2]),
            as_str(&args[3]),
            as_str(&args[4]),
        ) else {
            return invalid_args("Notify signature must be susssasa{sv}i");
        };
        let action_pairs: Vec<String> = match &args[5] {
            Value::Array { items, .. } => {
                // Bounded count and per-string length: extra
                // pairs beyond the model cap are ignored, not
                // cloned wholesale.
                let mut out = Vec::new();
                for item in items.iter().take(MAX_NOTIFY_ACTIONS) {
                    match as_str(item) {
                        Some(s) => out.push(crate::platform_bridge::bounded(s, 128)),
                        None => return invalid_args("Notify actions must be strings"),
                    }
                }
                out
            }
            _ => return invalid_args("Notify actions must be an array of strings"),
        };
        let hints: &[Value] = match &args[6] {
            Value::Array { items, .. } => items,
            _ => return invalid_args("Notify hints must be a{sv}"),
        };
        let expire_timeout_ms = match &args[7] {
            Value::Int32(v) => *v,
            _ => return invalid_args("Notify expire_timeout must be int32"),
        };
        // The hints argument is a{sv}: non-dict items,
        // non-string keys, and duplicate *consumed* keys are
        // InvalidArgs whole. First-wins duplicate handling
        // would persist a transient notification, downgrade a
        // critical one, or verify the wrong desktop-entry.
        // Unknown hints stay extensible and are ignored, but
        // consumed hints are scanned past the old cap so one
        // buried after many unknown hints is honored, never
        // silently defaulted.
        const CONSUMED_HINTS: [&str; 7] = [
            "urgency",
            "category",
            "desktop-entry",
            "transient",
            "resident",
            "suppress-sound",
            "sound-name",
        ];
        let mut seen_consumed: Vec<&str> = Vec::new();
        for item in hints {
            let Value::DictEntry(k, _) = item else {
                return invalid_args("Notify hints must be a{sv}");
            };
            let Some(key) = as_str(k) else {
                return invalid_args("Notify hint keys must be strings");
            };
            if CONSUMED_HINTS.contains(&key) {
                if seen_consumed.contains(&key) {
                    return invalid_args("Notify hints contain a duplicate consumed key");
                }
                seen_consumed.push(key);
            }
        }
        // Wrong-typed consumed hints are InvalidArgs, never
        // silently defaulted (a string "critical" must not
        // quietly become normal, nor a byte urgency be dropped).
        for (key, ok) in [
            (
                "urgency",
                matches!(hint(hints, "urgency"), None | Some(Value::Byte(0..=2))),
            ),
            (
                "category",
                matches!(hint(hints, "category"), None | Some(Value::String(_))),
            ),
            (
                "desktop-entry",
                matches!(hint(hints, "desktop-entry"), None | Some(Value::String(_))),
            ),
            (
                "transient",
                matches!(hint(hints, "transient"), None | Some(Value::Bool(_))),
            ),
            (
                "resident",
                matches!(hint(hints, "resident"), None | Some(Value::Bool(_))),
            ),
            (
                "suppress-sound",
                matches!(hint(hints, "suppress-sound"), None | Some(Value::Bool(_))),
            ),
            (
                "sound-name",
                matches!(hint(hints, "sound-name"), None | Some(Value::String(_))),
            ),
        ] {
            if !ok {
                return invalid_args(format!("Notify hint {key} has the wrong type"));
            }
        }
        let bounded = crate::platform_bridge::bounded;
        let params = DBusNotifyParams {
            app_name: bounded(app_name, 256),
            replaces_id,
            // Icon is accepted and ignored; do not retain a
            // sender-sized copy of it.
            app_icon: bounded(app_icon, 256),
            summary: bounded(summary, 512),
            body: bounded(body, 8192),
            action_pairs,
            urgency_hint: match hint(hints, "urgency") {
                Some(Value::Byte(b)) => Some(*b),
                _ => None,
            },
            category_hint: hint(hints, "category")
                .and_then(as_str)
                .map(|c| bounded(c, 256)),
            expire_timeout_ms,
        };
        let mut new = dbus_notify_to_new(&params);
        // desktop-entry is the stable app identity when present;
        // app_name is display text that may be localized.
        let desktop_entry = hint(hints, "desktop-entry")
            .and_then(as_str)
            .map(|entry| crate::platform_bridge::bounded(entry, 256))
            .filter(|entry| !entry.trim().is_empty());
        if let Some(entry) = &desktop_entry {
            new.app_id = crate::platform_bridge::slugify_app_id(entry);
        }
        // Verify the claimed identity against the sender
        // connection's PID/executable before it can touch the
        // claimed app's permission row. Unverified/mismatched
        // posts are rewritten to an unverified identity, not
        // rejected (the freedesktop spec has no authentication
        // and proxies legitimately post for other apps).
        let identity = apply_sender_identity(&mut new, desktop_entry.as_deref(), credentials);
        let transient = matches!(hint(hints, "transient"), Some(Value::Bool(true)));
        // Actually honor it: live only, never store/history.
        new.transient = transient;
        let resident = matches!(hint(hints, "resident"), Some(Value::Bool(true)));
        // Sound hints feed the recorded sound decision,
        // which the attached sound engine plays below: the
        // sender may ask for silence or name a theme sound,
        // the per-app setting and focus still win.
        new.suppress_sound = matches!(hint(hints, "suppress-sound"), Some(Value::Bool(true)));
        new.sound_name = hint(hints, "sound-name")
            .and_then(as_str)
            .map(|n| crate::platform_bridge::bounded(n, 256));
        // Only the creating connection may replace its live
        // notification. A replaces_id naming another sender's
        // (or an ownerless store-loaded) notification is
        // ignored and the post lands as a fresh item, so
        // copying an app_name cannot hijack its notification.
        if let Some(rid) = new.replaces_id {
            if !self.sender_owns(rid, sender) {
                new.replaces_id = None;
            }
        }
        let urgency = new.urgency;
        match self.center.post(new, now_unix) {
            Ok(outcome) => {
                // Honour the recorded sound decision. Silent
                // decisions (per-app off, focus, suppress-sound)
                // never reach a player; bursts coalesce in the
                // engine. Outcome is logged counts/label only.
                let sound_outcome = self.sound.as_mut().map(|engine| {
                    engine.play_decision(&outcome.sound, urgency, crate::sound::now_ms())
                });
                let id = outcome.id.unwrap_or(0);
                if id != 0 {
                    if let Some(item) = self.center.get(id) {
                        self.owners.insert(
                            id,
                            OwnerRecord {
                                sender: sender.to_string(),
                                app_id: item.app_id.clone(),
                                title: item.title.clone(),
                                body: item.body.clone(),
                                actions: item
                                    .actions
                                    .iter()
                                    .map(|a| (a.id.clone(), a.label.clone()))
                                    .collect(),
                                created_unix: item.created_unix,
                            },
                        );
                    }
                    if resident {
                        self.resident_ids.insert(id);
                    } else {
                        self.resident_ids.remove(&id);
                    }
                    // Redacted log: id + app slug + delivery,
                    // never the summary (message content).
                    self.push_log(format!(
                        "notify id={id} app={} delivery={} identity={}{}",
                        sanitize_text(
                            &self
                                .center
                                .get(id)
                                .map(|n| n.app_id.clone())
                                .unwrap_or_default(),
                            128,
                            false
                        ),
                        outcome.delivery.label(),
                        identity.label(),
                        if transient { " transient" } else { "" }
                    ));
                    if let Some(sound_outcome) = &sound_outcome {
                        self.push_log(format!("sound id={id} {}", sound_outcome.label()));
                    }
                } else {
                    self.push_log("notify suppressed".to_string());
                }
                // Owner/resident ids for items closed by other
                // paths (clear-all, cap eviction) must not
                // accumulate.
                self.retain_live();
                Reply::Return(vec![Value::UInt32(u32::try_from(id).unwrap_or(0))])
            }
            Err(e) => invalid_args(e),
        }
    }

    /// Dispatch one incoming message with no sender
    /// credentials: a `Notify` claim is then unverified and
    /// rewritten accordingly (fail closed). The transport
    /// uses [`NotificationServer::handle_message_with_identity`].
    pub fn handle_message(&mut self, msg: &Message, now_unix: i64) -> Reply {
        self.handle_message_with_identity(msg, now_unix, None)
    }

    /// Dispatch one incoming message. Only method calls to our
    /// object path get replies; everything else is `Reply::None`.
    /// `credentials` are the bus-reported PID/executable for
    /// the sender connection, used to verify a `Notify` app
    /// identity claim.
    pub fn handle_message_with_identity(
        &mut self,
        msg: &Message,
        now_unix: i64,
        credentials: Option<&SenderCredentials>,
    ) -> Reply {
        if msg.message_type != MessageType::MethodCall {
            return Reply::None;
        }
        if msg.fields.path.as_deref() != Some(DBUS_OBJECT_PATH) {
            return Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownObject",
                message: format!(
                    "no object at {}",
                    sanitize_text(msg.fields.path.as_deref().unwrap_or("<none>"), 128, false)
                ),
            };
        }
        let Some(interface) = msg.fields.interface.as_deref() else {
            return Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                message: "method call has no interface".into(),
            };
        };
        // A call addressed to a different well-known name is
        // not ours to answer, however it reached us. (A unique
        // `:1.N` destination is checked exactly by the
        // transport, which knows our own unique name.)
        if let Some(dest) = msg.fields.destination.as_deref() {
            if dest != DBUS_INTERFACE && !is_unique_sender_name(dest) {
                return Reply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownObject",
                    message: format!(
                        "no object for destination {}",
                        sanitize_text(dest, 128, false)
                    ),
                };
            }
        }
        let member = msg.fields.member.as_deref().unwrap_or("");
        // Mutating methods require the bus-authenticated unique
        // sender. Identity claimed in the body (app_name,
        // desktop-entry) never substitutes for it.
        let sender = msg.fields.sender.as_deref().unwrap_or("");
        if interface == DBUS_INTERFACE
            && matches!(member, "Notify" | "CloseNotification")
            && !is_unique_sender_name(sender)
        {
            return access_denied(
                "Notify/CloseNotification require a bus-authenticated unique sender",
            );
        }
        let args = match msg.body_values() {
            Ok(values) => values,
            Err(e) => return invalid_args(format!("undecodable body: {e}")),
        };
        match (interface, member) {
            (DBUS_INTERFACE, "Notify") => self.notify(sender, &args, now_unix, credentials),
            (DBUS_INTERFACE, "CloseNotification") => match args.as_slice() {
                [Value::UInt32(id)] => {
                    let id = u64::from(*id);
                    // Only the creating connection may close
                    // its notification. Anyone else's close is
                    // a silent no-op (same reply as an unknown
                    // id, so existence is not leaked).
                    if self.sender_owns(id, sender) && self.center.close_by_call(id, now_unix) {
                        self.queue_closed(id, &CloseReason::ClosedByCall);
                        self.push_log(format!("notification {id} closed by app"));
                    }
                    Reply::Return(vec![])
                }
                _ => invalid_args("CloseNotification takes one uint32 id"),
            },
            (DBUS_INTERFACE, "GetCapabilities") if args.is_empty() => {
                Reply::Return(vec![Value::array(
                    "s",
                    dbus_capabilities(self.sound_capability())
                        .into_iter()
                        .map(|c| Value::String(c.to_string()))
                        .collect(),
                )])
            }
            (DBUS_INTERFACE, "GetServerInformation") if args.is_empty() => Reply::Return(vec![
                Value::String(SERVER_NAME.into()),
                Value::String(SERVER_VENDOR.into()),
                Value::String(SERVER_VERSION.into()),
                Value::String(SPEC_VERSION.into()),
            ]),
            ("org.freedesktop.DBus.Introspectable", "Introspect") if args.is_empty() => {
                Reply::Return(vec![Value::String(INTROSPECTION_XML.into())])
            }
            ("org.freedesktop.DBus.Properties", "GetAll")
                if matches!(args.as_slice(), [Value::String(_)]) =>
            {
                Reply::Return(vec![Value::dict("s", "v", vec![])])
            }
            ("org.freedesktop.DBus.Properties", "Get")
                if matches!(args.as_slice(), [Value::String(_), Value::String(_)]) =>
            {
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "org.freedesktop.Notifications has no properties".into(),
                }
            }
            (DBUS_INTERFACE, "GetCapabilities")
            | (DBUS_INTERFACE, "GetServerInformation")
            | ("org.freedesktop.DBus.Introspectable", "Introspect")
            | ("org.freedesktop.DBus.Properties", "GetAll")
            | ("org.freedesktop.DBus.Properties", "Get") => {
                invalid_args("wrong number or type of arguments")
            }
            _ => Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                message: format!(
                    "no method {}.{}",
                    sanitize_text(interface, 128, false),
                    sanitize_text(member, 128, false)
                ),
            },
        }
    }
}

// ---------- session-bus transport (Unix) ----------

#[cfg(unix)]
pub mod transport {
    use super::*;
    use platform::dbus_client::{session_bus_addresses, Connection};
    use std::time::Duration;

    /// RequestName flag: fail instead of queueing behind the
    /// current owner. We never pass REPLACE_EXISTING.
    pub const NAME_FLAG_DO_NOT_QUEUE: u32 = 4;

    /// Connect to the session bus and politely own
    /// `org.freedesktop.Notifications`. Errors (naming the likely
    /// incumbent) when another daemon already owns it.
    pub fn connect_and_own() -> Result<Connection, String> {
        let addresses = session_bus_addresses().map_err(|e| e.to_string())?;
        let mut conn =
            Connection::connect_any(&addresses).map_err(|e| format!("no session bus ({e})"))?;
        let code = conn
            .request_name(DBUS_INTERFACE, NAME_FLAG_DO_NOT_QUEUE)
            .map_err(|e| format!("RequestName failed: {e}"))?;
        match code {
            1 | 4 => Ok(conn), // primary owner / already owner
            3 => Err(
                "org.freedesktop.Notifications is already owned by another daemon; \
                 not stealing it (stop that daemon or run in a private session bus)"
                    .into(),
            ),
            other => Err(format!("RequestName returned unexpected code {other}")),
        }
    }

    /// Parse the start-time field (22) of a `/proc/<pid>/stat`
    /// line. The comm field in parentheses may contain spaces
    /// and parentheses, so fields are counted from the last
    /// `)`: the remainder starts at field 3, making start-time
    /// index 19 of the remainder.
    pub fn parse_proc_stat_start_time(stat: &str) -> Option<u64> {
        // Shape: `<pid> (<comm>) <state> ...` with a canonical
        // pid and a non-empty comm; a bare `) ...` tail or a
        // `+123`/`0123` spelling is not a kernel stat line.
        let (pid, rest) = stat.split_once(" (")?;
        if pid.is_empty()
            || !pid.bytes().all(|b| b.is_ascii_digit())
            || (pid.len() > 1 && pid.starts_with('0'))
            || pid.parse::<u32>().ok()? == 0
        {
            return None;
        }
        let (comm, after_comm) = rest.rsplit_once(')')?;
        if comm.is_empty() || !after_comm.starts_with(' ') {
            return None;
        }
        let start = after_comm.split_whitespace().nth(19)?;
        if start.is_empty()
            || !start.bytes().all(|b| b.is_ascii_digit())
            || (start.len() > 1 && start.starts_with('0'))
        {
            return None;
        }
        start.parse().ok().filter(|v| *v != 0)
    }

    /// Executable path of `pid` from `/proc/<pid>/exe` (Linux).
    /// The process start time is read before and after the
    /// link, so a PID recycled mid-read is detected and
    /// reported as unknown instead of attributing the new
    /// process's executable to the bus sender.
    #[cfg(target_os = "linux")]
    fn proc_exe_path(pid: u32) -> Option<String> {
        let start_before = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let start_before = parse_proc_stat_start_time(&start_before)?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let start_after = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        if parse_proc_stat_start_time(&start_after)? != start_before {
            return None;
        }
        let exe = exe.to_string_lossy().into_owned();
        if exe.is_empty() || exe.len() > 4096 {
            None
        } else {
            Some(exe)
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn proc_exe_path(_pid: u32) -> Option<String> {
        // No /proc on macOS/other Unix: identity stays
        // unverified rather than guessed from the PID alone.
        None
    }

    /// Resolve a sender connection's credentials from the bus
    /// daemon: `GetConnectionUnixProcessID` (the daemon's own
    /// record from the socket credentials, not sender-claimed)
    /// plus the process executable where readable. Any failure
    /// (daemon without the method, sender already gone, exe
    /// unreadable) yields `None`/exe-less credentials and the
    /// notification is marked unverified — never assumed.
    pub fn resolve_sender_credentials(
        conn: &mut Connection,
        sender: &str,
    ) -> Option<SenderCredentials> {
        if !is_unique_sender_name(sender) {
            return None;
        }
        let values = conn
            .call_timeout(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetConnectionUnixProcessID",
                &[Value::String(sender.to_string())],
                Duration::from_secs(2),
            )
            .ok()?;
        let pid = match values.into_iter().next() {
            Some(Value::UInt32(pid)) if pid != 0 => pid,
            _ => return None,
        };
        Some(SenderCredentials {
            pid,
            exe_path: proc_exe_path(pid),
        })
    }

    /// One serve iteration: wait up to `timeout` for a call,
    /// reply, emit queued signals, expire due notifications.
    /// Returns true if a message was handled.
    pub fn serve_once(
        server: &mut NotificationServer,
        conn: &mut Connection,
        timeout: Duration,
        now_unix: i64,
    ) -> Result<bool, String> {
        let msg = conn
            .recv_message(timeout)
            .map_err(|e| format!("session bus read failed: {e}"))?;
        let mut handled = false;
        if let Some(msg) = msg {
            // Exact destination check: a call addressed to a
            // different unique connection is not ours, even
            // though dispatch accepts unique-name destinations
            // in principle.
            let for_us = match msg.fields.destination.as_deref() {
                None => true,
                Some(dest) => dest == DBUS_INTERFACE || dest == conn.unique_name(),
            };
            if for_us {
                handled = true;
                // Verify a Notify sender's app-identity claim
                // against its bus-reported PID/executable
                // (cached per connection). Resolution failure
                // is fail-closed unverified, not a serve error.
                let credentials = if msg.fields.interface.as_deref() == Some(DBUS_INTERFACE)
                    && msg.fields.member.as_deref() == Some("Notify")
                {
                    match msg.fields.sender.as_deref() {
                        Some(sender) if is_unique_sender_name(sender) => {
                            match server.cached_sender_credentials(sender) {
                                Some(cached) => cached,
                                None => {
                                    let resolved = resolve_sender_credentials(conn, sender);
                                    server.store_sender_credentials(sender, resolved.clone());
                                    resolved
                                }
                            }
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let reply =
                    server.handle_message_with_identity(&msg, now_unix, credentials.as_ref());
                // FLAG_NO_REPLY_EXPECTED = 1.
                if msg.flags & 1 == 0 {
                    let outgoing = match reply {
                        Reply::Return(values) => Some(
                            Message::method_return(
                                conn.next_serial(),
                                msg.serial,
                                msg.fields.sender.as_deref(),
                                &values,
                            )
                            .map_err(|e| e.to_string())?,
                        ),
                        Reply::Error { name, message } => Some(
                            Message::error(
                                conn.next_serial(),
                                msg.serial,
                                msg.fields.sender.as_deref(),
                                name,
                                &message,
                            )
                            .map_err(|e| e.to_string())?,
                        ),
                        Reply::None => None,
                    };
                    if let Some(outgoing) = outgoing {
                        conn.send(&outgoing)
                            .map_err(|e| format!("reply send failed: {e}"))?;
                    }
                }
            }
        }
        server.expire_due(now_unix);
        for signal in server.drain_signals() {
            conn.send_signal(
                DBUS_OBJECT_PATH,
                DBUS_INTERFACE,
                signal.member,
                &signal.args,
            )
            .map_err(|e| format!("signal send failed: {e}"))?;
        }
        Ok(handled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn call(member: &str, args: Vec<Value>) -> Message {
        call_from(":1.42", member, args)
    }

    fn call_from(sender: &str, member: &str, args: Vec<Value>) -> Message {
        let mut msg = Message::method_call(
            7,
            Some(DBUS_INTERFACE),
            DBUS_OBJECT_PATH,
            Some(DBUS_INTERFACE),
            member,
            &args,
        )
        .unwrap();
        // As the bus daemon would stamp it.
        msg.fields.sender = Some(sender.to_string());
        msg
    }

    pub(super) fn notify_args(actions: Vec<&str>, hints: Vec<(Value, Value)>) -> Vec<Value> {
        vec![
            Value::String("Firefox".into()),
            Value::UInt32(0),
            Value::String(String::new()),
            Value::String("Download complete".into()),
            Value::String("<b>file.zip</b> done".into()),
            Value::array(
                "s",
                actions
                    .into_iter()
                    .map(|a| Value::String(a.into()))
                    .collect(),
            ),
            Value::dict("s", "v", hints),
            Value::Int32(-1),
        ]
    }

    pub(super) fn hint_pair(key: &str, value: Value) -> (Value, Value) {
        (Value::String(key.into()), Value::variant(value).unwrap())
    }

    #[test]
    fn notify_round_trip_with_actions_and_hints() {
        let mut server = NotificationServer::default();
        // Verified sender: bus PID whose executable matches
        // the claimed desktop-entry, so identity is kept.
        let firefox = SenderCredentials {
            pid: 4242,
            exe_path: Some("/usr/lib/firefox/firefox".into()),
        };
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec!["default", "Open", "show", "Show in folder"],
                    vec![
                        hint_pair("urgency", Value::Byte(2)),
                        hint_pair("category", Value::String("transfer.complete".into())),
                        hint_pair("desktop-entry", Value::String("firefox".into())),
                    ],
                ),
            ),
            1000,
            Some(&firefox),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        let n = server.center.get(1).unwrap();
        assert_eq!(n.app_id, "firefox");
        assert_eq!(n.body, "file.zip done");
        assert_eq!(n.actions.len(), 2);
        assert_eq!(n.urgency, crate::model::Urgency::Critical);

        // ActionInvoked precedes NotificationClosed(reason 3).
        server.invoke_action(1, "show", 1010).unwrap();
        let signals = server.drain_signals();
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0].member, "ActionInvoked");
        assert_eq!(
            signals[0].args,
            vec![Value::UInt32(1), Value::String("show".into())]
        );
        assert_eq!(signals[1].member, "NotificationClosed");
        assert_eq!(signals[1].args, vec![Value::UInt32(1), Value::UInt32(3)]);
        assert!(server.center.get(1).is_none());
        assert!(server.invoke_action(1, "show", 1011).is_err());
    }

    #[test]
    fn hostile_notify_is_bounded_and_log_redacted() {
        let mut server = NotificationServer::default();
        // Hostile but encodable: the transport message cap
        // rejects larger payloads before the server sees them.
        let big = "s".repeat(20_000);
        let mut args = notify_args(
            (0..1000).map(|_| "k").collect(),
            (0..100)
                .map(|i| hint_pair(&format!("hint{i}"), Value::String(big.clone())))
                .collect(),
        );
        args[0] = Value::String(big.clone());
        args[3] = Value::String(format!("Secret summary {big}"));
        args[4] = Value::String(big);
        let reply = server.handle_message(&call("Notify", args), 1000);
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        let n = &server.center.items()[0];
        assert!(n.title.chars().count() <= 120);
        assert!(n.body.chars().count() <= 1000);
        assert!(n.actions.len() <= 5);
        assert!(
            server
                .event_log
                .iter()
                .all(|l| !l.contains("Secret summary")),
            "event log must not carry summaries: {:?}",
            server.event_log
        );
        // Flood: log and signal queues stay capped.
        for i in 0..600 {
            let mut a = notify_args(vec![], vec![]);
            a[3] = Value::String(format!("Flood {i}"));
            server.handle_message(&call("Notify", a), 1000 + i);
            if let Some(id) = server.center.items().first().map(|n| n.id) {
                server.dismiss(id, 1000 + i);
            }
        }
        assert!(server.event_log.len() <= MAX_EVENT_LOG);
        assert!(server.drain_signals().len() <= MAX_PENDING_SIGNALS);
        // CloseNotification with extra args is invalid.
        let reply = server.handle_message(
            &call(
                "CloseNotification",
                vec![Value::UInt32(1), Value::UInt32(2)],
            ),
            2000,
        );
        assert!(matches!(reply, Reply::Error { .. }), "{reply:?}");
    }

    #[test]
    fn replace_close_expire_and_dismiss_signals() {
        let mut server = NotificationServer::default();
        let mut args = notify_args(vec![], vec![]);
        server.handle_message(&call("Notify", args.clone()), 1000);
        args[1] = Value::UInt32(1); // replaces_id
        args[3] = Value::String("Updated".into());
        let reply = server.handle_message(&call("Notify", args), 1005);
        assert_eq!(
            reply,
            Reply::Return(vec![Value::UInt32(1)]),
            "replace keeps id"
        );
        assert_eq!(server.center.items().len(), 1);
        assert_eq!(server.center.get(1).unwrap().title, "Updated");

        // CloseNotification: reason 3, history records closed-by-call.
        let reply = server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1010);
        assert_eq!(reply, Reply::Return(vec![]));
        assert_eq!(
            server.drain_signals()[0].args,
            vec![Value::UInt32(1), Value::UInt32(3)]
        );
        assert_eq!(server.center.history()[0].reason, CloseReason::ClosedByCall);
        // Closing again is a no-op with no second signal.
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1011);
        assert!(server.drain_signals().is_empty());

        // Expiry: reason 1. Dismiss: reason 2.
        let mut args = notify_args(vec![], vec![]);
        args[7] = Value::Int32(1000); // 1s
        server.handle_message(&call("Notify", args), 2000);
        assert_eq!(server.expire_due(2002), 1);
        assert_eq!(server.drain_signals()[0].args[1], Value::UInt32(1));
        server.handle_message(&call("Notify", notify_args(vec![], vec![])), 3000);
        let id = server.center.items()[0].id;
        assert!(server.dismiss(id, 3001));
        assert_eq!(server.drain_signals()[0].args[1], Value::UInt32(2));
    }

    #[test]
    fn resident_action_stays_live_except_default() {
        let mut server = NotificationServer::default();
        server.handle_message(
            &call(
                "Notify",
                notify_args(
                    vec!["default", "Open", "snooze", "Snooze"],
                    vec![hint_pair("resident", Value::Bool(true))],
                ),
            ),
            1000,
        );
        server.invoke_action(1, "snooze", 1001).unwrap();
        assert!(server.center.get(1).is_some(), "resident stays live");
        assert_eq!(server.drain_signals().len(), 1, "ActionInvoked only");
        server.invoke_action(1, "default", 1002).unwrap();
        assert!(
            server.center.get(1).is_none(),
            "default closes even resident"
        );
    }

    #[test]
    fn depth_strict_args_and_wrong_typed_hints() {
        let mut server = NotificationServer::default();
        // Extra args on no-arg methods are InvalidArgs, not success.
        assert!(matches!(
            server.handle_message(&call("GetCapabilities", vec![Value::String("x".into())]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        assert!(matches!(
            server.handle_message(&call("GetServerInformation", vec![Value::UInt32(1)]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        // Wrong-typed urgency hint is refused, not silently defaulted.
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("urgency", Value::String("critical".into()))],
                ),
            ),
            1000,
        );
        assert!(
            matches!(
                reply,
                Reply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    ..
                }
            ),
            "{reply:?}"
        );
        assert!(server.center.items().is_empty());
        // Huge action id in error is bounded/sanitized.
        let err = server
            .invoke_action(1, &format!("x\u{1b}{}", "y".repeat(100_000)), 1000)
            .unwrap_err();
        assert!(
            err.chars().count() <= 160 && !err.chars().any(|c| c.is_control()),
            "{}",
            err.len()
        );
    }

    #[test]
    fn sound_hints_consumed_and_wrong_typed_refused() {
        use crate::model::SoundDecision;
        let mut server = NotificationServer::default();
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![
                        hint_pair("suppress-sound", Value::Bool(true)),
                        hint_pair("sound-name", Value::String("bell".into())),
                    ],
                ),
            ),
            1000,
        );
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        let item = &server.center.items()[0];
        assert_eq!(item.sound_name.as_deref(), Some("bell"));
        assert!(matches!(item.sound, SoundDecision::Silent(_)));
        // Wrong-typed and duplicate consumed sound hints are
        // InvalidArgs whole, never silently defaulted.
        for hints in [
            vec![hint_pair("suppress-sound", Value::String("yes".into()))],
            vec![hint_pair("sound-name", Value::Bool(true))],
            vec![
                hint_pair("sound-name", Value::String("a".into())),
                hint_pair("sound-name", Value::String("b".into())),
            ],
        ] {
            let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
            assert!(
                matches!(
                    reply,
                    Reply::Error {
                        name: "org.freedesktop.DBus.Error.InvalidArgs",
                        ..
                    }
                ),
                "{reply:?}"
            );
        }
        assert_eq!(server.center.items().len(), 1);
    }

    #[test]
    fn sound_engine_plays_notify_and_gates_capability() {
        use crate::sound::{PlayPlan, SoundEngine, SoundOs, SoundRunner};
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct CountingRunner(Arc<Mutex<Vec<PlayPlan>>>);
        impl SoundRunner for CountingRunner {
            fn start(&mut self, plan: PlayPlan) -> Result<String, String> {
                let via = plan.via.clone();
                self.0.lock().unwrap().push(plan);
                Ok(via)
            }
        }

        let caps_of = |server: &mut NotificationServer| -> Vec<String> {
            match server.handle_message(&call("GetCapabilities", vec![]), 0) {
                Reply::Return(values) => match &values[0] {
                    Value::Array { items, .. } => items
                        .iter()
                        .filter_map(as_str)
                        .map(|c| c.to_string())
                        .collect(),
                    other => panic!("capabilities not an array: {other:?}"),
                },
                other => panic!("unexpected reply {other:?}"),
            }
        };

        // No engine attached: no sound capability claim.
        let mut server = NotificationServer::default();
        assert!(!caps_of(&mut server).contains(&"sound".to_string()));

        let runner = CountingRunner::default();
        let plans = runner.0.clone();
        let engine = SoundEngine::with_parts(
            true,
            SoundOs::Linux,
            Vec::new(),
            Box::new(|p| p == "paplay"),
            Box::new(runner),
        );
        let mut server = NotificationServer::default().with_sound(engine);
        assert!(caps_of(&mut server).contains(&"sound".to_string()));

        // A normal Notify plays the chime through paplay.
        let reply = server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        assert_eq!(plans.lock().unwrap().len(), 1);
        assert_eq!(plans.lock().unwrap()[0].program, "paplay");
        assert!(server
            .event_log
            .iter()
            .any(|l| l.contains("sound played (chime via paplay)")));

        // suppress-sound never reaches the player.
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(vec![], vec![hint_pair("suppress-sound", Value::Bool(true))]),
            ),
            1001,
        );
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        assert_eq!(plans.lock().unwrap().len(), 1);
    }

    #[test]
    fn capabilities_server_info_introspection_and_errors() {
        let mut server = NotificationServer::default();
        match server.handle_message(&call("GetCapabilities", vec![]), 0) {
            Reply::Return(values) => match &values[0] {
                Value::Array { items, .. } => {
                    let caps: Vec<&str> = items.iter().filter_map(as_str).collect();
                    assert!(caps.contains(&"actions") && caps.contains(&"body"));
                    assert!(!caps.contains(&"body-markup"), "do not over-advertise");
                }
                other => panic!("capabilities not an array: {other:?}"),
            },
            other => panic!("unexpected reply {other:?}"),
        }
        match server.handle_message(&call("GetServerInformation", vec![]), 0) {
            Reply::Return(values) => {
                assert_eq!(values.len(), 4);
                assert_eq!(as_str(&values[3]), Some(SPEC_VERSION));
            }
            other => panic!("unexpected reply {other:?}"),
        }
        let mut introspect = Message::method_call(
            1,
            Some(DBUS_INTERFACE),
            DBUS_OBJECT_PATH,
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            &[],
        )
        .unwrap();
        introspect.fields.sender = Some(":1.42".into());
        match server.handle_message(&introspect, 0) {
            Reply::Return(values) => {
                let xml = as_str(&values[0]).unwrap();
                assert!(xml.contains("ActionInvoked") && xml.contains("Notify"));
            }
            other => panic!("unexpected reply {other:?}"),
        }
        // Unknown method / bad args / wrong path are D-Bus errors,
        // never panics or silent drops.
        assert!(matches!(
            server.handle_message(&call("Explode", vec![]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownMethod",
                ..
            }
        ));
        assert!(matches!(
            server.handle_message(&call("Notify", vec![Value::String("x".into())]), 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        ));
        let wrong_path = Message::method_call(
            1,
            Some(DBUS_INTERFACE),
            "/org/example/Nope",
            Some(DBUS_INTERFACE),
            "Notify",
            &[],
        )
        .unwrap();
        assert!(matches!(
            server.handle_message(&wrong_path, 0),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownObject",
                ..
            }
        ));
    }
    #[test]
    fn depth_sender_must_be_bus_authenticated_and_owns_its_notification() {
        let mut server = NotificationServer::default();
        // No sender header (never went through a bus): refused,
        // however convincing the claimed app_name is.
        let mut forged = call("Notify", notify_args(vec![], vec![]));
        forged.fields.sender = None;
        assert!(matches!(
            server.handle_message(&forged, 1000),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.AccessDenied",
                ..
            }
        ));
        // A well-known name in the sender header is a forgery:
        // the daemon only ever stamps unique `:1.N` names.
        assert!(matches!(
            server.handle_message(
                &call_from("org.mozilla.firefox", "Notify", notify_args(vec![], vec![])),
                1000
            ),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.AccessDenied",
                ..
            }
        ));
        assert!(server.center.items().is_empty());
        assert!(is_unique_sender_name(":1.42"));
        assert!(!is_unique_sender_name(":1"));
        assert!(!is_unique_sender_name(":1.42.7"));
        assert!(!is_unique_sender_name("org.example.App"));
        assert!(!is_unique_sender_name(":a.b"));

        // Owner posts; a different connection copying the same
        // app_name can neither replace nor close it.
        let reply = server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1000);
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        let mut hijack = notify_args(vec![], vec![]);
        hijack[1] = Value::UInt32(1); // replaces_id
        hijack[3] = Value::String("Hijacked".into());
        let reply = server.handle_message(&call_from(":1.99", "Notify", hijack), 1001);
        assert_eq!(
            reply,
            Reply::Return(vec![Value::UInt32(2)]),
            "foreign replaces_id lands as a fresh item"
        );
        assert_eq!(server.center.get(1).unwrap().title, "Download complete");
        let reply = server.handle_message(
            &call_from(":1.99", "CloseNotification", vec![Value::UInt32(1)]),
            1002,
        );
        assert_eq!(reply, Reply::Return(vec![]), "silent no-op");
        assert!(server.center.get(1).is_some(), "foreign close refused");
        assert!(server.drain_signals().is_empty());
        // The owner can still replace and close its own.
        let mut update = notify_args(vec![], vec![]);
        update[1] = Value::UInt32(1);
        update[3] = Value::String("Updated by owner".into());
        assert_eq!(
            server.handle_message(&call("Notify", update), 1003),
            Reply::Return(vec![Value::UInt32(1)])
        );
        assert_eq!(server.center.get(1).unwrap().title, "Updated by owner");
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1004);
        assert!(server.center.get(1).is_none());
        assert_eq!(server.drain_signals().len(), 1);

        // After a store merge reassigns a colliding local id,
        // the old id names the disk notification: the original
        // sender must not own that different item.
        let mut server2 = NotificationServer::default();
        server2.handle_message(&call("Notify", notify_args(vec![], vec![])), 2000);
        let mut disk = Center::default();
        disk.post(
            crate::model::NewNotification::new("cal", "Cal", "Disk item", "b"),
            2000,
        )
        .unwrap();
        server2.center = crate::persist::merge_centers(&Center::default(), &server2.center, &disk);
        server2.retain_live();
        assert_eq!(server2.center.get(1).unwrap().title, "Disk item");
        server2.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 2001);
        assert!(
            server2.center.get(1).is_some(),
            "ownership does not transfer across an id-collision merge"
        );

        // A call addressed to another well-known name is not
        // answered as if it were ours.
        let mut misaddressed = call("Notify", notify_args(vec![], vec![]));
        misaddressed.fields.destination = Some("org.example.Other".into());
        assert!(matches!(
            server.handle_message(&misaddressed, 1005),
            Reply::Error {
                name: "org.freedesktop.DBus.Error.UnknownObject",
                ..
            }
        ));
    }

    fn creds(exe: &str) -> SenderCredentials {
        SenderCredentials {
            pid: 4242,
            exe_path: Some(exe.into()),
        }
    }

    #[test]
    fn depth_identity_classification_table() {
        // Exact matches verify: app_name slug, desktop-entry
        // slug, and desktop-entry last component.
        assert_eq!(
            classify_sender_identity("firefox", "Firefox", None, Some(&creds("/usr/bin/firefox"))),
            IdentityVerdict::Verified
        );
        assert_eq!(
            classify_sender_identity(
                "org-mozilla-firefox",
                "Mozilla Firefox",
                Some("org.mozilla.firefox"),
                Some(&creds("/usr/lib/firefox/firefox"))
            ),
            IdentityVerdict::Verified
        );
        assert_eq!(
            classify_sender_identity(
                "org-mozilla-firefox",
                "Firefox",
                Some("org.mozilla.firefox.desktop"),
                Some(&creds("/opt/firefox (deleted)"))
            ),
            IdentityVerdict::Verified
        );
        // Lookalikes do not verify.
        for exe in ["/tmp/evil-firefox", "/usr/bin/firefox-esr", "/tmp/firefox2"] {
            assert_eq!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Mismatch,
                "{exe}"
            );
        }
        // Proxies/interpreters are unverified, not mismatched:
        // the real client behind them is unknowable.
        for exe in [
            "/usr/bin/notify-send",
            "/usr/bin/python3.12",
            "/usr/bin/python",
            "/usr/lib/xdg-desktop-portal",
            "/bin/bash",
        ] {
            assert_eq!(
                classify_sender_identity("firefox", "Firefox", None, Some(&creds(exe))),
                IdentityVerdict::Unverified,
                "{exe}"
            );
        }
        // A proxy claiming itself verifies.
        assert_eq!(
            classify_sender_identity(
                "notify-send",
                "notify-send",
                None,
                Some(&creds("/usr/bin/notify-send"))
            ),
            IdentityVerdict::Verified
        );
        // Missing/unusable credentials fail closed.
        assert_eq!(
            classify_sender_identity("firefox", "Firefox", None, None),
            IdentityVerdict::Unverified
        );
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                None,
                Some(&SenderCredentials {
                    pid: 0,
                    exe_path: Some("/usr/bin/firefox".into())
                })
            ),
            IdentityVerdict::Unverified
        );
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                None,
                Some(&SenderCredentials {
                    pid: 7,
                    exe_path: None
                })
            ),
            IdentityVerdict::Unverified
        );
        assert_eq!(exe_slug("/usr/bin/Firefox.exe"), Some("firefox".into()));
        assert_eq!(exe_slug("/"), None);
        // /proc stat start-time parsing with a hostile comm.
        let stat = "123 (weird ) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
        #[cfg(unix)]
        assert_eq!(transport::parse_proc_stat_start_time(stat), Some(999));
        #[cfg(unix)]
        assert_eq!(transport::parse_proc_stat_start_time("garbage"), None);
    }

    #[test]
    fn depth_unverified_identity_cannot_inherit_claimed_app_privileges() {
        let mut server = NotificationServer::default();
        // Firefox is focus-allow-listed; Focus mode is on.
        server.center.focus = crate::model::FocusMode::Focus;
        server
            .center
            .permission_mut("firefox", "Firefox")
            .allow_in_focus = true;
        // An impostor executable claiming Firefox (with
        // desktop-entry) is delivered, but as unverified-evil:
        // no firefox permission row is touched and the focus
        // privilege is not inherited (silent, not banner).
        let evil = creds("/tmp/evil");
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("desktop-entry", Value::String("firefox".into()))],
                ),
            ),
            1000,
            Some(&evil),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        let n = server.center.get(1).unwrap();
        assert_eq!(n.app_id, "unverified-evil");
        assert_eq!(n.app_name, "Firefox (unverified)");
        assert!(server.center.permission("unverified-evil").is_some());
        assert!(
            server
                .event_log
                .iter()
                .any(|l| l.contains("identity=mismatch")),
            "{:?}",
            server.event_log
        );
        // The real Firefox (verified exe) keeps its identity
        // and its focus privilege: banner delivery.
        let firefox = creds("/usr/lib/firefox/firefox");
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("desktop-entry", Value::String("firefox".into()))],
                ),
            ),
            1001,
            Some(&firefox),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(2)]));
        assert_eq!(server.center.get(2).unwrap().app_id, "firefox");
        assert_eq!(server.center.get(2).unwrap().app_name, "Firefox");
        // No credentials at all (direct caller): unverified-unknown.
        let reply = server.handle_message(&call("Notify", notify_args(vec![], vec![])), 1002);
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(3)]));
        assert_eq!(server.center.get(3).unwrap().app_id, "unverified-unknown");
        // Blocking the unverified identity blocks the impostor
        // without blocking real Firefox.
        server
            .center
            .permission_mut("unverified-evil", "Firefox (unverified)")
            .allowed = false;
        let reply = server.handle_message_with_identity(
            &call(
                "Notify",
                notify_args(
                    vec![],
                    vec![hint_pair("desktop-entry", Value::String("firefox".into()))],
                ),
            ),
            1003,
            Some(&evil),
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(0)]), "suppressed");
        // Credentials cache is bounded and rejects non-unique names.
        for i in 0..(MAX_CACHED_CREDENTIALS + 10) {
            server.store_sender_credentials(&format!(":1.{i}"), None);
        }
        assert!(server.credentials.len() <= MAX_CACHED_CREDENTIALS);
        server.store_sender_credentials("org.example.App", None);
        assert!(server
            .cached_sender_credentials("org.example.App")
            .is_none());
    }

    #[test]
    fn proof26_transient_not_persisted_or_history_and_merge_owner_body() {
        // transient hint: live banner only, never the shared
        // store and never history after close.
        let mut server = NotificationServer::default();
        let reply = server.handle_message(
            &call(
                "Notify",
                notify_args(vec![], vec![hint_pair("transient", Value::Bool(true))]),
            ),
            1000,
        );
        assert_eq!(reply, Reply::Return(vec![Value::UInt32(1)]));
        assert!(server.center.get(1).is_some(), "transient still shows live");
        let stored = crate::persist::serialize(&server.center);
        assert!(
            !stored.contains("Download complete"),
            "transient title persisted: {stored}"
        );
        assert!(
            !stored.contains("file.zip"),
            "transient body persisted: {stored}"
        );
        server.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 1001);
        assert!(
            server.center.history().is_empty(),
            "transient entered history"
        );

        // Merge-owner: a disk item colliding on id/app/title/
        // created but with a different body is a different
        // notification; the original sender must not own it.
        let mut server2 = NotificationServer::default();
        server2.handle_message(&call("Notify", notify_args(vec![], vec![])), 2000);
        let owned = server2.center.get(1).unwrap().clone();
        let mut disk = Center::default();
        disk.post(
            crate::model::NewNotification::new(
                owned.app_id.clone(),
                owned.app_name.clone(),
                owned.title.clone(),
                "a different body entirely",
            ),
            2000,
        )
        .unwrap();
        server2.center = crate::persist::merge_centers(&Center::default(), &server2.center, &disk);
        server2.retain_live();
        assert_eq!(
            server2.center.get(1).unwrap().body,
            "a different body entirely"
        );
        server2.handle_message(&call("CloseNotification", vec![Value::UInt32(1)]), 2001);
        assert!(
            server2.center.get(1).is_some(),
            "ownership transferred across merge on title alone"
        );
    }

    #[test]
    fn proof53_proc_stat_canonical() {
        #[cfg(unix)]
        {
            let tail = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999 20";
            assert_eq!(
                transport::parse_proc_stat_start_time(&format!("123 (init) {tail}")),
                Some(999)
            );
            for bad in [
                format!(") {tail}"),
                format!("0123 (init) {tail}"),
                format!("+123 (init) {tail}"),
                format!("123 init) {tail}"),
                format!("123 () {tail}"),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 +999 20".into(),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 0999 20".into(),
                "123 (init) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 0 20".into(),
            ] {
                assert_eq!(transport::parse_proc_stat_start_time(&bad), None, "{bad}");
            }
        }
    }
}

#[cfg(test)]
mod proof163_tests {
    use super::tests::{call, hint_pair, notify_args};
    use super::*;

    fn invalid(reply: &Reply) -> bool {
        matches!(
            reply,
            Reply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            }
        )
    }

    #[test]
    fn proof163_duplicate_or_malformed_hints_refused_whole() {
        // Duplicate consumed hints are ambiguous: first-wins
        // would persist a transient notification, downgrade a
        // critical one, or verify the wrong desktop-entry.
        for hints in [
            vec![
                hint_pair("transient", Value::Bool(false)),
                hint_pair("transient", Value::Bool(true)),
            ],
            vec![
                hint_pair("urgency", Value::Byte(0)),
                hint_pair("urgency", Value::Byte(2)),
            ],
            vec![
                hint_pair("desktop-entry", Value::String("org.mozilla.firefox".into())),
                hint_pair("desktop-entry", Value::String("org.evil.app".into())),
            ],
        ] {
            let mut server = NotificationServer::default();
            let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
            assert!(invalid(&reply), "{reply:?}");
            assert!(server.center.items().is_empty());
        }
        // A consumed hint buried past many unknown hints is
        // honored, never silently defaulted.
        let mut hints: Vec<(Value, Value)> = (0..MAX_NOTIFY_HINTS)
            .map(|i| hint_pair(&format!("x-{i}"), Value::Bool(true)))
            .collect();
        hints.push(hint_pair("transient", Value::Bool(true)));
        let mut server = NotificationServer::default();
        let reply = server.handle_message(&call("Notify", notify_args(vec![], hints)), 1000);
        assert!(matches!(reply, Reply::Return(_)), "{reply:?}");
        assert!(server.center.items()[0].transient);
    }

    #[test]
    fn proof163_sender_name_and_desktop_entry_canonical() {
        assert!(is_unique_sender_name(":1.42"));
        for bad in [":0.42", ":01.42", ":1.042", ":1.0 ", " :1.42"] {
            assert!(!is_unique_sender_name(bad), "{bad:?}");
        }
        let creds = SenderCredentials {
            pid: 4242,
            exe_path: Some("/usr/lib/firefox/firefox".into()),
        };
        assert_eq!(
            classify_sender_identity(
                "firefox",
                "Firefox",
                Some("org.mozilla.firefox"),
                Some(&creds)
            ),
            IdentityVerdict::Verified
        );
        // Padded / empty-component / path-like desktop-entry
        // spellings are not repaired into a verified identity.
        for entry in [
            " org.mozilla.firefox",
            "org.mozilla.firefox ",
            "org..firefox",
            ".firefox",
            "org.mozilla.firefox.desktop.desktop",
            "../firefox",
            "org.mozilla.firefox\u{a0}",
        ] {
            assert_ne!(
                classify_sender_identity("other", "Other", Some(entry), Some(&creds)),
                IdentityVerdict::Verified,
                "{entry:?}"
            );
        }
    }
}
