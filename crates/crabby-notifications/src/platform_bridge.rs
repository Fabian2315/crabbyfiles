//! Platform bridges: honest status + pure conversion code for
//! the three OS notification systems.
//!
//! - **Linux**: a freedesktop.org `org.freedesktop.Notifications`
//!   D-Bus server, **wired** in [`crate::dbus_server`] over
//!   Crabby's own pure-Rust D-Bus codec (no external crate).
//!   Owning the bus name is opt-in and polite (never replaces an
//!   incumbent daemon); the GUI center and server center are not
//!   merged yet, so `--serve-dbus` runs it headless.
//! - **Windows**: WinRT toast notifications need an AppUserModel
//!   ID, a Start-menu shortcut carrying it, and COM activation
//!   for button callbacks. The toast XML payload builder is
//!   real and tested; submission is a stub.
//! - **macOS**: `UNUserNotificationCenter` needs a signed app
//!   bundle and user authorization. The payload builder is
//!   real; scheduling is a stub.
//!
//! The GUI Platform tab renders [`all_bridges`] verbatim so the
//! stub state is visible in the product, not just in docs.

use crate::model::{sanitize_text, NewNotification, Notification, Source, Urgency};

/// Bounded prefix copy for untrusted bridge strings: at most
/// `max_chars` characters are ever cloned/scanned, however
/// large the sender's string was.
pub(crate) fn bounded(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeStatus {
    /// Designed, conversion code tested, transport not wired.
    StubNotWired,
    /// Transport wired; runs only when explicitly started.
    WiredOptIn,
}

impl BridgeStatus {
    pub fn label(self) -> &'static str {
        match self {
            BridgeStatus::StubNotWired => "STUB - NOT WIRED",
            BridgeStatus::WiredOptIn => "WIRED - OPT-IN",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeInfo {
    pub platform: &'static str,
    pub mechanism: &'static str,
    pub status: BridgeStatus,
    pub summary: &'static str,
    pub next_steps: &'static [&'static str],
}

pub fn all_bridges() -> Vec<BridgeInfo> {
    vec![
        BridgeInfo {
            platform: "Linux",
            mechanism: "D-Bus org.freedesktop.Notifications server",
            status: BridgeStatus::WiredOptIn,
            summary: "Notify/CloseNotification/GetCapabilities/GetServerInformation \
                      served over Crabby's own D-Bus codec with ActionInvoked and \
                      NotificationClosed signals. Opt-in: --serve-dbus owns the \
                      name politely and never replaces an incumbent daemon.",
            next_steps: &[
                "Merge the GUI center and the D-Bus server center",
                "Render banners from the server center in the shell",
                "Decode image-data / app-icon hints (not advertised yet)",
                "Resident + transient presentation polish",
            ],
        },
        BridgeInfo {
            platform: "Windows",
            mechanism: "WinRT toast (ToastNotificationManager)",
            status: BridgeStatus::StubNotWired,
            summary: "Toast XML payload generation is implemented and tested; \
                      nothing is submitted to Windows and no toast is mirrored in.",
            next_steps: &[
                "Register an AppUserModel ID via a Start-menu shortcut",
                "Submit toast XML through ToastNotificationManager (COM)",
                "Register a COM activator for button callbacks",
                "Mirror Action Center state back into history",
            ],
        },
        BridgeInfo {
            platform: "macOS",
            mechanism: "UNUserNotificationCenter",
            status: BridgeStatus::StubNotWired,
            summary: "Notification payload construction is implemented; nothing is \
                      scheduled with macOS and Notification Center is not read.",
            next_steps: &[
                "Ship inside a signed .app bundle with a bundle identifier",
                "Request user authorization (alert, badge, sound)",
                "Schedule UNNotificationRequest with category actions",
                "Handle delegate callbacks for action responses",
            ],
        },
    ]
}

// ---------------- Linux / freedesktop D-Bus ----------------

pub const DBUS_INTERFACE: &str = "org.freedesktop.Notifications";
pub const DBUS_OBJECT_PATH: &str = "/org/freedesktop/Notifications";
pub const SERVER_NAME: &str = "Crabby Notifications";
pub const SERVER_VENDOR: &str = "CrabbyFiles";
pub const SERVER_VERSION: &str = "0.2.0";
/// Spec version we target (Desktop Notifications Specification).
pub const SPEC_VERSION: &str = "1.2";

/// Capabilities `GetCapabilities` advertises (wired server).
/// Deliberately conservative: no `icon-static`, no markup
/// beyond plain body text until those are real. `sound` is
/// advertised only when the caller passes `sound: true` —
/// the sound engine is enabled and an allowlisted player
/// exists on this host (`SoundEngine::capability_honest`) —
/// because the spec's `sound` capability promises the
/// `sound-name` / `suppress-sound` hints are honoured with
/// actual playback.
pub fn dbus_capabilities(sound: bool) -> Vec<&'static str> {
    let mut caps = vec!["body", "actions", "persistence"];
    if sound {
        caps.push("sound");
    }
    caps
}

/// The `Notify` method arguments, already unmarshalled from the
/// wire: `(app_name, replaces_id, app_icon, summary, body,
/// actions, hints, expire_timeout)`. Actions arrive as flat
/// key/label pairs; hints we consume are urgency and category.
#[derive(Clone, Debug, Default)]
pub struct DBusNotifyParams {
    pub app_name: String,
    pub replaces_id: u32,
    pub app_icon: String,
    pub summary: String,
    pub body: String,
    pub action_pairs: Vec<String>,
    pub urgency_hint: Option<u8>,
    pub category_hint: Option<String>,
    /// Milliseconds; -1 = server default, 0 = never expires.
    pub expire_timeout_ms: i32,
}

/// Convert freedesktop Notify parameters into the center model.
/// Pure and tested; `dbus_server` calls this for each Notify.
pub fn dbus_notify_to_new(params: &DBusNotifyParams) -> NewNotification {
    // Every sender-controlled string is bounded before cloning:
    // the model caps stored fields, but conversion must not
    // first materialize megabyte copies of them.
    let app_name = bounded(&params.app_name, 256);
    let app_id = slugify_app_id(&app_name);
    let mut new = NewNotification::new(
        app_id,
        if app_name.trim().is_empty() {
            "Unknown app".to_string()
        } else {
            app_name
        },
        bounded(&params.summary, 512),
        strip_markup(&params.body),
    );
    new.urgency = params
        .urgency_hint
        .map(Urgency::from_dbus_byte)
        .unwrap_or(Urgency::Normal);
    new.category = params.category_hint.as_deref().map(|c| bounded(c, 256));
    new.source = Source::DBus;
    if params.replaces_id != 0 {
        new.replaces_id = Some(params.replaces_id as u64);
    }
    new.expires_in_secs = match params.expire_timeout_ms {
        -1 => None,   // server default TTL
        0 => Some(0), // never expires
        ms if ms > 0 => Some(((ms as i64) + 999) / 1000),
        _ => None,
    };
    // Flat pairs: [key, label, key, label, ...]; a dangling
    // final key without a label is dropped.
    // At most 5 action pairs survive the model; scan no more
    // than a few candidates, each bounded.
    for pair in params.action_pairs.chunks_exact(2).take(8) {
        new = new.action(&bounded(&pair[0], 128), &bounded(&pair[1], 128));
    }
    new
}

/// Strip the small HTML subset freedesktop bodies may carry
/// (`<b>`, `<i>`, `<u>`, `<a href>`, `<img>`) down to text.
/// We do not advertise `body-markup`, but senders send it
/// anyway; showing raw tags would be worse.
pub fn strip_markup(body: &str) -> String {
    // Bounded scan (stored bodies cap at 1000 chars) and a
    // single-pass entity decode: the old replace chain
    // double-decoded `&amp;lt;` into `<`, resurrecting markup
    // the sender had escaped. Only the documented tag subset
    // is markup: an unknown tag, a bare `<` in math text, or
    // an unterminated tag is sender text and survives whole
    // instead of swallowing the rest of the body.
    let chars: Vec<char> = body.chars().take(16_384).collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() && out.chars().count() < 8192 {
        match chars[i] {
            '<' => {
                // Try to recognise one known tag starting here.
                let mut j = i + 1;
                if chars.get(j) == Some(&'/') {
                    j += 1;
                }
                let name_start = j;
                while chars.get(j).is_some_and(|c| c.is_ascii_alphabetic()) {
                    j += 1;
                }
                let name: String = chars[name_start..j].iter().collect();
                let known = matches!(name.as_str(), "b" | "i" | "u" | "a" | "img");
                // Tag ends at the next '>' with no '<' inside;
                // after the name only '>', '/' or ASCII-space
                // attributes may follow.
                let mut k = j;
                let mut closed = false;
                if known && chars.get(j).is_some_and(|c| matches!(c, '>' | '/' | ' ')) {
                    while k < chars.len() && k - i <= 1024 {
                        match chars[k] {
                            '>' => {
                                closed = true;
                                break;
                            }
                            '<' => break,
                            _ => k += 1,
                        }
                    }
                }
                // Non-void tags must be paired: an unclosed
                // `<b>` is sender text, not markup to strip.
                let paired = name == "img" || chars[i + 1] == '/' || {
                    let close: Vec<char> = format!("</{name}>").chars().collect();
                    chars[k + 1..]
                        .windows(close.len())
                        .any(|w| w == close.as_slice())
                };
                if closed && paired {
                    i = k + 1;
                } else {
                    out.push('<');
                    i += 1;
                }
            }
            '&' => {
                // Entity: `&name;` / `&#65;` / `&#x42;`, bounded.
                let mut j = i + 1;
                while j < chars.len()
                    && j - i <= 10
                    && (chars[j].is_ascii_alphanumeric() || chars[j] == '#')
                {
                    j += 1;
                }
                let entity: String = chars[i + 1..j].iter().collect();
                let terminated = chars.get(j) == Some(&';') && !entity.is_empty();
                let decoded: Option<char> = if !terminated {
                    None
                } else {
                    match entity.as_str() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => {
                            let num = entity.strip_prefix('#').and_then(|rest| {
                                if let Some(hex) =
                                    rest.strip_prefix('x').or_else(|| rest.strip_prefix('X'))
                                {
                                    (!hex.is_empty()
                                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                                        && !(hex.len() > 1 && hex.starts_with('0')))
                                    .then(|| u32::from_str_radix(hex, 16).ok())
                                    .flatten()
                                } else {
                                    (!rest.is_empty()
                                        && rest.bytes().all(|b| b.is_ascii_digit())
                                        && !(rest.len() > 1 && rest.starts_with('0')))
                                    .then(|| rest.parse::<u32>().ok())
                                    .flatten()
                                }
                            });
                            // Never decode into a control/format
                            // character the sender could not have
                            // put in the body directly.
                            num.and_then(char::from_u32)
                                .filter(|c| sanitize_text(&c.to_string(), 1, true) == c.to_string())
                        }
                    }
                };
                match decoded {
                    Some(c) => {
                        out.push(c);
                        i = j + 1;
                    }
                    None => {
                        out.push('&');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

pub fn slugify_app_id(app_name: &str) -> String {
    // Non-ASCII names would otherwise all collapse to the same
    // slug (sharing one permission row); suffix a stable hash
    // of the bounded name when any non-ASCII alphanumeric is
    // present so distinct apps stay distinct.
    let has_non_ascii = app_name
        .chars()
        .take(512)
        .any(|c| c.is_alphanumeric() && !c.is_ascii());
    let mut slug = String::new();
    // Bounded scan and output (app ids cap at 128 chars).
    for ch in app_name.trim().chars().take(512) {
        if slug.len() >= 128 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if has_non_ascii {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in app_name
            .trim()
            .chars()
            .take(512)
            .collect::<String>()
            .bytes()
        {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let base = if slug.is_empty() { "app" } else { &slug };
        let base: String = base.chars().take(110).collect();
        format!(
            "{}-{:08x}",
            base.trim_matches('-'),
            (hash & 0xffff_ffff) as u32
        )
    } else if slug.is_empty() {
        "unknown-app".into()
    } else {
        slug
    }
}

/// Parse `DBUS_SESSION_BUS_ADDRESS` (`unix:path=/run/user/1000/bus`
/// or `unix:abstract=...,guid=...`). Returns the socket path or
/// abstract name for the transport to connect to.
pub fn parse_session_bus_address(addr: &str) -> Option<String> {
    if addr.len() > 4096
        // Whitespace is not part of the address grammar (a
        // space inside a value is percent-encoded): padded
        // `;`-parts or values are refused, not trimmed into
        // a socket the address did not canonically name.
        || addr.chars().any(|c| c.is_whitespace())
        || addr.chars().any(|c| {
            // Same extended set as the decoded-value check:
            // non-unix parts and key names never reach
            // pct_decode, so a narrower raw check let
            // U+061C/U+E0041 ride in on them.
            c.is_control() || (c as u32 & 0xffff) >= 0xfffe
                || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                    | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                    | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
        })
    {
        return None;
    }
    // D-Bus address values are percent-escaped; decode strictly
    // so `%2C` in a path is a comma in the path, not a separator,
    // and a malformed escape is refused rather than passed on.
    fn pct_decode(v: &str) -> Option<String> {
        let bytes = v.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = v.get(i + 1..i + 3)?;
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let s = String::from_utf8(out).ok()?;
        // Decoded values get the same format-spoof refusal as
        // the raw address: %E2%80%AE must not smuggle a bidi
        // override into a socket path past the raw check.
        if s.chars().any(|c| {
            c.is_control() || (c as u32 & 0xffff) >= 0xfffe
                || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
        }) {
            return None;
        }
        Some(s)
    }
    let mut found: Option<String> = None;
    for part in addr.split(';') {
        if part.is_empty() {
            return None;
        }
        let Some(rest) = part.strip_prefix("unix:") else {
            continue;
        };
        // Exactly one unix address, with exactly one of
        // path=/abstract= and no duplicate keys: two candidate
        // sockets is ambiguity, not a fallback list we guess.
        if found.is_some() {
            return None;
        }
        let mut socket: Option<String> = None;
        let mut seen_keys: Vec<&str> = Vec::new();
        for kv in rest.split(',') {
            let (key, value) = kv.split_once('=')?;
            if key.is_empty() || seen_keys.contains(&key) {
                return None;
            }
            seen_keys.push(key);
            match key {
                "path" | "abstract" => {
                    if socket.is_some() || value.is_empty() || value.len() > 1024 {
                        return None;
                    }
                    let decoded = pct_decode(value)?;
                    if decoded.is_empty() || decoded.len() > 1024 {
                        return None;
                    }
                    // Clean shape only: `//`, `.`/`..` components
                    // and a trailing slash are not the socket
                    // path the address claims to name.
                    let clean = !decoded.contains("//")
                        && !decoded.ends_with('/')
                        && decoded.split('/').all(|c| c != "." && c != "..");
                    if !clean {
                        return None;
                    }
                    socket = Some(if key == "path" {
                        if !decoded.starts_with('/') || decoded.len() <= 1 {
                            return None;
                        }
                        decoded
                    } else {
                        format!("@{decoded}")
                    });
                }
                // guid carries no socket but has a canonical
                // shape: exactly 32 hex digits, unescaped.
                "guid" => {
                    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                }
                // Other keys carry no socket; their values
                // still must be well-formed escapes.
                _ => {
                    pct_decode(value)?;
                }
            }
        }
        found = socket;
        if found.is_none() {
            return None;
        }
    }
    found
}

/// Legacy handle kept for the Platform tab. The real server is
/// [`crate::dbus_server::NotificationServer`] +
/// `dbus_server::transport::connect_and_own` (Unix); `start`
/// here still fails so old callers cannot silently believe this
/// handle is listening.
pub struct DBusServer {
    pub bus_address: Option<String>,
}

impl DBusServer {
    pub fn from_env() -> Self {
        Self {
            bus_address: std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .and_then(|a| parse_session_bus_address(&a)),
        }
    }

    pub fn start(&self) -> Result<(), String> {
        Err(
            "use crabby-notifications --serve-dbus (dbus_server module); \
             this legacy handle does not listen (see docs/SHELL_WM_CONTROL.md)"
                .into(),
        )
    }
}

// ---------------- Windows toast ----------------

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build the WinRT toast XML payload for a notification.
/// Real, tested, and currently submitted nowhere.
pub fn windows_toast_xml(n: &Notification) -> String {
    let mut xml = String::new();
    xml.push_str("<toast>");
    xml.push_str("<visual><binding template=\"ToastGeneric\">");
    // Bounded/sanitized even for hand-built notifications.
    let title = sanitize_text(&n.title, crate::model::MAX_TITLE_CHARS, false);
    let body = sanitize_text(&n.body, crate::model::MAX_BODY_CHARS, true);
    xml.push_str(&format!("<text>{}</text>", xml_escape(&title)));
    if !body.is_empty() {
        xml.push_str(&format!("<text>{}</text>", xml_escape(&body)));
    }
    xml.push_str("</binding></visual>");
    if !n.actions.is_empty() {
        xml.push_str("<actions>");
        for a in n.actions.iter().take(crate::model::MAX_ACTIONS) {
            xml.push_str(&format!(
                "<action content=\"{}\" arguments=\"crabby-notifications:{}:{}\"/>",
                xml_escape(&sanitize_text(&a.label, 40, false)),
                n.id,
                xml_escape(&sanitize_text(&a.id, 64, false))
            ));
        }
        xml.push_str("</actions>");
    }
    xml.push_str("</toast>");
    xml
}

pub fn windows_submit_toast(_n: &Notification) -> Result<(), String> {
    Err(
        "Windows toast submission is a stub: payload XML is generated, \
         but no AppUserModel ID / COM activator is registered yet"
            .into(),
    )
}

// ---------------- macOS ----------------

/// The fields a `UNMutableNotificationContent` would carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacPayload {
    pub identifier: String,
    pub title: String,
    pub body: String,
    pub category_identifier: String,
    /// Interruption level name: passive / active / timeSensitive.
    pub interruption_level: &'static str,
}

pub fn mac_payload(n: &Notification) -> MacPayload {
    MacPayload {
        identifier: format!("crabby-notifications-{}", n.id),
        title: sanitize_text(&n.title, crate::model::MAX_TITLE_CHARS, false),
        body: sanitize_text(&n.body, crate::model::MAX_BODY_CHARS, true),
        category_identifier: n
            .category
            .as_deref()
            .map(|c| sanitize_text(c, 128, false))
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| "crabby.default".into()),
        interruption_level: match n.urgency {
            Urgency::Low => "passive",
            Urgency::Normal => "active",
            Urgency::Critical => "timeSensitive",
        },
    }
}

pub fn mac_schedule(_n: &Notification) -> Result<(), String> {
    Err(
        "macOS scheduling is a stub: payload is constructed, but there is \
         no signed app bundle or UNUserNotificationCenter authorization yet"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Center;

    fn sample_notification() -> Notification {
        let mut c = Center::default();
        let id = c
            .post(
                NewNotification::new("mail", "Mail", "Hi <there>", "Body & soul")
                    .action("open", "Open")
                    .urgency(Urgency::Critical),
                1000,
            )
            .unwrap()
            .id
            .unwrap();
        c.get(id).unwrap().clone()
    }

    #[test]
    fn bridges_labelled_honestly() {
        let bridges = all_bridges();
        assert_eq!(bridges.len(), 3);
        assert_eq!(bridges[0].status.label(), "WIRED - OPT-IN", "Linux D-Bus");
        assert!(bridges[1..]
            .iter()
            .all(|b| b.status.label() == "STUB - NOT WIRED"));
        assert!(DBusServer { bus_address: None }.start().is_err());
        let n = sample_notification();
        assert!(windows_submit_toast(&n).is_err());
        assert!(mac_schedule(&n).is_err());
    }

    #[test]
    fn dbus_notify_conversion() {
        let params = DBusNotifyParams {
            app_name: "Firefox".into(),
            replaces_id: 7,
            summary: "Download complete".into(),
            body: "<b>file.zip</b> &amp; done".into(),
            action_pairs: vec![
                "default".into(),
                "Open".into(),
                "show".into(),
                "Show in folder".into(),
                "dangling".into(),
            ],
            urgency_hint: Some(2),
            category_hint: Some("transfer.complete".into()),
            expire_timeout_ms: 5000,
            ..Default::default()
        };
        let new = dbus_notify_to_new(&params);
        assert_eq!(new.app_id, "firefox");
        assert_eq!(new.body, "file.zip & done");
        assert_eq!(new.urgency, Urgency::Critical);
        assert_eq!(new.replaces_id, Some(7));
        assert_eq!(new.expires_in_secs, Some(5));
        assert_eq!(new.actions.len(), 2);
        assert_eq!(new.source, Source::DBus);
    }

    #[test]
    fn dbus_expire_timeout_semantics() {
        let base = DBusNotifyParams {
            app_name: "App".into(),
            summary: "Hi".into(),
            ..Default::default()
        };
        let mut p = base.clone();
        p.expire_timeout_ms = -1;
        assert_eq!(dbus_notify_to_new(&p).expires_in_secs, None);
        p.expire_timeout_ms = 0;
        assert_eq!(dbus_notify_to_new(&p).expires_in_secs, Some(0));
        p.expire_timeout_ms = 1500;
        assert_eq!(dbus_notify_to_new(&p).expires_in_secs, Some(2));
    }

    #[test]
    fn bus_address_parsing() {
        assert_eq!(
            parse_session_bus_address("unix:path=/run/user/1000/bus"),
            Some("/run/user/1000/bus".into())
        );
        assert_eq!(
            parse_session_bus_address(
                "unix:abstract=/tmp/dbus-xyz,guid=0123456789abcdef0123456789abcdef"
            ),
            Some("@/tmp/dbus-xyz".into())
        );
        assert_eq!(parse_session_bus_address("tcp:host=localhost"), None);
        assert_eq!(slugify_app_id("GNOME Calendar!"), "gnome-calendar");
        assert_eq!(slugify_app_id("  "), "unknown-app");
    }

    #[test]
    fn markup_decode_is_single_pass_and_bounded() {
        assert_eq!(strip_markup("<b>hi</b> &amp; bye"), "hi & bye");
        // Escaped markup stays escaped text, never resurrected.
        assert_eq!(strip_markup("&amp;lt;b&amp;gt;"), "&lt;b&gt;");
        assert_eq!(strip_markup("a &unknown; b & c"), "a &unknown; b & c");
        let huge = "x".repeat(1_000_000);
        assert!(strip_markup(&huge).chars().count() <= 8192);
        assert!(slugify_app_id(&huge).len() <= 128);
        assert_eq!(parse_session_bus_address(&huge), None);
        // Hostile Notify params are bounded in conversion.
        let params = DBusNotifyParams {
            app_name: huge.clone(),
            summary: huge.clone(),
            body: huge.clone(),
            action_pairs: (0..10_000).map(|i| format!("k{i}")).collect(),
            category_hint: Some(huge),
            ..Default::default()
        };
        let new = dbus_notify_to_new(&params);
        assert!(new.app_name.chars().count() <= 256);
        assert!(new.title.chars().count() <= 512);
        assert!(new.body.chars().count() <= 8192);
        assert!(new.actions.len() <= 8);
    }

    #[test]
    fn windows_xml_escapes_and_actions() {
        let xml = windows_toast_xml(&sample_notification());
        assert!(xml.contains("Hi &lt;there&gt;"));
        assert!(xml.contains("Body &amp; soul"));
        assert!(xml.contains("content=\"Open\""));
        assert!(xml.contains("crabby-notifications:1:open"));
    }

    #[test]
    fn depth_non_ascii_app_identity_does_not_collide() {
        assert_ne!(slugify_app_id("邮件"), slugify_app_id("银行"));
        assert_ne!(slugify_app_id("Mail 邮件"), slugify_app_id("Mail 银行"));
        assert_eq!(slugify_app_id("Firefox"), "firefox");
        assert_eq!(parse_session_bus_address("unix:path="), None);
        assert_eq!(parse_session_bus_address("unix:abstract="), None);
    }

    #[test]
    fn proof75_bus_address_decoded_format_and_shape() {
        for bad in [
            "unix:path=/run/%E2%80%AEbus",
            "unix:path=/run/%E2%80%8Bbus",
            "unix:path=//run/bus",
            "unix:path=/run/../bus",
            "unix:path=/run/./bus",
            "unix:path=/run/bus/",
            "unix:abstract=foo/../bar",
            "unix:path=/run/bus,guid=%E2%80%AE",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_session_bus_address("unix:path=/run/user/1000/bus"),
            Some("/run/user/1000/bus".into())
        );
    }

    #[test]
    fn mac_payload_levels() {
        let p = mac_payload(&sample_notification());
        assert_eq!(p.interruption_level, "timeSensitive");
        assert_eq!(p.identifier, "crabby-notifications-1");
    }

    #[test]
    fn proof53_bus_address_strict() {
        assert_eq!(
            parse_session_bus_address("unix:path=/run/user/1000/bus%2Cguid%3Dx"),
            Some("/run/user/1000/bus,guid=x".into())
        );
        assert_eq!(
            parse_session_bus_address(
                "unix:abstract=%2Ftmp%2Fdbus-xyz,guid=0123456789abcdef0123456789abcdef"
            ),
            Some("@/tmp/dbus-xyz".into())
        );
        for bad in [
            "unix:path=relative/bus",
            "unix:path=/run/bus,path=/other/bus",
            "unix:path=/run/bus,abstract=/tmp/x",
            "unix:path=/run/%zz/bus",
            "unix:path=/run/%2/bus",
            "unix:path=/run/bus\u{200b}",
            "unix:path=/run/bus\u{1}",
            "unix:path=/run/bus,",
            "unix:,path=/run/bus",
            "unix:path=/run/bus;unix:path=/other/bus",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        // A later well-formed address after a non-unix one is fine.
        assert_eq!(
            parse_session_bus_address("tcp:host=localhost;unix:path=/run/bus"),
            Some("/run/bus".into())
        );
    }
    #[test]
    fn proof121_bus_address_padding_and_guid_shape() {
        // Whitespace padding is not part of the D-Bus address
        // grammar (a space in a value is percent-encoded);
        // padded parts/values are refused, not trimmed into a
        // socket the address did not canonically name.
        for bad in [
            " unix:path=/run/bus",
            "unix:path=/run/bus ",
            "tcp:host=localhost; unix:path=/run/bus",
            "unix:path=/run/bus; tcp:host=localhost",
            "unix:abstract= foo",
            "unix:path=/run/bus, guid=0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
        // Percent-encoded space in a path stays valid.
        assert_eq!(
            parse_session_bus_address("unix:path=/run/a%20b/bus"),
            Some("/run/a b/bus".into())
        );
        // guid is exactly 32 hex digits when present.
        assert_eq!(
            parse_session_bus_address("unix:path=/run/bus,guid=0123456789abcdef0123456789ABCDEF"),
            Some("/run/bus".into())
        );
        for bad in [
            "unix:path=/run/bus,guid=abc",
            "unix:path=/run/bus,guid=",
            "unix:path=/run/bus,guid=0123456789abcdef0123456789abcdeg",
            "unix:path=/run/bus,guid=0123456789abcdef0123456789abcdef0",
            "unix:path=/run/bus,guid=%30%31%32%33%34%35%36%37%38%39%61%62%63%64%65%66%30%31%32%33%34%35%36%37%38%39%61%62%63%64%65%66",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn proof93_bus_address_raw_extended_format_refused() {
        for bad in [
            "tcp:host=evil\u{61c};unix:path=/run/bus",
            "unix:path=/run/bus,guid\u{e0041}=abc",
            "unix:path=/run/bus,foo=bar\u{180b}",
        ] {
            assert_eq!(parse_session_bus_address(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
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
            assert!(
                parse_session_bus_address(&format!("unix:path=/tmp/a{c}b")).is_none(),
                "{c:?} accepted"
            );
        }
        assert!(
            parse_session_bus_address("unix:path=/tmp/a%F0%93%90%B0b").is_none(),
            "pct-decoded U+13430 accepted"
        );
        for c in ['x'] {}
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    fn proof177_markup_known_tags_and_numeric_entities() {
        assert_eq!(strip_markup("<b>hi</b> &amp; bye"), "hi & bye");
        assert_eq!(strip_markup("<a href=\"https://x\">link</a>"), "link");
        // Unknown tags and a bare '<' are sender text, not markup
        // to swallow: math/comparison bodies must survive whole.
        assert_eq!(strip_markup("a < b > c"), "a < b > c");
        assert_eq!(
            strip_markup("<unknown>hi</unknown>"),
            "<unknown>hi</unknown>"
        );
        assert_eq!(strip_markup("<b>hi"), "<b>hi");
        assert_eq!(strip_markup("x <img src=\"y\""), "x <img src=\"y\"");
        // Numeric entities decode single-pass, but never into
        // control/format characters.
        assert_eq!(strip_markup("&#65;&#x42;"), "AB");
        assert_eq!(strip_markup("&amp;#65;"), "&#65;");
        assert_eq!(strip_markup("&#x202e;evil"), "&#x202e;evil");
        assert_eq!(strip_markup("&#0;"), "&#0;");
        assert_eq!(strip_markup("&#x110000;"), "&#x110000;");
    }
}
