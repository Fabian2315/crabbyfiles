//! QMP (QEMU Machine Protocol) planning and validation.
//!
//! The VM lifecycle states in [`crate::vm::VmState`] had no monitor
//! surface: nothing encoded QMP commands, parsed the greeting /
//! return / error / async-event messages, or modelled the
//! capability-negotiation handshake. This module is that surface —
//! planning and validation only; the Unix-socket client transport
//! lives in [`crate::qmp_transport`]. Nothing here spawns QEMU,
//! and no live QMP session against real QEMU has been verified.
//!
//! Honesty rules:
//! - Only an allowlist of commands can be encoded. There is no
//!   `human-monitor-command` escape hatch and no arbitrary
//!   `execute` string: a caller cannot smuggle a monitor command
//!   past the allowlist.
//! - `system_powerdown` is a *request* to the guest (ACPI); it is
//!   not a stop guarantee. `quit` is the hard stop and is labelled
//!   as such in the plan notes. Neither is presented as graceful
//!   shutdown proof.
//! - Inbound parsing is capped (line size, nesting depth, string
//!   length) and total: malformed JSON, trailing bytes, and
//!   duplicate object keys are refused, never partially accepted.
//! - The session validator enforces the real QMP order: greeting
//!   first, `qmp_capabilities` as the first command, responses
//!   matched to pending ids. Async events may arrive any time
//!   after the greeting, including between a command and its
//!   response — that is protocol-legal and accepted.

use std::collections::BTreeSet;

/// Largest single QMP line accepted, in bytes. Real QMP messages
/// are far smaller; this only bounds a hostile/corrupt capture.
pub const MAX_QMP_LINE_BYTES: usize = 64 * 1024;
/// Deepest JSON nesting accepted in an inbound message.
pub const MAX_QMP_DEPTH: usize = 16;
/// Most commands that may be awaiting a response at once.
pub const MAX_QMP_PENDING: usize = 16;
/// Most event names retained in a session. Older names are
/// dropped (ring behavior) so a long-lived transport cannot grow
/// the log without bound; the CLI transcript cap already bounds
/// captured sessions.
pub const MAX_QMP_EVENTS_KEPT: usize = 256;

// ------------------------------------------------------------ commands

/// Display protocol whose ticket `set_password` rotates. QEMU
/// accepts exactly these two; anything else is not encodable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordProtocol {
    Spice,
    Vnc,
}

impl PasswordProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Spice => "spice",
            Self::Vnc => "vnc",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "spice" => Some(Self::Spice),
            "vnc" => Some(Self::Vnc),
            _ => None,
        }
    }
}

/// The allowlisted QMP commands Crabby may plan. Snapshot commands
/// carry the vmstate device name QEMU requires; the tag is
/// validated with the same rules as registry snapshot names.
/// `Debug` is hand-written so a `SetPassword` ticket never lands
/// in a log line.
#[derive(Clone, PartialEq, Eq)]
pub enum QmpCommand {
    /// Must be the first command after the greeting.
    Capabilities,
    QueryStatus,
    /// Pause vCPUs (guest state kept, nothing written to disk).
    Stop,
    /// Resume vCPUs after [`QmpCommand::Stop`].
    Cont,
    /// ACPI power-button request. The guest may ignore it.
    SystemPowerdown,
    /// Hard stop: QEMU exits, guest gets no shutdown. Data-loss
    /// risk for unsaved guest state; labelled in plan notes.
    Quit,
    SnapshotSave {
        tag: String,
        vmstate: String,
    },
    SnapshotLoad {
        tag: String,
        vmstate: String,
    },
    SnapshotDelete {
        tag: String,
        vmstate: String,
    },
    /// Rotate the SPICE/VNC ticket over the monitor instead of
    /// putting it in QEMU argv (world-readable via /proc).
    /// `connected` is QEMU's keep-existing-clients flag: true
    /// keeps already-connected display clients, false drops them
    /// so the new ticket takes effect immediately.
    SetPassword {
        protocol: PasswordProtocol,
        password: String,
        connected: bool,
    },
}

impl std::fmt::Debug for QmpCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SetPassword {
                protocol,
                connected,
                ..
            } => f
                .debug_struct("SetPassword")
                .field("protocol", protocol)
                .field("password", &"<redacted>")
                .field("connected", connected)
                .finish(),
            other => write!(f, "{}", other.execute_name()),
        }
    }
}

impl QmpCommand {
    pub fn execute_name(&self) -> &'static str {
        match self {
            Self::Capabilities => "qmp_capabilities",
            Self::QueryStatus => "query-status",
            Self::Stop => "stop",
            Self::Cont => "cont",
            Self::SystemPowerdown => "system_powerdown",
            Self::Quit => "quit",
            Self::SnapshotSave { .. } => "snapshot-save",
            Self::SnapshotLoad { .. } => "snapshot-load",
            Self::SnapshotDelete { .. } => "snapshot-delete",
            Self::SetPassword { .. } => "set_password",
        }
    }

    /// Human notes a UI must show with the plan. Destructive or
    /// easily-misread commands say so here, not in fine print.
    pub fn notes(&self) -> Vec<String> {
        match self {
            Self::Capabilities => {
                vec!["Negotiation only; must be the first command after the greeting".into()]
            }
            Self::QueryStatus => vec!["Read-only status query".into()],
            Self::Stop => vec!["Pauses vCPUs; guest state is kept in RAM only".into()],
            Self::Cont => vec!["Resumes vCPUs after stop".into()],
            Self::SystemPowerdown => vec!["ACPI power-button request: the guest may ignore it; \
                 this is not proof of shutdown"
                .into()],
            Self::Quit => vec!["Hard stop: QEMU exits without guest shutdown; \
                 unsaved guest state can be lost"
                .into()],
            Self::SnapshotSave { tag, .. } => {
                vec![format!(
                    "Saves VM state as snapshot {tag:?} (job runs async in QEMU)"
                )]
            }
            Self::SnapshotLoad { tag, .. } => vec![format!(
                "Reverts the running VM to snapshot {tag:?}; current guest state is discarded"
            )],
            Self::SnapshotDelete { tag, .. } => {
                vec![format!("Deletes snapshot {tag:?}; this cannot be undone")]
            }
            Self::SetPassword {
                protocol,
                connected,
                ..
            } => vec![format!(
                "Sets the {} display ticket over QMP (never in QEMU argv); \
                 {}",
                protocol.as_str(),
                if *connected {
                    "already-connected clients stay connected"
                } else {
                    "already-connected clients are dropped"
                }
            )],
        }
    }

    fn validate(&self) -> Result<(), String> {
        match self {
            Self::SnapshotSave { tag, vmstate }
            | Self::SnapshotLoad { tag, vmstate }
            | Self::SnapshotDelete { tag, vmstate } => {
                if !crate::vmimage::valid_snapshot_name(tag) {
                    return Err(format!("invalid snapshot tag {tag:?}"));
                }
                if vmstate.is_empty()
                    || vmstate.len() > 64
                    || !vmstate
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    return Err(format!("invalid vmstate device name {vmstate:?}"));
                }
                Ok(())
            }
            Self::SetPassword { password, .. } => {
                // Never echo the ticket in an error.
                if password.is_empty() || password.chars().count() > 128 {
                    return Err("display ticket must be 1..=128 characters".into());
                }
                if password.chars().any(|c| c.is_control()) {
                    return Err("display ticket contains control characters".into());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Encode as one QMP JSON line (no trailing newline) with the
    /// given numeric id. Ids are caller-allocated and must be
    /// unique among pending commands; the session validator
    /// enforces that.
    pub fn encode(&self, id: u64) -> Result<String, String> {
        self.validate()?;
        let mut out = format!("{{\"execute\":{}", json_string(self.execute_name()));
        match self {
            Self::SnapshotSave { tag, vmstate }
            | Self::SnapshotLoad { tag, vmstate }
            | Self::SnapshotDelete { tag, vmstate } => {
                // QMP snapshot commands are jobs: job-id is required
                // and must be unique per job. Derive it from the
                // command id so a retry with a fresh id cannot
                // collide with a still-running job of the same tag.
                out.push_str(&format!(
                    ",\"arguments\":{{\"job-id\":{},\"tag\":{},\"vmstate\":{},\"devices\":[{}]}}",
                    json_string(&format!("crabby-{}-{id}", self.execute_name())),
                    json_string(tag),
                    json_string(vmstate),
                    json_string(vmstate),
                ));
            }
            Self::SetPassword {
                protocol,
                password,
                connected,
            } => {
                out.push_str(&format!(
                    ",\"arguments\":{{\"protocol\":{},\"password\":{},\"connected\":{}}}",
                    json_string(protocol.as_str()),
                    json_string(password),
                    connected,
                ));
            }
            _ => {}
        }
        out.push_str(&format!(",\"id\":{id}}}"));
        Ok(out)
    }

    /// Like [`Self::encode`], but safe to print: a `SetPassword`
    /// ticket is replaced, never shown. Plan/dry-run output must
    /// use this; only the transport sends the real encoding.
    pub fn encode_redacted(&self, id: u64) -> Result<String, String> {
        match self {
            Self::SetPassword {
                protocol,
                connected,
                ..
            } => Self::SetPassword {
                protocol: *protocol,
                password: "<redacted>".into(),
                connected: *connected,
            }
            .encode(id),
            other => other.encode(id),
        }
    }
}

/// JSON string literal with the escapes JSON requires. Control
/// characters become `\u00XX`; nothing is emitted raw that could
/// break out of the string.
pub fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ------------------------------------------------------- JSON parsing

/// Minimal JSON value, just enough to validate QMP messages.
/// Numbers keep their raw text (ids and timestamps are compared
/// as integers by the caller, never as floats).
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.parse().ok(),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_QMP_DEPTH {
            return Err("JSON nested too deeply".into());
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs: Vec<(String, Json)> = Vec::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Object(pairs));
                }
                loop {
                    self.ws();
                    let key = match self.value(depth + 1)? {
                        Json::String(s) => s,
                        _ => return Err("object key is not a string".into()),
                    };
                    if pairs.iter().any(|(k, _)| *k == key) {
                        return Err(format!("duplicate object key {key:?}"));
                    }
                    self.ws();
                    if self.peek()? != b':' {
                        return Err("expected ':' in object".into());
                    }
                    self.pos += 1;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    if pairs.len() > 1024 {
                        return Err("JSON object too large".into());
                    }
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Object(pairs));
                        }
                        _ => return Err("expected ',' or '}' in object".into()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if items.len() > 1024 {
                        return Err("JSON array too large".into());
                    }
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err("expected ',' or ']' in array".into()),
                    }
                }
            }
            b'"' => Ok(Json::String(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            other => Err(format!("unexpected JSON byte 0x{other:02x}")),
        }
    }
    fn literal(&mut self, text: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal, expected {text}"))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        // Strict JSON grammar: -?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?
        // A lax scan would accept `1-2`, `1e+`, or `01` inside a
        // return payload and call the line good JSON.
        let start = self.pos;
        if self.peek()? == b'-' {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".into()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err("invalid JSON number: fraction needs digits".into());
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err("invalid JSON number: exponent needs digits".into());
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Ok(Json::Number(
            String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
        ))
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let hex = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?;
        let code = u32::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
        self.pos += 4;
        Ok(code)
    }
    fn string(&mut self) -> Result<String, String> {
        // Caller checked the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek()?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.hex4()?;
                            let c = if (0xd800..0xdc00).contains(&code) {
                                // High surrogate: only valid as half
                                // of a pair (QEMU escapes non-BMP
                                // path characters this way).
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("lone surrogate in JSON string".into());
                                }
                                self.pos += 2;
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err("lone surrogate in JSON string".into());
                                }
                                let scalar = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                char::from_u32(scalar).ok_or("lone surrogate in JSON string")?
                            } else {
                                // Lone low surrogates are refused
                                // rather than replaced: QMP strings
                                // are paths/names, and silent
                                // replacement hides corruption.
                                char::from_u32(code).ok_or("lone surrogate in JSON string")?
                            };
                            out.push(c);
                        }
                        _ => return Err("invalid JSON string escape".into()),
                    }
                }
                0x00..=0x1f => return Err("raw control character in JSON string".into()),
                _ => {
                    // Copy one UTF-8 scalar, validating only its
                    // own bytes: validating the whole remainder
                    // per character made long non-ASCII strings
                    // quadratic.
                    let width = match byte {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf7 => 4,
                        _ => return Err("invalid UTF-8 in JSON string".into()),
                    };
                    let slice = self
                        .bytes
                        .get(self.pos..self.pos + width)
                        .ok_or("invalid UTF-8 in JSON string")?;
                    let text =
                        std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 in JSON string")?;
                    let c = text.chars().next().ok_or("unexpected end of JSON")?;
                    if c.len_utf8() != width {
                        return Err("invalid UTF-8 in JSON string".into());
                    }
                    out.push(c);
                    self.pos += width;
                }
            }
            if out.len() > MAX_QMP_LINE_BYTES {
                return Err("JSON string too large".into());
            }
        }
    }
}

/// Parse one complete JSON text. Trailing non-whitespace bytes are
/// refused: a QMP line is exactly one message.
pub fn parse_json(text: &str) -> Result<Json, String> {
    if text.len() > MAX_QMP_LINE_BYTES {
        return Err(format!(
            "QMP line is {} bytes, over the {MAX_QMP_LINE_BYTES}-byte cap",
            text.len()
        ));
    }
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let value = parser.value(0)?;
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes after JSON value".into());
    }
    Ok(value)
}

// ------------------------------------------------------------ messages

#[derive(Clone, Debug, PartialEq)]
pub enum QmpMessage {
    Greeting {
        version: String,
        capabilities: Vec<String>,
    },
    Return {
        id: Option<u64>,
        value: Json,
    },
    Error {
        id: Option<u64>,
        class: String,
        desc: String,
    },
    Event {
        name: String,
        seconds: Option<u64>,
    },
}

/// Classify one inbound QMP line. A message must be exactly one of
/// greeting (`QMP` key), return, error, or event; anything else —
/// including a message carrying two of those keys — is refused.
pub fn parse_message(line: &str) -> Result<QmpMessage, String> {
    let value = parse_json(line)?; // JSON whitespace only; Unicode trim would repair NBSP/FF padding
    let Json::Object(_) = value else {
        return Err("QMP message is not a JSON object".into());
    };
    let kinds = ["QMP", "return", "error", "event"]
        .iter()
        .filter(|k| value.get(k).is_some())
        .count();
    if kinds != 1 {
        return Err(format!(
            "QMP message must carry exactly one of QMP/return/error/event, found {kinds}"
        ));
    }
    // Exact top-level shape per kind: an id on a greeting/event
    // or stray keys on a response mean the stream is not the
    // QMP conversation it claims to be.
    if let Json::Object(pairs) = &value {
        let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        let allowed: &[&[&str]] = if value.get("QMP").is_some() {
            &[&["QMP"]]
        } else if value.get("event").is_some() {
            &[
                &["event"],
                &["data", "event"],
                &["event", "timestamp"],
                &["data", "event", "timestamp"],
            ]
        } else if value.get("return").is_some() {
            &[&["return"], &["id", "return"]]
        } else {
            &[&["error"], &["error", "id"]]
        };
        if !allowed.iter().any(|a| *a == keys.as_slice()) {
            return Err(format!("QMP message has unexpected keys {keys:?}"));
        }
    }
    // Inner exactness: greeting/version/error/timestamp objects
    // carry exactly their documented keys. Extra inner keys are
    // the same desync signal as extra top-level keys.
    fn exact_keys(v: &Json, want: &[&str]) -> bool {
        match v {
            Json::Object(pairs) => {
                let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
                keys.sort_unstable();
                keys == want
            }
            _ => false,
        }
    }
    let id = match value.get("id") {
        Some(v) => Some(v.as_u64().ok_or("QMP id is not a non-negative integer")?),
        None => None,
    };
    if let Some(greeting) = value.get("QMP") {
        if !exact_keys(greeting, &["capabilities", "version"])
            || !greeting
                .get("version")
                .is_some_and(|v| exact_keys(v, &["major", "micro", "minor"]))
        {
            return Err("QMP greeting has unexpected inner keys".into());
        }
        let version = greeting
            .get("version")
            .and_then(|v| {
                let major = v.get("major")?.as_u64()?;
                let minor = v.get("minor")?.as_u64()?;
                let micro = v.get("micro")?.as_u64()?;
                // A version component in the billions is a
                // forged greeting, not a QEMU release.
                if major == 0 || major > 9999 || minor > 9999 || micro > 9999 {
                    return None;
                }
                Some(format!("{major}.{minor}.{micro}"))
            })
            .ok_or("QMP greeting lacks a numeric version")?;
        let capabilities = match greeting.get("capabilities") {
            Some(Json::Array(items)) => {
                let caps = items
                    .iter()
                    .map(|i| {
                        i.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| "QMP capability is not a string".to_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if caps.len() > 64
                    || caps.iter().any(|c| {
                        c.is_empty()
                            || c.len() > 64
                            || !c.chars().all(|ch| {
                                ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')
                            })
                    })
                    || caps.iter().enumerate().any(|(i, c)| caps[..i].contains(c))
                {
                    return Err("QMP capabilities are empty, duplicated, or malformed".into());
                }
                caps
            }
            _ => return Err("QMP greeting lacks a capabilities array".into()),
        };
        return Ok(QmpMessage::Greeting {
            version,
            capabilities,
        });
    }
    if let Some(ret) = value.get("return") {
        return Ok(QmpMessage::Return {
            id,
            value: ret.clone(),
        });
    }
    if let Some(error) = value.get("error") {
        if !exact_keys(error, &["class", "desc"]) {
            return Err("QMP error has unexpected inner keys".into());
        }
        let class = error
            .get("class")
            .and_then(Json::as_str)
            .ok_or("QMP error lacks a class")?
            .to_string();
        let desc = error
            .get("desc")
            .and_then(Json::as_str)
            .ok_or("QMP error lacks a desc")?
            .to_string();
        if class.is_empty()
            || class.len() > 64
            || !class.chars().all(|c| c.is_ascii_alphanumeric())
            || desc.is_empty()
            || desc.len() > 1024
            || desc.chars().any(|c| c.is_control())
        {
            return Err("QMP error class/desc is empty or malformed".into());
        }
        return Ok(QmpMessage::Error { id, class, desc });
    }
    let name = value
        .get("event")
        .and_then(Json::as_str)
        .ok_or("QMP event name is not a string")?
        .to_string();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(format!("invalid QMP event name {name:?}"));
    }
    // A present timestamp must be a real one: silently dropping
    // a malformed timestamp would present a corrupt event as
    // merely undated.
    let seconds = match value.get("timestamp") {
        None => None,
        Some(t) => {
            if !exact_keys(t, &["microseconds", "seconds"]) {
                return Err("QMP event timestamp has unexpected inner keys".into());
            }
            let seconds = t
                .get("seconds")
                .and_then(Json::as_u64)
                .ok_or("QMP event timestamp lacks numeric seconds")?;
            let micros = t
                .get("microseconds")
                .and_then(Json::as_u64)
                .ok_or("QMP event timestamp lacks numeric microseconds")?;
            if micros >= 1_000_000 {
                return Err("QMP event timestamp microseconds out of range".into());
            }
            Some(seconds)
        }
    };
    // Event data, when present, is an object in QMP; a scalar
    // or array payload is a desynced stream.
    if let Some(data) = value.get("data") {
        if !matches!(data, Json::Object(_)) {
            return Err("QMP event data is not an object".into());
        }
    }
    Ok(QmpMessage::Event { name, seconds })
}

// ------------------------------------------------------------- session

/// Validates the order of a QMP conversation: greeting first,
/// `qmp_capabilities` before any other command, responses matched
/// to pending ids, events accepted after the greeting. It sends
/// nothing; callers feed it what they plan to send and what they
/// received (or a captured transcript, via the CLI).
#[derive(Clone, Debug, Default)]
pub struct QmpSession {
    greeted: bool,
    negotiated: bool,
    negotiation_pending: bool,
    pending: BTreeSet<u64>,
    pub events_seen: std::collections::VecDeque<String>,
}

impl QmpSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_negotiated(&self) -> bool {
        self.negotiated
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Record an outbound command. Refuses commands before the
    /// greeting, anything but `qmp_capabilities` before
    /// negotiation completes, duplicate pending ids, and more
    /// than [`MAX_QMP_PENDING`] in flight.
    pub fn on_send(&mut self, command: &QmpCommand, id: u64) -> Result<String, String> {
        if !self.greeted {
            return Err("QMP command sent before the greeting".into());
        }
        if !self.negotiated && !matches!(command, QmpCommand::Capabilities) {
            return Err(format!(
                "QMP command {} sent before qmp_capabilities negotiation",
                command.execute_name()
            ));
        }
        if self.negotiated && matches!(command, QmpCommand::Capabilities) {
            return Err("qmp_capabilities sent twice".into());
        }
        if self.negotiation_pending && matches!(command, QmpCommand::Capabilities) {
            // Two negotiations in flight would make the second
            // return indistinguishable from a plain response.
            return Err("qmp_capabilities already in flight".into());
        }
        if self.pending.contains(&id) {
            return Err(format!("QMP id {id} already pending"));
        }
        if self.pending.len() >= MAX_QMP_PENDING {
            return Err(format!("more than {MAX_QMP_PENDING} QMP commands pending"));
        }
        let line = command.encode(id)?;
        if matches!(command, QmpCommand::Capabilities) {
            self.negotiation_pending = true;
        }
        self.pending.insert(id);
        Ok(line)
    }

    /// Record an inbound message. Returns a short human summary.
    /// A return/error with an unknown or missing id is refused —
    /// silently accepting it would hide a desynced stream.
    pub fn on_receive(&mut self, message: &QmpMessage) -> Result<String, String> {
        match message {
            QmpMessage::Greeting {
                version,
                capabilities,
            } => {
                if self.greeted {
                    return Err("second QMP greeting".into());
                }
                self.greeted = true;
                Ok(format!(
                    "greeting: QEMU {version}, {} capabilit{}",
                    capabilities.len(),
                    if capabilities.len() == 1 { "y" } else { "ies" }
                ))
            }
            QmpMessage::Return { id, .. } | QmpMessage::Error { id, .. } => {
                if !self.greeted {
                    return Err("QMP response before the greeting".into());
                }
                let id = id.ok_or("QMP response without an id cannot be matched")?;
                if !self.pending.remove(&id) {
                    return Err(format!("QMP response for unknown id {id}"));
                }
                if !self.negotiated {
                    // The only command that can be pending before
                    // negotiation is qmp_capabilities (enforced in
                    // on_send), so its response completes it. An
                    // error response means negotiation failed and
                    // the session must not proceed as negotiated.
                    self.negotiation_pending = false;
                    if matches!(message, QmpMessage::Error { .. }) {
                        return Err("qmp_capabilities negotiation failed".into());
                    }
                    self.negotiated = true;
                    return Ok("negotiated".into());
                }
                Ok(match message {
                    QmpMessage::Return { .. } => format!("return id={id}"),
                    QmpMessage::Error { class, desc, .. } => {
                        format!("error id={id} {class}: {desc}")
                    }
                    _ => unreachable!(),
                })
            }
            QmpMessage::Event { name, .. } => {
                if !self.greeted {
                    return Err("QMP event before the greeting".into());
                }
                if self.events_seen.len() >= MAX_QMP_EVENTS_KEPT {
                    self.events_seen.pop_front();
                }
                self.events_seen.push_back(name.clone());
                Ok(format!("event {name}"))
            }
        }
    }
}

/// Parse an outbound capture line (`{"execute":...,"id":N}`) back
/// into an allowlisted command. Used by the transcript checker so
/// a capture cannot claim a command Crabby would never send.
pub fn parse_outbound(line: &str) -> Result<(QmpCommand, u64), String> {
    let value = parse_json(line)?; // JSON whitespace only; Unicode trim would repair NBSP/FF padding
                                   // Exact shape Crabby sends: execute/id[/arguments]. Extra
                                   // keys (notably "oob", which changes execution semantics)
                                   // mean the capture is not the planned command.
    if let Json::Object(pairs) = &value {
        let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        if keys != ["execute", "id"] && keys != ["arguments", "execute", "id"] {
            return Err(format!("outbound QMP line has unexpected keys {keys:?}"));
        }
    } else {
        return Err("outbound QMP line is not a JSON object".into());
    }
    let execute = value
        .get("execute")
        .and_then(Json::as_str)
        .ok_or("outbound QMP line lacks an execute string")?;
    let id = value
        .get("id")
        .and_then(Json::as_u64)
        .ok_or("outbound QMP line lacks a numeric id")?;
    let snapshot = |save: bool, load: bool| -> Result<QmpCommand, String> {
        let args = value
            .get("arguments")
            .ok_or("snapshot command lacks arguments")?;
        // Exact shape Crabby sends: no extra keys, job-id derived
        // from the command id, devices exactly [vmstate]. A
        // capture claiming anything else is not a Crabby command.
        let Json::Object(pairs) = args else {
            return Err("snapshot arguments are not an object".into());
        };
        let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        if keys != ["devices", "job-id", "tag", "vmstate"] {
            return Err(format!("snapshot arguments have unexpected keys {keys:?}"));
        }
        let tag = args
            .get("tag")
            .and_then(Json::as_str)
            .ok_or("snapshot command lacks a tag")?
            .to_string();
        let vmstate = args
            .get("vmstate")
            .and_then(Json::as_str)
            .ok_or("snapshot command lacks vmstate")?
            .to_string();
        let expected_job = format!("crabby-{execute}-{id}");
        if args.get("job-id").and_then(Json::as_str) != Some(expected_job.as_str()) {
            return Err("snapshot job-id is not the Crabby-derived value".into());
        }
        match args.get("devices") {
            Some(Json::Array(items))
                if items.len() == 1 && items[0].as_str() == Some(vmstate.as_str()) => {}
            _ => return Err("snapshot devices is not exactly [vmstate]".into()),
        }
        Ok(if save {
            QmpCommand::SnapshotSave { tag, vmstate }
        } else if load {
            QmpCommand::SnapshotLoad { tag, vmstate }
        } else {
            QmpCommand::SnapshotDelete { tag, vmstate }
        })
    };
    let command = match execute {
        "qmp_capabilities" => QmpCommand::Capabilities,
        "query-status" => QmpCommand::QueryStatus,
        "stop" => QmpCommand::Stop,
        "cont" => QmpCommand::Cont,
        "system_powerdown" => QmpCommand::SystemPowerdown,
        "quit" => QmpCommand::Quit,
        "snapshot-save" => snapshot(true, false)?,
        "snapshot-load" => snapshot(false, true)?,
        "snapshot-delete" => snapshot(false, false)?,
        "set_password" => {
            let args = value
                .get("arguments")
                .ok_or("set_password command lacks arguments")?;
            let Json::Object(pairs) = args else {
                return Err("set_password arguments are not an object".into());
            };
            let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
            keys.sort_unstable();
            if keys != ["connected", "password", "protocol"] {
                return Err(format!(
                    "set_password arguments have unexpected keys {keys:?}"
                ));
            }
            let protocol = args
                .get("protocol")
                .and_then(Json::as_str)
                .and_then(PasswordProtocol::parse)
                .ok_or("set_password protocol is not spice or vnc")?;
            let password = args
                .get("password")
                .and_then(Json::as_str)
                .ok_or("set_password command lacks a password")?
                .to_string();
            let connected = match args.get("connected") {
                Some(Json::Bool(b)) => *b,
                _ => return Err("set_password connected is not a boolean".into()),
            };
            QmpCommand::SetPassword {
                protocol,
                password,
                connected,
            }
        }
        other => return Err(format!("QMP command {other:?} is not in the allowlist")),
    };
    if !matches!(
        command,
        QmpCommand::SnapshotSave { .. }
            | QmpCommand::SnapshotLoad { .. }
            | QmpCommand::SnapshotDelete { .. }
            | QmpCommand::SetPassword { .. }
    ) && value.get("arguments").is_some()
    {
        // Crabby sends no arguments with these commands; a capture
        // carrying some claims a different command than planned.
        return Err(format!("{execute} capture carries unexpected arguments"));
    }
    command.validate()?;
    Ok((command, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GREETING: &str =
        r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":["oob"]}}"#;

    #[test]
    fn encode_allowlist_and_escaping() {
        assert_eq!(
            QmpCommand::Capabilities.encode(1).unwrap(),
            r#"{"execute":"qmp_capabilities","id":1}"#
        );
        let save = QmpCommand::SnapshotSave {
            tag: "before-update".into(),
            vmstate: "disk0".into(),
        };
        let line = save.encode(7).unwrap();
        assert!(
            line.contains(r#""job-id":"crabby-snapshot-save-7""#),
            "{line}"
        );
        assert!(line.contains(r#""devices":["disk0"]"#), "{line}");
        // Hostile tags/vmstate are refused, not escaped into validity.
        for bad in ["../evil", "a b", "", "x\"y"] {
            assert!(QmpCommand::SnapshotSave {
                tag: bad.into(),
                vmstate: "disk0".into()
            }
            .encode(1)
            .is_err());
        }
        assert!(QmpCommand::SnapshotDelete {
            tag: "ok".into(),
            vmstate: "disk0;rm".into()
        }
        .encode(1)
        .is_err());
        assert_eq!(json_string("a\"b\\c\nd\u{1}"), r#""a\"b\\c\nd\u0001""#);
        // Destructive commands carry their warning in notes.
        assert!(QmpCommand::Quit.notes()[0].contains("Hard stop"));
        assert!(QmpCommand::SystemPowerdown.notes()[0].contains("may ignore"));
    }

    #[test]
    fn parse_messages_and_refusals() {
        match parse_message(GREETING).unwrap() {
            QmpMessage::Greeting {
                version,
                capabilities,
            } => {
                assert_eq!(version, "9.1.0");
                assert_eq!(capabilities, vec!["oob"]);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_message(r#"{"return":{"status":"running"},"id":2}"#).unwrap(),
            QmpMessage::Return { id: Some(2), .. }
        ));
        assert!(matches!(
            parse_message(r#"{"error":{"class":"GenericError","desc":"nope"},"id":3}"#).unwrap(),
            QmpMessage::Error { id: Some(3), .. }
        ));
        assert!(matches!(
            parse_message(
                r#"{"event":"SHUTDOWN","timestamp":{"seconds":10,"microseconds":5},"data":{"guest":true}}"#
            )
            .unwrap(),
            QmpMessage::Event { seconds: Some(10), .. }
        ));
        for bad in [
            r#"{"return":{},"event":"STOP"}"#,                      // two kinds
            r#"{"return":{},"return":{}}"#,                         // duplicate key
            r#"{"return":{}} trailing"#,                            // trailing bytes
            r#"{"event":"lowercase"}"#,                             // bad event name
            r#"{"QMP":{"version":{"major":9},"capabilities":[]}}"#, // partial version
            r#"{"error":{"class":"GenericError"}}"#,                // no desc
            "[1,2,3]",                                              // not an object
            "{\"return\":\"bad\\ud800\"}",                          // lone surrogate
        ] {
            assert!(parse_message(bad).is_err(), "{bad}");
        }
        let deep = format!("{{\"return\":{}}}", "[".repeat(40));
        assert!(parse_message(&deep).is_err());
    }

    #[test]
    fn session_order_enforced() {
        let mut s = QmpSession::new();
        assert!(s.on_send(&QmpCommand::Capabilities, 1).is_err()); // before greeting
        s.on_receive(&parse_message(GREETING).unwrap()).unwrap();
        assert!(s.on_receive(&parse_message(GREETING).unwrap()).is_err()); // second greeting
        assert!(s.on_send(&QmpCommand::QueryStatus, 1).is_err()); // before negotiation
        s.on_send(&QmpCommand::Capabilities, 1).unwrap();
        assert!(s.on_send(&QmpCommand::QueryStatus, 1).is_err()); // dup id / unnegotiated
                                                                  // Event between command and response is legal.
        s.on_receive(&parse_message(r#"{"event":"RESET"}"#).unwrap())
            .unwrap();
        assert_eq!(
            s.on_receive(&parse_message(r#"{"return":{},"id":1}"#).unwrap())
                .unwrap(),
            "negotiated"
        );
        assert!(s.is_negotiated());
        assert!(s.on_send(&QmpCommand::Capabilities, 2).is_err()); // twice
        s.on_send(&QmpCommand::SystemPowerdown, 2).unwrap();
        assert!(s
            .on_receive(&parse_message(r#"{"return":{},"id":99}"#).unwrap())
            .is_err()); // unknown id
        assert!(s
            .on_receive(&parse_message(r#"{"return":{}}"#).unwrap())
            .is_err()); // no id
        let summary = s
            .on_receive(
                &parse_message(
                    r#"{"error":{"class":"GenericError","desc":"guest refused"},"id":2}"#,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(summary.contains("guest refused"), "{summary}");
        assert_eq!(s.pending_count(), 0);
        assert_eq!(
            s.events_seen,
            std::collections::VecDeque::from(["RESET".to_string()])
        );
    }

    #[test]
    fn negotiation_error_and_outbound_allowlist() {
        let mut s = QmpSession::new();
        s.on_receive(&parse_message(GREETING).unwrap()).unwrap();
        s.on_send(&QmpCommand::Capabilities, 1).unwrap();
        assert!(s
            .on_receive(
                &parse_message(r#"{"error":{"class":"CommandNotFound","desc":"no"},"id":1}"#)
                    .unwrap()
            )
            .is_err());
        assert!(!s.is_negotiated());

        let (cmd, id) = parse_outbound(
            r#"{"execute":"snapshot-load","arguments":{"job-id":"crabby-snapshot-load-5","tag":"snap1","vmstate":"disk0","devices":["disk0"]},"id":5}"#,
        )
        .unwrap();
        assert_eq!(id, 5);
        assert!(matches!(cmd, QmpCommand::SnapshotLoad { .. }));
        // No monitor escape hatch, ever.
        assert!(parse_outbound(
            r#"{"execute":"human-monitor-command","arguments":{"command-line":"quit"},"id":6}"#
        )
        .is_err());
        assert!(parse_outbound(r#"{"execute":"quit"}"#).is_err()); // no id
    }

    #[test]
    fn review_notes_hardening() {
        // Surrogate pairs decode; lone halves still refuse.
        assert_eq!(
            parse_json(r#""\ud83d\ude00""#).unwrap(),
            Json::String("\u{1f600}".into())
        );
        for bad in [r#""\ud83d""#, r#""\ude00""#, r#""\ud83dA""#] {
            assert!(parse_json(bad).is_err(), "{bad}");
        }
        // Strict number grammar.
        for good in ["0", "-0", "123", "1.5", "-2e+10", "1E-3"] {
            assert!(parse_json(good).is_ok(), "{good}");
        }
        for bad in ["01", "1-2", "1e+", "1.", "-", ".5", "+1", "1e"] {
            assert!(parse_json(bad).is_err(), "{bad}");
        }
        // Only one negotiation in flight.
        let mut s = QmpSession::new();
        s.on_receive(&parse_message(GREETING).unwrap()).unwrap();
        s.on_send(&QmpCommand::Capabilities, 1).unwrap();
        assert!(s.on_send(&QmpCommand::Capabilities, 2).is_err());
        s.on_receive(&parse_message(r#"{"return":{},"id":1}"#).unwrap())
            .unwrap();
        assert!(s.is_negotiated());
        // Events ring is bounded.
        for _ in 0..(MAX_QMP_EVENTS_KEPT + 10) {
            s.on_receive(&parse_message(r#"{"event":"RESET"}"#).unwrap())
                .unwrap();
        }
        assert_eq!(s.events_seen.len(), MAX_QMP_EVENTS_KEPT);
        // Outbound exactness: stray arguments / wrong job-id /
        // wrong devices are not Crabby commands.
        for bad in [
            r#"{"execute":"quit","arguments":{},"id":3}"#,
            r#"{"execute":"snapshot-save","arguments":{"job-id":"j","tag":"s1","vmstate":"disk0","devices":["disk0"]},"id":3}"#,
            r#"{"execute":"snapshot-save","arguments":{"job-id":"crabby-snapshot-save-3","tag":"s1","vmstate":"disk0","devices":["other"]},"id":3}"#,
            r#"{"execute":"snapshot-save","arguments":{"job-id":"crabby-snapshot-save-3","tag":"s1","vmstate":"disk0","devices":["disk0"],"extra":1},"id":3}"#,
        ] {
            assert!(parse_outbound(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn set_password_redacted_everywhere_but_the_wire() {
        let cmd = QmpCommand::SetPassword {
            protocol: PasswordProtocol::Spice,
            password: "s3cret-ticket".into(),
            connected: false,
        };
        assert_eq!(
            cmd.encode(7).unwrap(),
            r#"{"execute":"set_password","arguments":{"protocol":"spice","password":"s3cret-ticket","connected":false},"id":7}"#
        );
        let redacted = cmd.encode_redacted(7).unwrap();
        assert!(redacted.contains("<redacted>"), "{redacted}");
        assert!(!redacted.contains("s3cret"), "{redacted}");
        assert!(!format!("{cmd:?}").contains("s3cret"));
        assert!(!cmd.notes().join(" ").contains("s3cret"));
        // Round-trip through the exact outbound shape.
        let (parsed, id) = parse_outbound(&cmd.encode(7).unwrap()).unwrap();
        assert_eq!((parsed, id), (cmd, 7));
        for bad in [
            // Extra key, non-bool connected, unknown protocol.
            r#"{"execute":"set_password","arguments":{"protocol":"spice","password":"x","connected":false,"extra":1},"id":1}"#,
            r#"{"execute":"set_password","arguments":{"protocol":"spice","password":"x","connected":"no"},"id":1}"#,
            r#"{"execute":"set_password","arguments":{"protocol":"rdp","password":"x","connected":false},"id":1}"#,
            r#"{"execute":"set_password","id":1}"#,
        ] {
            assert!(parse_outbound(bad).is_err(), "{bad}");
        }
        // Ticket validation never echoes the ticket.
        for password in ["", "has\nnewline", &"x".repeat(129)] {
            let err = QmpCommand::SetPassword {
                protocol: PasswordProtocol::Vnc,
                password: password.into(),
                connected: true,
            }
            .encode(1)
            .unwrap_err();
            assert!(!err.contains("newline"), "{err}");
        }
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    #[test]
    fn object_pair_count_capped_like_arrays() {
        let mut line = String::from("{");
        for i in 0..2000 {
            if i > 0 {
                line.push(',');
            }
            line.push_str(&format!("\"k{i}\":0"));
        }
        line.push('}');
        assert!(parse_json(&line).is_err());
    }
    #[test]
    fn long_non_ascii_string_parses() {
        let line = format!("{{\"return\":\"{}\",\"id\":1}}", "é".repeat(20000));
        assert!(parse_message(&line).is_ok());
    }
    #[test]
    fn outbound_and_message_exact_shapes() {
        // oob changes execution semantics; a capture carrying it
        // is not the command Crabby planned.
        assert!(parse_outbound(r#"{"execute":"quit","id":1,"oob":true}"#).is_err());
        assert!(parse_outbound(r#"{"execute":"quit","id":1,"x":1}"#).is_err());
        assert!(parse_message(
            r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":[]},"id":1}"#
        )
        .is_err());
        assert!(parse_message(r#"{"event":"STOP","id":1}"#).is_err());
        assert!(
            parse_message(r#"{"event":"STOP","timestamp":{"seconds":"10","microseconds":0}}"#)
                .is_err()
        );
        assert!(parse_message(
            r#"{"event":"STOP","timestamp":{"seconds":10,"microseconds":1000000}}"#
        )
        .is_err());
        assert!(parse_message(r#"{"return":{},"id":1,"extra":2}"#).is_err());
        assert!(parse_message(r#"{"error":{"class":"","desc":"x"},"id":1}"#).is_err());
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_inner_message_shapes_exact() {
        for bad in [
            // Extra keys inside greeting/version/error/timestamp:
            // top-level exactness must not stop one level down.
            r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":[],"extra":1}}"#,
            r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0,"extra":1},"capabilities":[]}}"#,
            r#"{"QMP":{"version":{"major":999999999,"minor":1,"micro":0},"capabilities":[]}}"#,
            r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":["oob extra"]}}"#,
            r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":["oob\nSTOP"]}}"#,
            r#"{"error":{"class":"GenericError","desc":"x","extra":1},"id":1}"#,
            r#"{"error":{"class":"Bad Class!","desc":"x"},"id":1}"#,
            "{\"error\":{\"class\":\"GenericError\",\"desc\":\"x\\nforged\"},\"id\":1}",
            r#"{"event":"STOP","timestamp":{"seconds":1,"microseconds":0,"extra":1}}"#,
            r#"{"event":"STOP","data":[1,2]}"#,
            r#"{"event":"STOP","data":"x"}"#,
        ] {
            assert!(parse_message(bad).is_err(), "{bad}");
        }
        // Capability flood is capped, not retained unbounded.
        let caps = (0..300)
            .map(|i| format!("\"cap{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        let line = format!(
            r#"{{"QMP":{{"version":{{"major":9,"minor":1,"micro":0}},"capabilities":[{caps}]}}}}"#
        );
        assert!(parse_message(&line).is_err());
    }

    #[test]
    fn proof162_qmp_padding_json_whitespace_only() {
        const GREETING: &str =
            r#"{"QMP":{"version":{"major":9,"minor":1,"micro":0},"capabilities":["oob"]}}"#;
        for pad in ["\u{a0}", "\u{c}", "\u{b}", "\u{1680}", "\u{202e}"] {
            assert!(
                parse_message(&format!("{pad}{GREETING}")).is_err(),
                "pad {pad:?}"
            );
            assert!(
                parse_message(&format!("{GREETING}{pad}")).is_err(),
                "pad {pad:?}"
            );
            assert!(
                parse_outbound(&format!("{pad}{{\"execute\":\"cont\",\"id\":1}}")).is_err(),
                "pad {pad:?}"
            );
        }
        // JSON whitespace (space/tab/CR) around a line still parses.
        assert!(parse_message(&format!(" \t{GREETING}\r")).is_ok());
        assert!(parse_outbound(" {\"execute\":\"cont\",\"id\":1}\t").is_ok());
    }
}
