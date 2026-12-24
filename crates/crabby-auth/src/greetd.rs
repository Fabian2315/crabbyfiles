//! greetd IPC client subset: framing, JSON codec, PAM conversation
//! state machine and a blocking Unix-socket transport.
//!
//! **Default-off.** This module only exists with the `greetd-ipc`
//! cargo feature, which no shipped binary enables. It is the
//! implementation subset called for by
//! `docs/LOGIN_LOCK_INTEGRATION.md` step 2 ("greetd greeter behind
//! a default-off feature"), and it deliberately does **not** wire
//! the preview greeter UI to it: the preview discards typed
//! characters (length-only entry), so there is no secure entry
//! buffer to hand a secret to this code yet. Enabling the feature
//! in a greeter binary still requires the security design review
//! in that document (zeroizing/`mlock`ed entry buffer, greeter
//! session setup, recovery path) — this module is the protocol
//! half, reviewed/tested in isolation, not a login screen.
//!
//! Protocol (greetd-ipc(7)): Unix stream socket at `$GREETD_SOCK`,
//! each message a native-byte-order `u32` payload length followed
//! by a UTF-8 JSON object. Requests: `create_session`,
//! `post_auth_message_response`, `start_session`, `cancel_session`.
//! Responses: `success`, `error` (`auth_error` | `error`), and
//! `auth_message` (`visible` | `secret` | `info` | `error`) — the
//! PAM conversation relayed by greetd. Authentication itself is
//! PAM inside greetd; this client only relays prompts/answers and
//! never verifies anything, stores a credential, or logs one.
//!
//! Secret handling: a secret answer lives in [`SecretAnswer`]
//! (no `Clone`/`Display`, redacted `Debug`, wiped on drop/clear),
//! is encoded into a frame that the transport wipes immediately
//! after writing, and is consumed by value so it cannot be
//! replayed by accident. This is *not* `mlock`ed memory and the
//! JSON frame is a plain heap buffer while it exists — see the
//! design doc for what a production greeter still owes.

use std::fmt;
use std::io::{self, Read, Write};

/// Largest greetd payload we will read or write. Real messages are
/// a few hundred bytes; the cap stops a hostile/buggy peer from
/// making the greeter allocate unbounded memory before login.
pub const MAX_PAYLOAD: usize = 256 * 1024;
const MAX_USERNAME: usize = 256;
const MAX_ANSWER: usize = 8 * 1024;
const MAX_CMD_ARGS: usize = 64;
const MAX_ENV: usize = 64;
/// PAM conversations are a handful of prompts. A peer that keeps
/// prompting is looping or hostile; cap prompts (and secret
/// prompts) so the user is not milked for credentials forever.
const MAX_PROMPTS: usize = 32;
const MAX_MESSAGE_LEN: usize = 4096;
const MAX_FIELDS: usize = 16;

// ---------- secret answer ----------

/// A secret PAM answer (password, OTP, smartcard PIN). Wiped on
/// drop, never printable. Construct it at the input boundary and
/// hand it straight to [`GreetdClient::post_answer`]; do not keep
/// a second copy in UI state.
pub struct SecretAnswer {
    bytes: Vec<u8>,
}

impl SecretAnswer {
    pub fn new() -> Self {
        SecretAnswer { bytes: Vec::new() }
    }
    /// Append one typed character. Returns false past the answer
    /// cap (the character is not stored).
    pub fn push(&mut self, c: char) -> bool {
        if c.is_control()
            || crate::is_format_spoof(c)
            || self.bytes.len() + c.len_utf8() > MAX_ANSWER
        {
            return false;
        }
        let mut buf = [0u8; 4];
        self.bytes
            .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        true
    }
    pub fn backspace(&mut self) -> bool {
        // Remove one UTF-8 scalar: pop continuation bytes, then
        // the lead byte, wiping as we go.
        if self.bytes.is_empty() {
            return false;
        }
        while let Some(b) = self.bytes.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
        // Popped secret bytes live on in spare capacity.
        wipe_spare(&mut self.bytes);
        true
    }
    pub fn clear(&mut self) {
        wipe(&mut self.bytes);
        self.bytes.clear();
        wipe_spare(&mut self.bytes);
    }
    /// Character count for masked-dot rendering (never content).
    pub fn char_len(&self) -> usize {
        std::str::from_utf8(&self.bytes)
            .map(|s| s.chars().count())
            .unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    fn as_str(&self) -> &str {
        // Only built from chars, so always valid UTF-8.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl Default for SecretAnswer {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SecretAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretAnswer(<redacted, {} chars>)", self.char_len())
    }
}

impl Drop for SecretAnswer {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
        // Bytes popped by backspace live on in spare capacity.
        wipe_spare(&mut self.bytes);
    }
}

/// Wipe a Vec's spare capacity (where popped/shrunk secret bytes
/// otherwise survive until the allocation is reused).
fn wipe_spare(bytes: &mut Vec<u8>) {
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: slot is valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    std::hint::black_box(bytes);
}

fn wipe_string(s: &mut String) {
    // SAFETY: overwriting existing bytes in place; cleared after.
    unsafe { wipe(s.as_bytes_mut()) };
    s.clear();
    let mut v = std::mem::take(s).into_bytes();
    wipe_spare(&mut v);
}

/// Best-effort wipe that the compiler may not elide.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: b is a valid, uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::hint::black_box(bytes);
}

// ---------- messages ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMessageKind {
    /// Answer is shown while typing (e.g. username re-prompt).
    Visible,
    /// Answer is secret (password/OTP/PIN): masked entry.
    Secret,
    /// Informative only; answer with no response.
    Info,
    /// Error text from PAM; answer with no response.
    Error,
}

impl AuthMessageKind {
    pub fn needs_answer(self) -> bool {
        matches!(self, AuthMessageKind::Visible | AuthMessageKind::Secret)
    }
    fn from_wire(s: &str) -> Option<Self> {
        Some(match s {
            "visible" => AuthMessageKind::Visible,
            "secret" => AuthMessageKind::Secret,
            "info" => AuthMessageKind::Info,
            "error" => AuthMessageKind::Error,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GreetdErrorKind {
    /// Authentication failed (wrong credential, expired, …).
    /// Not fatal to greetd; the attempt is over.
    Auth,
    /// General greetd/PAM error.
    General,
    /// Unrecognised `error_type`: treated as a general failure
    /// (fail closed), kept for diagnostics.
    Unknown(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GreetdResponse {
    Success,
    Error {
        kind: GreetdErrorKind,
        description: String,
    },
    AuthMessage {
        kind: AuthMessageKind,
        message: String,
    },
}

/// One answer to an `auth_message`. The variant must match the
/// prompt kind; the conversation machine enforces that so a
/// secret can never be sent as a visible answer or vice versa.
pub enum AuthAnswer {
    /// For `info`/`error` prompts.
    None,
    Visible(String),
    Secret(SecretAnswer),
}

impl fmt::Debug for AuthAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthAnswer::None => write!(f, "AuthAnswer::None"),
            AuthAnswer::Visible(_) => write!(f, "AuthAnswer::Visible(<redacted>)"),
            AuthAnswer::Secret(s) => write!(f, "AuthAnswer::Secret({s:?})"),
        }
    }
}

enum GreetdRequest {
    CreateSession { username: String },
    PostAnswer(AuthAnswer),
    StartSession { cmd: Vec<String>, env: Vec<String> },
    CancelSession,
}

// ---------- errors ----------

#[derive(Debug)]
pub enum GreetdError {
    /// Caller/state-machine misuse (wrong transition, bad input).
    /// Nothing was sent.
    Invalid(String),
    /// Peer sent something unparseable or out of sequence.
    /// Fail closed: the attempt is dead.
    Protocol(String),
    Io(io::Error),
}

impl fmt::Display for GreetdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GreetdError::Invalid(m) => write!(f, "invalid greetd request: {m}"),
            GreetdError::Protocol(m) => write!(f, "greetd protocol error: {m}"),
            GreetdError::Io(e) => write!(f, "greetd socket error: {e}"),
        }
    }
}
impl std::error::Error for GreetdError {}
impl From<io::Error> for GreetdError {
    fn from(e: io::Error) -> Self {
        GreetdError::Io(e)
    }
}

type Result<T> = std::result::Result<T, GreetdError>;

// ---------- JSON encode (requests) ----------

fn json_escape_into(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn validate_username(username: &str) -> Result<()> {
    if username.is_empty()
        || username.len() > MAX_USERNAME
        || username.starts_with('-')
        || username.bytes().all(|b| b == b'.')
        || username.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || crate::is_format_spoof(c)
                || matches!(c, ':' | '/' | '\\')
        })
    {
        return Err(GreetdError::Invalid(
            "username must be 1..=256 bytes without whitespace, control/format, ':' or '/'".into(),
        ));
    }
    Ok(())
}

fn validate_start(cmd: &[String], env: &[String]) -> Result<()> {
    if cmd.is_empty() || cmd.len() > MAX_CMD_ARGS || cmd[0].is_empty() {
        return Err(GreetdError::Invalid(
            "start_session needs a non-empty command".into(),
        ));
    }
    // The session command must be an absolute path: a relative
    // name would be resolved against a PATH the greeter does not
    // control at login time.
    if !cmd[0].starts_with('/')
        || cmd[0]
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(GreetdError::Invalid(
            "start_session command must be a clean absolute path".into(),
        ));
    }
    if cmd.iter().any(|a| {
        a.len() > 4096
            || a.chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
    }) || env.len() > MAX_ENV
    {
        return Err(GreetdError::Invalid("bad start_session arguments".into()));
    }
    // Individually-legal entries can still overflow the frame
    // cap in total (with JSON escaping); refuse up front so
    // encode cannot fail after the state machine advanced.
    let escaped_len = cmd
        .iter()
        .chain(env.iter())
        .fold(0usize, |acc, s| acc.saturating_add(2 * s.len() + 3));
    if escaped_len > MAX_PAYLOAD {
        return Err(GreetdError::Invalid(
            "start_session frame exceeds payload cap".into(),
        ));
    }
    let mut seen_keys: Vec<&str> = Vec::new();
    for entry in env {
        // Env values can carry tokens: never echo an entry into
        // an error that may be logged or displayed.
        let (key, _) = entry
            .split_once('=')
            .ok_or_else(|| GreetdError::Invalid("env entry is not KEY=VALUE".into()))?;
        let mut chars = key.chars();
        let key_ok = chars
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        // Loader-injection variables must never be settable
        // through the greeter session environment.
        // Identity/session variables belong to greetd/PAM, not
        // the greeter: setting PATH/HOME/USER/SHELL or the
        // session-bus/display addresses would let the greeter
        // redirect the authenticated session it starts.
        // Interpreter/loader search paths and option vars are
        // code execution by another name (PYTHONPATH,
        // NODE_OPTIONS, JAVA_TOOL_OPTIONS, askpass helpers,
        // git config injection); XDG base dirs redirect where
        // the session loads config/autostart from, like HOME.
        let loader_var = key.starts_with("LD_")
            || key.starts_with("DYLD_")
            || key.starts_with("PAM_")
            || key.starts_with("GIT_CONFIG_")
            || key.starts_with("MALLOC_")
            || matches!(
                key,
                "IFS"
                    | "ENV"
                    | "BASH_ENV"
                    | "ZDOTDIR"
                    | "PATH"
                    | "HOME"
                    | "USER"
                    | "LOGNAME"
                    | "SHELL"
                    | "GREETD_SOCK"
                    | "DISPLAY"
                    | "WAYLAND_DISPLAY"
                    | "WAYLAND_SOCKET"
                    | "DBUS_SESSION_BUS_ADDRESS"
                    | "DBUS_SYSTEM_BUS_ADDRESS"
                    | "AT_SPI_BUS_ADDRESS"
                    | "XDG_RUNTIME_DIR"
                    | "XDG_CONFIG_HOME"
                    | "XDG_DATA_HOME"
                    | "XDG_CACHE_HOME"
                    | "XDG_STATE_HOME"
                    | "XDG_CONFIG_DIRS"
                    | "XDG_DATA_DIRS"
                    | "SSH_AUTH_SOCK"
                    | "SESSION_MANAGER"
                    | "PYTHONPATH"
                    | "PYTHONSTARTUP"
                    | "PYTHONHOME"
                    | "NODE_OPTIONS"
                    | "NODE_PATH"
                    | "RUBYLIB"
                    | "RUBYOPT"
                    | "PERL5LIB"
                    | "PERL5OPT"
                    | "LUA_PATH"
                    | "LUA_CPATH"
                    | "JAVA_TOOL_OPTIONS"
                    | "_JAVA_OPTIONS"
                    | "JDK_JAVA_OPTIONS"
                    | "GIT_SSH"
                    | "GIT_SSH_COMMAND"
                    | "GIT_ASKPASS"
                    | "SSH_ASKPASS"
                    | "SUDO_ASKPASS"
                    | "GLIBC_TUNABLES"
                    | "GCONV_PATH"
                    | "LOCPATH"
                    | "NLSPATH"
            );
        if !key_ok
            || loader_var
            || entry.len() > 8192
            || entry
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
            || seen_keys.contains(&key)
        {
            return Err(GreetdError::Invalid(
                "env entry has an invalid, duplicate or loader key".into(),
            ));
        }
        seen_keys.push(key);
    }
    Ok(())
}

fn encode_request(req: &GreetdRequest) -> Result<Vec<u8>> {
    let mut json = String::new();
    match req {
        GreetdRequest::CreateSession { username } => {
            validate_username(username)?;
            json.push_str("{\"type\":\"create_session\",\"username\":");
            json_escape_into(&mut json, username);
            json.push('}');
        }
        GreetdRequest::PostAnswer(answer) => {
            json.push_str("{\"type\":\"post_auth_message_response\"");
            match answer {
                AuthAnswer::None => {}
                AuthAnswer::Visible(s) => {
                    if s.len() > MAX_ANSWER || s.chars().any(|c| c.is_control()) {
                        return Err(GreetdError::Invalid(
                            "visible answer too long/control".into(),
                        ));
                    }
                    json.push_str(",\"response\":");
                    json_escape_into(&mut json, s);
                }
                AuthAnswer::Secret(s) => {
                    json.push_str(",\"response\":");
                    json_escape_into(&mut json, s.as_str());
                }
            }
            json.push('}');
        }
        GreetdRequest::StartSession { cmd, env } => {
            validate_start(cmd, env)?;
            json.push_str("{\"type\":\"start_session\",\"cmd\":[");
            for (i, arg) in cmd.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json_escape_into(&mut json, arg);
            }
            json.push_str("],\"env\":[");
            for (i, entry) in env.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json_escape_into(&mut json, entry);
            }
            json.push_str("]}");
        }
        GreetdRequest::CancelSession => {
            json.push_str("{\"type\":\"cancel_session\"}");
        }
    }
    if json.len() > MAX_PAYLOAD {
        // The frame may carry a secret/env token: wipe before
        // returning, as on the success path below.
        let mut json_bytes = json.into_bytes();
        wipe(&mut json_bytes);
        wipe_spare(&mut json_bytes);
        return Err(GreetdError::Invalid("request exceeds payload cap".into()));
    }
    let mut frame = Vec::with_capacity(4 + json.len());
    frame.extend_from_slice(&(json.len() as u32).to_ne_bytes());
    frame.extend_from_slice(json.as_bytes());
    // The intermediate String may hold a secret; wipe it.
    let mut json_bytes = json.into_bytes();
    wipe(&mut json_bytes);
    wipe_spare(&mut json_bytes);
    Ok(frame)
}

// ---------- JSON decode (responses: flat string-valued object) ----------

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn expect(&mut self, b: u8) -> Result<()> {
        self.ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(GreetdError::Protocol(format!(
                "expected {:?} at byte {}",
                b as char, self.pos
            )))
        }
    }
    fn string(&mut self) -> Result<String> {
        self.ws();
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(GreetdError::Protocol("expected JSON string".into()));
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err(GreetdError::Protocol("unterminated JSON string".into()));
            }
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(GreetdError::Protocol("unterminated escape".into()));
                    }
                    let e = self.bytes[self.pos];
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(GreetdError::Protocol("invalid JSON escape".into())),
                    }
                }
                0x00..=0x1f => {
                    return Err(GreetdError::Protocol(
                        "control character in JSON string".into(),
                    ))
                }
                _ => {
                    // Copy the whole UTF-8 scalar (input already
                    // validated as UTF-8 before parsing).
                    let start = self.pos - 1;
                    let len = utf8_len(b);
                    let end = (start + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[start..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(GreetdError::Protocol("invalid UTF-8".into())),
                    }
                }
            }
            if out.len() > MAX_PAYLOAD {
                return Err(GreetdError::Protocol("JSON string too long".into()));
            }
        }
    }
    fn hex4(&mut self) -> Result<u32> {
        if self.pos + 4 > self.bytes.len() {
            return Err(GreetdError::Protocol("short \\u escape".into()));
        }
        let mut v = 0u32;
        for i in 0..4 {
            let c = self.bytes[self.pos + i] as char;
            let d = c
                .to_digit(16)
                .ok_or_else(|| GreetdError::Protocol("bad \\u escape".into()))?;
            v = v * 16 + d;
        }
        self.pos += 4;
        Ok(v)
    }
    fn unicode_escape(&mut self) -> Result<char> {
        let hi = self.hex4()?;
        if (0xD800..0xDC00).contains(&hi) {
            // High surrogate: a low one must follow.
            if self.pos + 2 <= self.bytes.len()
                && self.bytes[self.pos] == b'\\'
                && self.bytes[self.pos + 1] == b'u'
            {
                self.pos += 2;
                let lo = self.hex4()?;
                if (0xDC00..0xE000).contains(&lo) {
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    return char::from_u32(cp)
                        .ok_or_else(|| GreetdError::Protocol("bad surrogate pair".into()));
                }
            }
            return Err(GreetdError::Protocol("lone high surrogate".into()));
        }
        if (0xDC00..0xE000).contains(&hi) {
            return Err(GreetdError::Protocol("lone low surrogate".into()));
        }
        char::from_u32(hi).ok_or_else(|| GreetdError::Protocol("bad \\u codepoint".into()))
    }
}

fn utf8_len(lead: u8) -> usize {
    if lead < 0x80 {
        1
    } else if lead >> 5 == 0b110 {
        2
    } else if lead >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Decode one response payload (JSON, without the length prefix).
pub fn decode_response(payload: &[u8]) -> Result<GreetdResponse> {
    if payload.len() > MAX_PAYLOAD {
        return Err(GreetdError::Protocol("payload exceeds cap".into()));
    }
    let text = std::str::from_utf8(payload)
        .map_err(|_| GreetdError::Protocol("payload is not UTF-8".into()))?;
    let mut p = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let mut fields: Vec<(String, String)> = Vec::new();
    p.expect(b'{')?;
    p.ws();
    if p.pos < p.bytes.len() && p.bytes[p.pos] == b'}' {
        p.pos += 1;
    } else {
        loop {
            let key = p.string()?;
            p.expect(b':')?;
            // greetd responses are flat string-valued objects.
            // A non-string value is a protocol violation here,
            // not something to skip silently.
            let value = p.string()?;
            if fields.len() >= MAX_FIELDS {
                return Err(GreetdError::Protocol("too many response fields".into()));
            }
            if fields.iter().any(|(k, _)| *k == key) {
                // Do not echo the peer-controlled key into an
                // error that may be logged (unbounded, spoofing).
                return Err(GreetdError::Protocol("duplicate response field".into()));
            }
            fields.push((key, value));
            p.ws();
            if p.pos < p.bytes.len() && p.bytes[p.pos] == b',' {
                p.pos += 1;
                continue;
            }
            p.expect(b'}')?;
            break;
        }
    }
    p.ws();
    if p.pos != p.bytes.len() {
        return Err(GreetdError::Protocol(
            "trailing bytes after JSON object".into(),
        ));
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    // Only the fields greetd-ipc(7) defines per response type.
    let allowed: &[&str] = match get("type") {
        Some("success") => &["type"],
        Some("error") => &["type", "error_type", "description"],
        Some("auth_message") => &["type", "auth_message_type", "auth_message"],
        _ => &[],
    };
    if !allowed.is_empty() && fields.iter().any(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(GreetdError::Protocol(
            "response carries an undefined field".into(),
        ));
    }
    // Peer text is painted on the login screen: bound it and
    // refuse terminal-escape / bidi-spoofing content outright.
    let peer_text = |name: &str| -> Result<String> {
        let value =
            get(name).ok_or_else(|| GreetdError::Protocol(format!("response missing {name}")))?;
        if value.len() > MAX_MESSAGE_LEN
            || value.chars().all(|c| matches!(c, ' ' | '\n' | '\t'))
            || value
                .chars()
                .any(|c| (c.is_control() && !matches!(c, '\n' | '\t')) || crate::is_format_spoof(c))
        {
            return Err(GreetdError::Protocol(format!(
                "response {name} is oversized or contains control/format characters"
            )));
        }
        Ok(value.to_string())
    };
    match get("type") {
        Some("success") => Ok(GreetdResponse::Success),
        Some("error") => {
            let kind = match get("error_type") {
                Some("auth_error") => GreetdErrorKind::Auth,
                Some("error") => GreetdErrorKind::General,
                Some(other) => {
                    // greetd error kinds are snake_case tokens;
                    // an empty/uppercase/digit-led spelling is a
                    // second spelling, not a future kind.
                    let mut bytes = other.bytes();
                    if other.len() > 64
                        || !bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                        || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        return Err(GreetdError::Protocol(
                            "error_type is not a plain identifier".into(),
                        ));
                    }
                    GreetdErrorKind::Unknown(other.to_string())
                }
                None => return Err(GreetdError::Protocol("error without error_type".into())),
            };
            Ok(GreetdResponse::Error {
                kind,
                description: peer_text("description")?,
            })
        }
        Some("auth_message") => {
            let kind = get("auth_message_type")
                .and_then(AuthMessageKind::from_wire)
                .ok_or_else(|| {
                    GreetdError::Protocol("auth_message with unknown auth_message_type".into())
                })?;
            Ok(GreetdResponse::AuthMessage {
                kind,
                message: peer_text("auth_message")?,
            })
        }
        Some(_) => Err(GreetdError::Protocol("unknown response type".into())),
        None => Err(GreetdError::Protocol("response without type".into())),
    }
}

// ---------- conversation state machine ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationState {
    Idle,
    /// create_session/post sent or prompt outstanding.
    Authenticating {
        pending: Option<AuthMessageKind>,
    },
    /// PAM succeeded; start_session may be sent.
    Authenticated,
    /// start_session sent, awaiting its success.
    Starting,
    /// Session started; greeter should exit.
    Started,
    /// Authentication failed (auth_error). Begin again to retry.
    AuthFailed,
    /// General/protocol failure. Fail closed.
    Failed,
    Cancelled,
}

/// What the greeter UI should do after a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConversationEvent {
    /// Show this PAM prompt/message and collect an answer
    /// (or acknowledge, for info/error).
    Prompt {
        kind: AuthMessageKind,
        message: String,
    },
    /// Authenticated: offer/start the chosen session.
    Authenticated,
    /// Session is starting; exit the greeter.
    Started,
    /// Attempt rejected by PAM. Message is greetd's description;
    /// UI copy must not leak more than PAM disclosed.
    AuthFailed {
        description: String,
    },
    Failed {
        description: String,
    },
    Cancelled,
}

/// Pure conversation guard: validates every transition before a
/// byte is sent, so UI bugs cannot send `start_session` before
/// PAM success or answer a secret prompt visibly.
#[derive(Debug)]
pub struct GreetdConversation {
    state: ConversationState,
    prompts: usize,
}

impl Default for GreetdConversation {
    fn default() -> Self {
        Self::new()
    }
}

impl GreetdConversation {
    pub fn new() -> Self {
        GreetdConversation {
            state: ConversationState::Idle,
            prompts: 0,
        }
    }
    pub fn state(&self) -> ConversationState {
        self.state
    }

    pub fn begin(&mut self, username: &str) -> Result<()> {
        validate_username(username)?;
        match self.state {
            // Not Failed: a protocol/transport failure desyncs
            // the stream, and a stale queued response (e.g. a
            // success) could otherwise be read as the answer to
            // a new create_session, authenticating without PAM.
            // Reconnect instead. AuthFailed/Cancelled are clean:
            // their final response was consumed.
            ConversationState::Idle
            | ConversationState::AuthFailed
            | ConversationState::Cancelled => {
                self.state = ConversationState::Authenticating { pending: None };
                self.prompts = 0;
                Ok(())
            }
            other => Err(GreetdError::Invalid(format!(
                "create_session not allowed from {other:?}; cancel first"
            ))),
        }
    }

    pub fn check_answer(&self, answer: &AuthAnswer) -> Result<()> {
        let pending = match self.state {
            ConversationState::Authenticating { pending } => pending,
            other => {
                return Err(GreetdError::Invalid(format!(
                    "no auth prompt outstanding in {other:?}"
                )))
            }
        };
        // Validate content here, not only in encode: an answer
        // refused after mark_answer_sent would consume the
        // prompt with nothing sent, wedging the conversation.
        if let AuthAnswer::Visible(s) = answer {
            if s.len() > MAX_ANSWER
                || s.chars()
                    .any(|c| c.is_control() || crate::is_format_spoof(c))
            {
                return Err(GreetdError::Invalid(
                    "visible answer too long or contains control/format characters".into(),
                ));
            }
        }
        let ok = matches!(
            (pending, answer),
            (Some(AuthMessageKind::Secret), AuthAnswer::Secret(_))
                | (Some(AuthMessageKind::Visible), AuthAnswer::Visible(_))
                | (Some(AuthMessageKind::Info), AuthAnswer::None)
                | (Some(AuthMessageKind::Error), AuthAnswer::None)
        );
        if ok {
            Ok(())
        } else {
            Err(GreetdError::Invalid(format!(
                "answer kind does not match pending prompt {pending:?}"
            )))
        }
    }

    /// The outstanding prompt has been answered and the answer is
    /// on the wire; the next response is in sequence only from
    /// here. Called by the transport after `check_answer`.
    pub fn mark_answer_sent(&mut self) {
        if let ConversationState::Authenticating { pending } = &mut self.state {
            *pending = None;
        }
    }

    pub fn check_start(&self, cmd: &[String], env: &[String]) -> Result<()> {
        validate_start(cmd, env)?;
        if self.state != ConversationState::Authenticated {
            return Err(GreetdError::Invalid(format!(
                "start_session requires PAM success first (state {:?})",
                self.state
            )));
        }
        Ok(())
    }

    /// Only reachable from `Authenticated`: an unguarded
    /// transition here would let any caller forge the
    /// post-PAM-success state without a conversation.
    pub fn mark_starting(&mut self) -> bool {
        if self.state != ConversationState::Authenticated {
            return false;
        }
        self.state = ConversationState::Starting;
        true
    }

    pub fn cancel(&mut self) -> Result<()> {
        match self.state {
            ConversationState::Authenticating { .. } | ConversationState::Authenticated => {
                self.state = ConversationState::Cancelled;
                Ok(())
            }
            ConversationState::Idle | ConversationState::Cancelled => Ok(()),
            other => Err(GreetdError::Invalid(format!(
                "cannot cancel from {other:?}"
            ))),
        }
    }

    /// Transport died mid-conversation: fail closed.
    pub fn mark_transport_failed(&mut self) {
        if !matches!(
            self.state,
            ConversationState::Started | ConversationState::Cancelled
        ) {
            self.state = ConversationState::Failed;
        }
    }

    pub fn on_response(&mut self, resp: GreetdResponse) -> Result<ConversationEvent> {
        match (self.state, resp) {
            (
                ConversationState::Authenticating { pending: None },
                GreetdResponse::AuthMessage { kind, message },
            ) => {
                self.prompts += 1;
                if self.prompts > MAX_PROMPTS {
                    self.state = ConversationState::Failed;
                    return Err(GreetdError::Protocol(
                        "PAM conversation exceeded the prompt cap".into(),
                    ));
                }
                self.state = ConversationState::Authenticating {
                    pending: Some(kind),
                };
                Ok(ConversationEvent::Prompt { kind, message })
            }
            (ConversationState::Authenticating { pending: None }, GreetdResponse::Success) => {
                self.state = ConversationState::Authenticated;
                Ok(ConversationEvent::Authenticated)
            }
            (ConversationState::Starting, GreetdResponse::Success) => {
                self.state = ConversationState::Started;
                Ok(ConversationEvent::Started)
            }
            (_, GreetdResponse::Error { kind, description })
                if matches!(
                    self.state,
                    ConversationState::Authenticating { .. }
                        | ConversationState::Authenticated
                        | ConversationState::Starting
                ) =>
            {
                if kind == GreetdErrorKind::Auth
                    && matches!(self.state, ConversationState::Authenticating { .. })
                {
                    self.state = ConversationState::AuthFailed;
                    Ok(ConversationEvent::AuthFailed { description })
                } else {
                    self.state = ConversationState::Failed;
                    Ok(ConversationEvent::Failed { description })
                }
            }
            (state, resp) => {
                self.state = ConversationState::Failed;
                let _ = resp;
                Err(GreetdError::Protocol(format!(
                    "response out of sequence in state {state:?}"
                )))
            }
        }
    }
}

// ---------- transport ----------

/// Blocking greetd client over any stream (Unix socket in
/// production, socketpair/pipe in tests). One request, one
/// response — greetd's protocol is strictly request/response.
pub struct GreetdClient<S: Read + Write> {
    stream: S,
    conversation: GreetdConversation,
}

impl<S: Read + Write> GreetdClient<S> {
    pub fn new(stream: S) -> Self {
        GreetdClient {
            stream,
            conversation: GreetdConversation::new(),
        }
    }
    pub fn state(&self) -> ConversationState {
        self.conversation.state()
    }

    fn roundtrip(&mut self, req: GreetdRequest) -> Result<ConversationEvent> {
        let mut frame = encode_request(&req)?;
        // The request (and any secret in it) is wiped here; the
        // frame is wiped after the write either way. Visible
        // answers / env values are plain Strings, so wipe them
        // explicitly instead of relying on drop.
        let mut req = req;
        match &mut req {
            GreetdRequest::CreateSession { username } => wipe_string(username),
            GreetdRequest::PostAnswer(AuthAnswer::Visible(s)) => wipe_string(s),
            GreetdRequest::StartSession { cmd, env } => {
                for s in cmd.iter_mut().chain(env.iter_mut()) {
                    wipe_string(s);
                }
            }
            _ => {}
        }
        drop(req);
        let write_result = self
            .stream
            .write_all(&frame)
            .and_then(|_| self.stream.flush());
        wipe(&mut frame);
        if let Err(e) = write_result {
            self.conversation.mark_transport_failed();
            return Err(GreetdError::Io(e));
        }
        let resp = match self.read_response() {
            Ok(r) => r,
            Err(e) => {
                self.conversation.mark_transport_failed();
                return Err(e);
            }
        };
        self.conversation.on_response(resp)
    }

    fn read_response(&mut self) -> Result<GreetdResponse> {
        let mut prefix = [0u8; 4];
        self.stream.read_exact(&mut prefix)?;
        let len = u32::from_ne_bytes(prefix) as usize;
        if len == 0 || len > MAX_PAYLOAD {
            return Err(GreetdError::Protocol(format!(
                "response payload length {len} outside 1..={MAX_PAYLOAD}"
            )));
        }
        let mut payload = vec![0u8; len];
        let read = self.stream.read_exact(&mut payload);
        let decoded = read
            .map_err(GreetdError::from)
            .and_then(|()| decode_response(&payload));
        wipe(&mut payload);
        decoded
    }

    pub fn create_session(&mut self, username: &str) -> Result<ConversationEvent> {
        self.conversation.begin(username)?;
        self.roundtrip(GreetdRequest::CreateSession {
            username: username.to_string(),
        })
    }

    pub fn post_answer(&mut self, answer: AuthAnswer) -> Result<ConversationEvent> {
        // On mismatch the answer (incl. any secret) is dropped
        // and wiped; state is unchanged so the user can retype.
        if let Err(e) = self.conversation.check_answer(&answer) {
            let mut answer = answer;
            if let AuthAnswer::Visible(s) = &mut answer {
                wipe_string(s);
            }
            return Err(e);
        }
        self.conversation.mark_answer_sent();
        self.roundtrip(GreetdRequest::PostAnswer(answer))
    }

    pub fn start_session(&mut self, cmd: &[String], env: &[String]) -> Result<ConversationEvent> {
        self.conversation.check_start(cmd, env)?;
        if !self.conversation.mark_starting() {
            return Err(GreetdError::Invalid(
                "start_session requires PAM success first".into(),
            ));
        }
        self.roundtrip(GreetdRequest::StartSession {
            cmd: cmd.to_vec(),
            env: env.to_vec(),
        })
    }

    /// Cancel the in-progress attempt. greetd answers
    /// cancel_session with success; a transport failure while
    /// cancelling still leaves us Cancelled locally (fail closed:
    /// nothing was authenticated by cancelling).
    pub fn cancel_session(&mut self) -> Result<ConversationEvent> {
        let was_active = matches!(
            self.conversation.state(),
            ConversationState::Authenticating { .. } | ConversationState::Authenticated
        );
        self.conversation.cancel()?;
        if !was_active {
            return Ok(ConversationEvent::Cancelled);
        }
        // Bypass on_response: state is already Cancelled, and the
        // only legal reply is success.
        let mut frame = encode_request(&GreetdRequest::CancelSession)?;
        let result = self
            .stream
            .write_all(&frame)
            .and_then(|_| self.stream.flush());
        wipe(&mut frame);
        // Any failure here leaves the cancel reply unconsumed:
        // the stream is desynced, so mark Failed (begin()
        // refuses reuse) rather than cleanly Cancelled.
        if let Err(e) = result {
            self.conversation.state = ConversationState::Failed;
            return Err(GreetdError::from(e));
        }
        match self.read_response() {
            Ok(GreetdResponse::Success) => Ok(ConversationEvent::Cancelled),
            Ok(_other) => {
                self.conversation.state = ConversationState::Failed;
                Err(GreetdError::Protocol(
                    "cancel_session was not answered with success".into(),
                ))
            }
            Err(e) => {
                self.conversation.state = ConversationState::Failed;
                Err(e)
            }
        }
    }
}

/// Effective uid from `/proc/self/status` text: exactly one
/// `Uid:` line, tab-separated canonical decimal
/// real/effective/saved/fs fields. Anything else is not kernel
/// output and proves nothing about ownership.
#[cfg(unix)]
fn parse_euid(status: &str) -> Option<u32> {
    let mut lines = status.lines().filter(|l| l.starts_with("Uid:"));
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let fields: Vec<&str> = line.strip_prefix("Uid:")?.split('\t').collect();
    // Kernel spelling: "Uid:\t<real>\t<effective>\t<saved>\t<fs>".
    if fields.len() != 5 || !fields[0].is_empty() {
        return None;
    }
    let canonical = |s: &str| -> Option<u32> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse().ok()
    };
    for field in &fields[1..] {
        canonical(field)?;
    }
    canonical(fields[2])
}

#[cfg(unix)]
impl GreetdClient<std::os::unix::net::UnixStream> {
    /// Connect to `$GREETD_SOCK`. The path must be absolute
    /// (greetd sets `/run/greetd-<pid>.sock`); a relative or
    /// missing value means we are not running as a greeter and
    /// must not guess a socket.
    pub fn connect_env() -> Result<Self> {
        let path = std::env::var_os("GREETD_SOCK").ok_or_else(|| {
            GreetdError::Invalid("GREETD_SOCK is not set: not running under greetd".into())
        })?;
        Self::connect_path(std::path::Path::new(&path))
    }

    pub fn connect_path(path: &std::path::Path) -> Result<Self> {
        // Exact spelling greetd sets (`/run/greetd-<pid>.sock`):
        // `components()` normalises `//` and `/./` away, so judge
        // the raw spelling, not the normalised one. A dirty
        // spelling is a planted/foreign value, not greetd's.
        let clean_spelling = path.to_str().is_some_and(|s| {
            s.len() > 1
                && s.starts_with('/')
                && !s.ends_with('/')
                && !s.contains("//")
                && !s.split('/').any(|part| part == "." || part == "..")
                && !s
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || crate::is_format_spoof(c))
        });
        if !clean_spelling {
            return Err(GreetdError::Invalid(
                "GREETD_SOCK path is not a clean absolute path".into(),
            ));
        }
        // The socket must be a real socket owned by root or by
        // this user and not world-writable: GREETD_SOCK comes
        // from the environment, and connecting the greeter (and
        // the user's password) to an attacker-planted socket is
        // exactly the failure this check exists to prevent.
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let md = std::fs::symlink_metadata(path).map_err(GreetdError::from)?;
            if !md.file_type().is_socket() || md.mode() & 0o002 != 0 {
                return Err(GreetdError::Invalid(
                    "GREETD_SOCK is not a non-world-writable socket".into(),
                ));
            }
            // On Linux the ownership check must not fail open:
            // an unreadable/unparseable /proc/self/status means
            // we cannot prove the socket is ours or root's, so
            // refuse rather than connect a password to it.
            #[cfg(target_os = "linux")]
            {
                let euid = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|s| parse_euid(&s))
                    .ok_or_else(|| {
                        GreetdError::Invalid(
                            "cannot determine effective uid for GREETD_SOCK ownership".into(),
                        )
                    })?;
                if md.uid() != 0 && md.uid() != euid {
                    return Err(GreetdError::Invalid(
                        "GREETD_SOCK socket is owned by another user".into(),
                    ));
                }
            }
        }
        let stream = std::os::unix::net::UnixStream::connect(path)?;
        // PAM can legitimately take a while (faillock delay,
        // smartcard, network auth); bound it generously rather
        // than hanging the greeter forever.
        let timeout = Some(std::time::Duration::from_secs(120));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        Ok(Self::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(json: &str) -> Vec<u8> {
        let mut f = (json.len() as u32).to_ne_bytes().to_vec();
        f.extend_from_slice(json.as_bytes());
        f
    }

    /// Scripted peer: preloaded responses, captured requests.
    struct Script {
        read: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read.read(buf)
        }
    }
    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn scripted(responses: &[&str]) -> GreetdClient<Script> {
        let mut bytes = Vec::new();
        for r in responses {
            bytes.extend(frame(r));
        }
        GreetdClient::new(Script {
            read: Cursor::new(bytes),
            written: Vec::new(),
        })
    }
    fn requests(client: &GreetdClient<Script>) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = &client.stream.written[..];
        while rest.len() >= 4 {
            let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
            out.push(String::from_utf8(rest[4..4 + len].to_vec()).unwrap());
            rest = &rest[4 + len..];
        }
        out
    }

    #[test]
    fn full_pam_conversation_info_secret_success_start() {
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"info","auth_message":"Welcome"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
            r#"{"type":"success"}"#,
            r#"{"type":"success"}"#,
        ]);
        assert_eq!(
            c.create_session("roshan").unwrap(),
            ConversationEvent::Prompt {
                kind: AuthMessageKind::Info,
                message: "Welcome".into()
            }
        );
        // Info prompts take no answer; a secret here is refused
        // before anything is sent.
        let mut secret = SecretAnswer::new();
        assert!(secret.push('x'));
        assert!(c.post_answer(AuthAnswer::Secret(secret)).is_err());
        assert_eq!(requests(&c).len(), 1, "mismatch sent nothing");

        assert!(matches!(
            c.post_answer(AuthAnswer::None).unwrap(),
            ConversationEvent::Prompt {
                kind: AuthMessageKind::Secret,
                ..
            }
        ));
        let mut secret = SecretAnswer::new();
        for ch in "hunter2\"\\".chars() {
            assert!(secret.push(ch));
        }
        assert_eq!(format!("{secret:?}"), "SecretAnswer(<redacted, 9 chars>)");
        assert_eq!(
            c.post_answer(AuthAnswer::Secret(secret)).unwrap(),
            ConversationEvent::Authenticated
        );
        // Start is only legal now, with a validated env.
        assert!(c
            .start_session(&["/usr/bin/crabby-shell".into()], &["BAD-KEY=x".into()])
            .is_err());
        assert_eq!(
            c.start_session(
                &["/usr/bin/crabby-shell".into()],
                &["XDG_SESSION_TYPE=wayland".into()]
            )
            .unwrap(),
            ConversationEvent::Started
        );
        let reqs = requests(&c);
        assert_eq!(reqs[0], r#"{"type":"create_session","username":"roshan"}"#);
        assert_eq!(reqs[1], r#"{"type":"post_auth_message_response"}"#);
        // Secret is JSON-escaped on the wire (and only there).
        assert_eq!(
            reqs[2],
            r#"{"type":"post_auth_message_response","response":"hunter2\"\\"}"#
        );
        assert_eq!(
            reqs[3],
            r#"{"type":"start_session","cmd":["/usr/bin/crabby-shell"],"env":["XDG_SESSION_TYPE=wayland"]}"#
        );
    }

    #[test]
    fn auth_error_then_retry_and_cancel() {
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
            r#"{"type":"error","error_type":"auth_error","description":"Authentication failure"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
            r#"{"type":"success"}"#, // cancel answer
        ]);
        c.create_session("roshan").unwrap();
        let mut secret = SecretAnswer::new();
        secret.push('x');
        assert_eq!(
            c.post_answer(AuthAnswer::Secret(secret)).unwrap(),
            ConversationEvent::AuthFailed {
                description: "Authentication failure".into()
            }
        );
        assert_eq!(c.state(), ConversationState::AuthFailed);
        // Cannot start or answer after failure; can retry.
        assert!(c.start_session(&["sh".into()], &[]).is_err());
        c.create_session("roshan").unwrap();
        assert_eq!(c.cancel_session().unwrap(), ConversationEvent::Cancelled);
        assert_eq!(c.state(), ConversationState::Cancelled);
        assert_eq!(requests(&c).last().unwrap(), r#"{"type":"cancel_session"}"#);
    }

    #[test]
    fn out_of_sequence_and_bad_input_fail_closed() {
        // Success with no session in progress is a protocol error.
        let mut conv = GreetdConversation::new();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        // Bad usernames never reach the wire.
        let mut c = scripted(&[]);
        for bad in ["", "a:b", "a/b", "a\nb"] {
            assert!(c.create_session(bad).is_err(), "{bad:?}");
        }
        assert!(requests(&c).is_empty());
        // Oversized / malformed responses.
        assert!(decode_response(b"not json").is_err());
        assert!(
            decode_response(br#"{"type":"auth_message","auth_message_type":"weird"}"#).is_err()
        );
        assert!(decode_response(br#"{"type":"success","type":"success"}"#).is_err());
        assert!(decode_response(br#"{"type":"success"} trailing"#).is_err());
        assert!(decode_response(br#"{"type":42}"#).is_err());
        // Unknown error_type is a general failure, not success.
        let mut c = scripted(&[r#"{"type":"error","error_type":"mystery","description":"?"}"#]);
        assert!(matches!(
            c.create_session("roshan").unwrap(),
            ConversationEvent::Failed { .. }
        ));
    }

    #[test]
    fn json_string_escapes_round_trip() {
        let resp = decode_response(
            "{\"type\":\"auth_message\",\"auth_message_type\":\"visible\",\"auth_message\":\"caf\\u00e9 \\ud83e\\udd80 \\\"hi\\\"\"}"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resp,
            GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Visible,
                message: "café 🦀 \"hi\"".into()
            }
        );
        assert!(decode_response(br#"{"type":"success","x":"\ud800"}"#).is_err());
    }

    #[test]
    fn secret_answer_editing_and_wipe() {
        let mut s = SecretAnswer::new();
        for ch in "päss🦀".chars() {
            assert!(s.push(ch));
        }
        assert_eq!(s.char_len(), 5);
        assert!(s.backspace()); // removes the crab scalar
        assert_eq!(s.char_len(), 4);
        assert!(!s.push('\n'), "control chars refused");
        s.clear();
        assert!(s.is_empty());
        assert!(!s.backspace());
    }

    #[cfg(unix)]
    #[test]
    fn hostile_peer_and_forged_transitions_fail_closed() {
        // mark_starting cannot forge post-auth state.
        let mut conv = GreetdConversation::new();
        assert!(!conv.mark_starting());
        assert_eq!(conv.state(), ConversationState::Idle);
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        // Undefined fields, missing message, escape/bidi text,
        // and non-identifier error types are protocol errors.
        for bad in [
            r#"{"type":"success","auth_message":"x"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret"}"#,
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"\\u001b[2JPassword:\"}",
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"\\u202ePassword:\"}",
            r#"{"type":"error","error_type":"auth error!","description":"x"}"#,
            r#"{"type":"error","error_type":"auth_error"}"#,
        ] {
            assert!(decode_response(bad.as_bytes()).is_err(), "{bad}");
        }
        // Prompt cap: a peer prompting forever is cut off.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        for _ in 0..MAX_PROMPTS {
            conv.on_response(GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Info,
                message: "hi".into(),
            })
            .unwrap();
            conv.mark_answer_sent();
        }
        assert!(conv
            .on_response(GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Info,
                message: "hi".into(),
            })
            .is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        // Second prompt without an answer is out of sequence.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Secret,
            message: "Password:".into(),
        })
        .unwrap();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        // Loader env, duplicate env, relative command, and
        // secret-bearing env values never reach the wire or errors.
        for (cmd, env) in [
            (vec!["relative".to_string()], vec![]),
            (
                vec!["/bin/sh".to_string()],
                vec!["LD_PRELOAD=/tmp/x.so".to_string()],
            ),
            (
                vec!["/bin/sh".to_string()],
                vec!["A=1".to_string(), "A=2".to_string()],
            ),
            (vec!["/bin/sh".to_string()], vec!["TOKEN".to_string()]),
        ] {
            let err = validate_start(&cmd, &env).unwrap_err().to_string();
            assert!(
                !err.contains("TOKEN") && !err.contains("LD_PRELOAD"),
                "{err}"
            );
        }
        assert!(validate_username("-root").is_err());
        assert!(validate_username("a b").is_err());
        assert!(validate_username("user\u{202e}").is_err());
        // Truncation/mutation fuzz: decoder never panics.
        let good =
            br#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#;
        for cut in 0..good.len() {
            let _ = decode_response(&good[..cut]);
        }
        for i in 0..good.len() {
            for byte in [0u8, b'"', b'\\', 0xff] {
                let mut mutated = good.to_vec();
                mutated[i] = byte;
                let _ = decode_response(&mutated);
            }
        }
    }

    #[test]
    fn desynced_conversation_cannot_restart_or_answer() {
        // Protocol failure desyncs the stream: begin() must
        // refuse reuse (a stale queued success could otherwise
        // authenticate the next username without PAM).
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Secret,
            message: "Password:".into(),
        })
        .unwrap();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        assert!(conv.begin("user").is_err(), "Failed must not restart");

        // An invalid visible answer is refused by check_answer
        // with the prompt still outstanding, not consumed.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Visible,
            message: "Username:".into(),
        })
        .unwrap();
        for bad in ["x".repeat(MAX_ANSWER + 1), "a\u{202e}b".to_string()] {
            assert!(conv.check_answer(&AuthAnswer::Visible(bad)).is_err());
            assert_eq!(
                conv.state(),
                ConversationState::Authenticating {
                    pending: Some(AuthMessageKind::Visible)
                }
            );
        }
        assert!(conv
            .check_answer(&AuthAnswer::Visible("roshan".into()))
            .is_ok());

        // Individually-legal cmd/env entries whose total frame
        // exceeds the payload cap are refused up front.
        let cmd: Vec<String> = std::iter::once("/bin/sh".to_string())
            .chain((0..63).map(|_| "a".repeat(4096)))
            .collect();
        assert!(validate_start(&cmd, &[]).is_err());

        // Duplicate-field errors do not echo peer-controlled keys.
        let key = "k".repeat(10_000);
        let payload = format!("{{\"{key}\":\"1\",\"{key}\":\"2\"}}");
        let err = decode_response(payload.as_bytes()).unwrap_err().to_string();
        assert!(err.len() < 200 && !err.contains(&key), "{err}");

        // Backspace wipes the popped bytes from spare capacity.
        let mut secret = SecretAnswer::new();
        for ch in "hunter2".chars() {
            assert!(secret.push(ch));
        }
        assert!(secret.backspace());
        assert!(secret
            .bytes
            .spare_capacity_mut()
            .iter()
            .all(|slot| unsafe { *slot.as_ptr() } == 0));
    }

    #[cfg(unix)]
    #[test]
    fn cancel_transport_failure_marks_failed_not_cancelled() {
        // Peer answers the prompt, then the stream ends: the
        // cancel reply is never consumed, so the conversation
        // is desynced (Failed), not cleanly Cancelled.
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
        ]);
        c.create_session("roshan").unwrap();
        assert!(c.cancel_session().is_err());
        assert_eq!(c.state(), ConversationState::Failed);
        assert!(c.create_session("roshan").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socketpair_round_trip() {
        use std::os::unix::net::UnixStream;
        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut prefix = [0u8; 4];
            server.read_exact(&mut prefix).unwrap();
            let len = u32::from_ne_bytes(prefix) as usize;
            let mut payload = vec![0u8; len];
            server.read_exact(&mut payload).unwrap();
            assert_eq!(
                String::from_utf8(payload).unwrap(),
                r#"{"type":"create_session","username":"roshan"}"#
            );
            server.write_all(&frame(r#"{"type":"success"}"#)).unwrap();
        });
        let mut c = GreetdClient::new(client);
        assert_eq!(
            c.create_session("roshan").unwrap(),
            ConversationEvent::Authenticated
        );
        peer.join().unwrap();
    }

    #[test]
    fn proof5_start_session_rejects_parent_cmd_and_identity_env() {
        let mut conv = GreetdConversation::new();
        conv.begin("roshan").unwrap();
        conv.on_response(GreetdResponse::Success).unwrap();
        assert!(conv
            .check_start(&["/usr/bin/../bin/sh".into()], &[])
            .is_err());
        for env in [
            "PATH=/tmp/evil",
            "HOME=/tmp/evil",
            "USER=root",
            "SHELL=/tmp/sh",
            "GREETD_SOCK=/tmp/x",
        ] {
            assert!(
                conv.check_start(&["/usr/bin/crabby-shell".into()], &[env.into()])
                    .is_err(),
                "identity/loader env {env} refused"
            );
        }
        assert!(conv
            .check_start(
                &["/usr/bin/crabby-shell".into()],
                &["LANG=en_US.UTF-8".into(), "XDG_SESSION_TYPE=wayland".into()]
            )
            .is_ok());
    }
}

#[cfg(test)]
mod proof119_tests {
    use super::*;

    #[test]
    fn proof119_session_env_loader_and_redirect_vars_refused() {
        let cmd = vec!["/usr/bin/crabby-shell".to_string()];
        for env in [
            "PYTHONPATH=/tmp/evil",
            "PYTHONSTARTUP=/tmp/evil.py",
            "PYTHONHOME=/tmp/evil",
            "NODE_OPTIONS=--require=/tmp/evil.js",
            "NODE_PATH=/tmp/evil",
            "RUBYLIB=/tmp/evil",
            "RUBYOPT=-r/tmp/evil",
            "PERL5LIB=/tmp/evil",
            "PERL5OPT=-Mevil",
            "LUA_PATH=/tmp/?.lua",
            "LUA_CPATH=/tmp/?.so",
            "JAVA_TOOL_OPTIONS=-javaagent:/tmp/evil.jar",
            "_JAVA_OPTIONS=-javaagent:/tmp/evil.jar",
            "JDK_JAVA_OPTIONS=-javaagent:/tmp/evil.jar",
            "GIT_SSH_COMMAND=/tmp/evil",
            "GIT_ASKPASS=/tmp/evil",
            "SSH_ASKPASS=/tmp/evil",
            "SUDO_ASKPASS=/tmp/evil",
            "GIT_CONFIG_COUNT=1",
            "GIT_CONFIG_KEY_0=core.sshCommand",
            "XDG_CONFIG_HOME=/tmp/evil",
            "XDG_DATA_HOME=/tmp/evil",
            "XDG_CACHE_HOME=/tmp/evil",
            "XDG_STATE_HOME=/tmp/evil",
            "XDG_CONFIG_DIRS=/tmp/evil",
            "XDG_DATA_DIRS=/tmp/evil",
            "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/evil",
            "AT_SPI_BUS_ADDRESS=unix:path=/tmp/evil",
            "WAYLAND_SOCKET=3",
            "GLIBC_TUNABLES=glibc.malloc.check=1",
            "GCONV_PATH=/tmp/evil",
            "LOCPATH=/tmp/evil",
            "NLSPATH=/tmp/evil/%N",
            "MALLOC_TRACE=/tmp/evil",
        ] {
            assert!(
                validate_start(&cmd, &[env.to_string()]).is_err(),
                "env {env} refused"
            );
        }
        // Benign session env stays allowed (pins).
        for env in [
            "LANG=en_US.UTF-8",
            "XDG_SESSION_TYPE=wayland",
            "TERM=xterm-256color",
        ] {
            assert!(
                validate_start(&cmd, &[env.to_string()]).is_ok(),
                "env {env} allowed"
            );
        }
    }
}

#[cfg(test)]
mod proof157_tests {
    use super::*;

    #[test]
    fn proof157_peer_text_and_error_type_are_writer_shaped() {
        // U+1680 OGHAM SPACE MARK is in the canonical format/
        // space-spoof set other crates refuse; a PAM prompt
        // padded with it paints a blank-looking prompt.
        for payload in [
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"Password:\\u1680\"}",
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"\"}",
            "{\"type\":\"auth_message\",\"auth_message_type\":\"info\",\"auth_message\":\"  \\n\\t\"}",
            "{\"type\":\"error\",\"error_type\":\"\",\"description\":\"nope\"}",
            "{\"type\":\"error\",\"error_type\":\"Auth_Error\",\"description\":\"nope\"}",
            "{\"type\":\"error\",\"error_type\":\"9lives\",\"description\":\"nope\"}",
            "{\"type\":\"error\",\"error_type\":\"auth_error\",\"description\":\"\"}",
        ] {
            assert!(
                decode_response(payload.as_bytes()).is_err(),
                "{payload:?} must refuse"
            );
        }
        // Pins: ordinary prompt and snake_case unknown kind pass.
        assert!(decode_response(
            b"{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"Password: \"}"
        )
        .is_ok());
        assert!(decode_response(
            b"{\"type\":\"error\",\"error_type\":\"future_kind2\",\"description\":\"nope\"}"
        )
        .is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn proof157_greetd_socket_path_spelling_is_clean() {
        for dirty in [
            "//run/greetd.sock",
            "/run//greetd.sock",
            "/run/./greetd.sock",
            "/run/greetd.sock/",
            "/run/.",
            "/.",
        ] {
            match GreetdClient::connect_path(std::path::Path::new(dirty)) {
                Err(GreetdError::Invalid(_)) => {}
                Err(e) => panic!("{dirty:?} must be Invalid, got {e}"),
                Ok(_) => panic!("{dirty:?} must refuse"),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod proof157_euid_tests {
    use super::parse_euid;

    #[test]
    fn proof157_euid_is_exact_kernel_spelling() {
        assert_eq!(
            parse_euid("Name:\tx\nUid:\t1000\t1001\t1001\t1001\n"),
            Some(1001)
        );
        for bad in [
            "Uid: 1000 1001 1001 1001\n",
            "Uid:\t01000\t1001\t1001\t1001\n",
            "Uid:\t1000\t1001\n",
            "Uid:\t1000\t1001\t1001\t1001\t1001\n",
            "Uid:\t1000\t1001\t1001\t1001\nUid:\t0\t0\t0\t0\n",
            "Uid:\t1000\t+1001\t1001\t1001\n",
            "NoUid:\t1000\t1001\t1001\t1001\n",
        ] {
            assert_eq!(parse_euid(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof173_tests {
    use super::validate_username;
    #[test]
    fn proof173_dot_only_usernames_refused() {
        for bad in [".", "..", "..."] {
            assert!(validate_username(bad).is_err(), "{bad:?} is not a user");
        }
        for good in ["roshan", "first.last", "user@domain"] {
            assert!(validate_username(good).is_ok(), "{good:?}");
        }
    }
}
