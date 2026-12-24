//! WebSocket protocol model (RFC 6455 client side, WHATWG
//! constructor/close rules): URL + subprotocol validation, the
//! opening handshake (request build, `Sec-WebSocket-Accept`
//! verification, response validation), the frame codec
//! (masking, minimal length encoding, control-frame rules), a
//! streaming frame decoder, message reassembly with UTF-8 and
//! close-frame validation, and the connection state machine
//! (send/close/`bufferedAmount`, automatic pong and close echo,
//! protocol-failure close codes).
//!
//! Honest scope: this is the protocol layer only. There is no
//! JS `WebSocket` constructor and no live socket wiring yet --
//! the interpreter is synchronous/drain-based, so event
//! delivery (`open`/`message`/`error`/`close`) needs the same
//! checkpoint integration service-worker messages use, plus a
//! non-blocking transport beside the synchronous fetch path.
//! No extensions are offered, so `permessage-deflate` is not
//! negotiated and a server selecting any extension fails the
//! handshake rather than being silently mishandled. Handshake
//! redirects are not followed (non-101 is a failure with the
//! status reported). Caps below are labeled subset limits, not
//! spec behaviour: past a cap the connection fails with 1009
//! (message too big) instead of buffering without bound.
//!
//! Randomness for the handshake key and masking keys comes
//! from the OS source via `foundation::tls::fill_random`
//! (/dev/urandom, BCryptGenRandom on Windows), as RFC 6455
//! requires an unpredictable masking key; if no OS source is
//! available the operation errors instead of falling back to a
//! predictable key. SHA-1 for the accept value is the audited
//! RustCrypto implementation in `foundation::crypto` (the
//! accept computation is a protocol constant, not a security
//! hash).

use crate::url::{is_local_host, parse_absolute, ParsedUrl};
use crate::webapi::base64_encode;

/// Largest reassembled message (and single frame payload) we
/// accept. Browsers vary; 16 MiB is the labeled cap here.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Bound on the handshake response head we will parse.
pub const MAX_HANDSHAKE_HEAD_BYTES: usize = 64 * 1024;
/// Bound on offered subprotocols (WHATWG sets no cap; this is
/// a hostile-page limit, labeled as such).
pub const MAX_SUBPROTOCOLS: usize = 64;
/// Longest single subprotocol token accepted.
pub const MAX_SUBPROTOCOL_CHARS: usize = 128;
/// RFC 6455: a close reason must fit a control frame, so at
/// most 123 bytes of UTF-8 after the 2-byte code.
pub const MAX_CLOSE_REASON_BYTES: usize = 123;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsError {
    /// Constructor URL rules (WHATWG): wrong scheme, fragment,
    /// credentials, unparseable.
    InvalidUrl(String),
    /// Subprotocol is not an RFC 7230 token, or is duplicated.
    InvalidSubprotocol(String),
    /// Mixed content: secure page, insecure `ws://` target.
    MixedContent(String),
    /// Opening handshake failed (bad status, missing/wrong
    /// headers, unoffered subprotocol, extension selected).
    Handshake(String),
    /// Framing/message rule broken by the peer; fail the
    /// connection with close code 1002.
    Protocol(String),
    /// Text message or close reason is not valid UTF-8; fail
    /// with close code 1007.
    InvalidPayload(String),
    /// Declared/accumulated size past the cap; fail with 1009.
    TooBig(String),
    /// Operation not valid in the current ready state
    /// (WHATWG `InvalidStateError`).
    InvalidState(String),
    /// `close(code, reason)` argument rules (WHATWG).
    InvalidClose(String),
    /// No OS randomness source for key/masking material.
    NoRandomness,
}

impl WsError {
    /// Close code to send when failing the connection for this
    /// error, where one applies.
    pub fn fail_close_code(&self) -> Option<u16> {
        match self {
            WsError::Protocol(_) => Some(1002),
            WsError::InvalidPayload(_) => Some(1007),
            WsError::TooBig(_) => Some(1009),
            _ => None,
        }
    }
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::InvalidUrl(m)
            | WsError::InvalidSubprotocol(m)
            | WsError::MixedContent(m)
            | WsError::Handshake(m)
            | WsError::Protocol(m)
            | WsError::InvalidPayload(m)
            | WsError::TooBig(m)
            | WsError::InvalidState(m)
            | WsError::InvalidClose(m) => write!(f, "{m}"),
            WsError::NoRandomness => {
                write!(f, "no OS randomness source for WebSocket keys")
            }
        }
    }
}

impl std::error::Error for WsError {}

type Result<T> = std::result::Result<T, WsError>;

// ---------------------------------------------------------------- URL rules

/// WHATWG WebSocket constructor URL rules over the shared URL
/// parser: `http` becomes `ws` and `https` becomes `wss`, any
/// other non-ws(s) scheme is refused, a fragment (even empty)
/// is refused, and credentials in the authority are refused
/// rather than silently dropped (the shared parser strips
/// userinfo for history; a handshake must not pretend they
/// were sent). `document_url`, when given, applies mixed
/// content: an https page may not open `ws://` except to a
/// local host (potentially trustworthy loopback).
pub fn validate_url(raw: &str, document_url: Option<&str>) -> Result<ParsedUrl> {
    let trimmed = raw.trim();
    if trimmed.contains('#') {
        return Err(WsError::InvalidUrl(format!(
            "WebSocket URL must not contain a fragment: {raw}"
        )));
    }
    let mut parsed = parse_absolute(trimmed)
        .ok_or_else(|| WsError::InvalidUrl(format!("invalid WebSocket URL: {raw}")))?;
    // Credentials check on the raw authority: parse_absolute
    // strips userinfo, so look before it can hide them.
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(WsError::InvalidUrl(
                "WebSocket URL must not contain credentials".into(),
            ));
        }
    }
    match parsed.scheme.as_str() {
        "ws" | "wss" => {}
        "http" => parsed.scheme = "ws".into(),
        "https" => parsed.scheme = "wss".into(),
        other => {
            return Err(WsError::InvalidUrl(format!(
                "WebSocket URL scheme must be ws/wss (or http/https), not {other}"
            )))
        }
    }
    if parsed.host.is_empty() {
        return Err(WsError::InvalidUrl("WebSocket URL has no host".into()));
    }
    // parse_absolute stripped the http/https default port,
    // which is also the ws/wss default, so `port` is already
    // the non-default port only.
    if parsed.scheme == "ws" {
        if let Some(doc) = document_url {
            if let Some(doc_url) = parse_absolute(doc) {
                if doc_url.scheme == "https" && !is_local_host(&parsed.host) {
                    return Err(WsError::MixedContent(format!(
                        "mixed content blocked: https page may not open ws://{}",
                        parsed.host
                    )));
                }
            }
        }
    }
    Ok(parsed)
}

/// RFC 7230 `token`, which is what a subprotocol name must be.
pub fn is_valid_subprotocol(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_SUBPROTOCOL_CHARS
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// WHATWG: every offered subprotocol must be a valid token
/// and none may repeat (a repeat is a SyntaxError, not a
/// dedupe).
pub fn validate_subprotocols(protocols: &[String]) -> Result<()> {
    if protocols.len() > MAX_SUBPROTOCOLS {
        return Err(WsError::InvalidSubprotocol(format!(
            "too many subprotocols ({} > {MAX_SUBPROTOCOLS})",
            protocols.len()
        )));
    }
    for (i, p) in protocols.iter().enumerate() {
        if !is_valid_subprotocol(p) {
            return Err(WsError::InvalidSubprotocol(format!(
                "invalid subprotocol name: {p:?}"
            )));
        }
        if protocols[..i].contains(p) {
            return Err(WsError::InvalidSubprotocol(format!(
                "duplicate subprotocol: {p}"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- handshake

/// `Sec-WebSocket-Accept` for a client key (RFC 6455 section
/// 1.3): base64(SHA-1(key + GUID)).
pub fn accept_key(client_key: &str) -> String {
    let mut material = Vec::with_capacity(client_key.len() + WS_GUID.len());
    material.extend_from_slice(client_key.as_bytes());
    material.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&foundation::crypto::sha1(&material))
}

/// A fresh client handshake key: base64 of 16 OS-random bytes.
pub fn generate_key() -> Result<String> {
    let mut raw = [0u8; 16];
    foundation::tls::fill_random(&mut raw).map_err(|_| WsError::NoRandomness)?;
    Ok(base64_encode(&raw))
}

fn random_mask() -> Result<[u8; 4]> {
    let mut mask = [0u8; 4];
    foundation::tls::fill_random(&mut mask).map_err(|_| WsError::NoRandomness)?;
    Ok(mask)
}

/// The client opening handshake: validated URL + subprotocols
/// + key, ready to render the request head and to verify the
/// server's 101 response against what was offered.
#[derive(Clone, Debug)]
pub struct ClientHandshake {
    pub url: ParsedUrl,
    pub subprotocols: Vec<String>,
    pub key: String,
}

impl ClientHandshake {
    pub fn new(raw_url: &str, subprotocols: &[String], document_url: Option<&str>) -> Result<Self> {
        let url = validate_url(raw_url, document_url)?;
        validate_subprotocols(subprotocols)?;
        Ok(Self {
            url,
            subprotocols: subprotocols.to_vec(),
            key: generate_key()?,
        })
    }

    /// Deterministic-key constructor for tests and for a
    /// caller that supplies its own key material.
    pub fn with_key(
        raw_url: &str,
        subprotocols: &[String],
        document_url: Option<&str>,
        key: String,
    ) -> Result<Self> {
        let url = validate_url(raw_url, document_url)?;
        validate_subprotocols(subprotocols)?;
        Ok(Self {
            url,
            subprotocols: subprotocols.to_vec(),
            key,
        })
    }

    pub fn is_secure(&self) -> bool {
        self.url.scheme == "wss"
    }

    /// Port to connect to (explicit or scheme default).
    pub fn connect_port(&self) -> u16 {
        self.url
            .port
            .unwrap_or(if self.is_secure() { 443 } else { 80 })
    }

    /// The HTTP request head (request line + headers + blank
    /// line). `origin` is the serialized page origin sent as
    /// `Origin:` (browsers always send it); `cookie` is the
    /// already-computed `Cookie:` value from the jar, if any.
    /// No extensions are offered.
    pub fn request_head(&self, origin: Option<&str>, cookie: Option<&str>) -> Vec<u8> {
        let mut target = if self.url.path.is_empty() {
            "/".to_string()
        } else {
            self.url.path.clone()
        };
        if let Some(q) = &self.url.query {
            target.push('?');
            target.push_str(q);
        }
        let host = if self.url.host.contains(':') {
            format!("[{}]", self.url.host)
        } else {
            self.url.host.clone()
        };
        let host = match self.url.port {
            Some(p) => format!("{host}:{p}"),
            None => host,
        };
        let mut head = format!(
            "GET {target} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n",
            self.key
        );
        if let Some(origin) = origin {
            head.push_str(&format!("Origin: {origin}\r\n"));
        }
        if !self.subprotocols.is_empty() {
            head.push_str(&format!(
                "Sec-WebSocket-Protocol: {}\r\n",
                self.subprotocols.join(", ")
            ));
        }
        if let Some(cookie) = cookie {
            if !cookie.is_empty() {
                head.push_str(&format!("Cookie: {cookie}\r\n"));
            }
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    /// Verify the server response head (everything up to and
    /// including the blank line; `consumed` in the outcome
    /// says how many bytes of `bytes` the head occupied, so a
    /// caller reading a stream can keep any frame bytes that
    /// arrived in the same read). Fails on any non-101 status
    /// (redirects are not followed), a missing/wrong accept
    /// value, missing upgrade tokens, a subprotocol that was
    /// not offered, or any selected extension (none offered).
    pub fn validate_response(&self, bytes: &[u8]) -> Result<HandshakeOutcome> {
        let head_end = find_head_end(bytes).ok_or_else(|| {
            if bytes.len() > MAX_HANDSHAKE_HEAD_BYTES {
                WsError::Handshake("handshake response head too large".into())
            } else {
                WsError::Handshake("incomplete handshake response head".into())
            }
        })?;
        if head_end > MAX_HANDSHAKE_HEAD_BYTES {
            return Err(WsError::Handshake(
                "handshake response head too large".into(),
            ));
        }
        let text = std::str::from_utf8(&bytes[..head_end])
            .map_err(|_| WsError::Handshake("handshake response is not UTF-8/ASCII".into()))?;
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = parse_status_line(status_line)?;
        if status != 101 {
            return Err(WsError::Handshake(format!(
                "WebSocket handshake failed: server returned HTTP {status} \
                 (redirects are not followed)"
            )));
        }
        let mut upgrade_ok = false;
        let mut connection_ok = false;
        let mut accept: Option<String> = None;
        let mut protocol: Option<String> = None;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                return Err(WsError::Handshake(
                    "obsolete folded header line in handshake response".into(),
                ));
            }
            let (name, value) = line.split_once(':').ok_or_else(|| {
                WsError::Handshake(format!("malformed handshake header line: {line:?}"))
            })?;
            let name = name.trim_end();
            if !is_valid_subprotocol(name) {
                return Err(WsError::Handshake(format!(
                    "malformed handshake header name: {name:?}"
                )));
            }
            let value = value.trim_matches([' ', '\t']);
            if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(WsError::Handshake(
                    "control character in handshake header value".into(),
                ));
            }
            match name.to_ascii_lowercase().as_str() {
                "upgrade" => {
                    if header_has_token(value, "websocket") {
                        upgrade_ok = true;
                    }
                }
                "connection" => {
                    if header_has_token(value, "upgrade") {
                        connection_ok = true;
                    }
                }
                "sec-websocket-accept" => {
                    if accept.is_some() {
                        return Err(WsError::Handshake(
                            "duplicate Sec-WebSocket-Accept header".into(),
                        ));
                    }
                    accept = Some(value.to_string());
                }
                "sec-websocket-protocol" => {
                    if protocol.is_some() {
                        return Err(WsError::Handshake(
                            "duplicate Sec-WebSocket-Protocol header".into(),
                        ));
                    }
                    protocol = Some(value.to_string());
                }
                "sec-websocket-extensions" => {
                    return Err(WsError::Handshake(format!(
                        "server selected a WebSocket extension ({value}) \
                         but none was offered"
                    )));
                }
                _ => {}
            }
        }
        if !upgrade_ok {
            return Err(WsError::Handshake(
                "handshake response lacks `Upgrade: websocket`".into(),
            ));
        }
        if !connection_ok {
            return Err(WsError::Handshake(
                "handshake response lacks `Connection: Upgrade`".into(),
            ));
        }
        match accept {
            Some(value) if value == accept_key(&self.key) => {}
            Some(_) => {
                return Err(WsError::Handshake(
                    "Sec-WebSocket-Accept does not match the client key".into(),
                ))
            }
            None => {
                return Err(WsError::Handshake(
                    "handshake response lacks Sec-WebSocket-Accept".into(),
                ))
            }
        }
        if let Some(selected) = &protocol {
            if !self.subprotocols.contains(selected) {
                return Err(WsError::Handshake(format!(
                    "server selected unoffered subprotocol: {selected}"
                )));
            }
        }
        Ok(HandshakeOutcome {
            protocol,
            consumed: head_end,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeOutcome {
    /// The subprotocol the server selected, if any (always
    /// one of the offered ones).
    pub protocol: Option<String>,
    /// Bytes of the input the response head occupied.
    pub consumed: usize,
}

fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn parse_status_line(line: &str) -> Result<u16> {
    // HTTP/1.1 101 Switching Protocols (1.0 is not acceptable
    // for an upgrade; RFC 6455 requires HTTP/1.1 or higher).
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    let ok_version = matches!(version, "HTTP/1.1" | "HTTP/2" | "HTTP/2.0")
        || (version.starts_with("HTTP/1.")
            && version[7..].parse::<u32>().is_ok_and(|minor| minor >= 1));
    if !ok_version {
        return Err(WsError::Handshake(format!(
            "handshake response is not HTTP/1.1+: {line:?}"
        )));
    }
    code.parse::<u16>()
        .ok()
        .filter(|c| (100..=599).contains(c))
        .ok_or_else(|| WsError::Handshake(format!("bad handshake status line: {line:?}")))
}

fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

// ---------------------------------------------------------------- frames

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Opcode::Continuation,
            1 => Opcode::Text,
            2 => Opcode::Binary,
            8 => Opcode::Close,
            9 => Opcode::Ping,
            10 => Opcode::Pong,
            _ => return None,
        })
    }
    pub fn as_u8(self) -> u8 {
        match self {
            Opcode::Continuation => 0,
            Opcode::Text => 1,
            Opcode::Binary => 2,
            Opcode::Close => 8,
            Opcode::Ping => 9,
            Opcode::Pong => 10,
        }
    }
    pub fn is_control(self) -> bool {
        matches!(self, Opcode::Close | Opcode::Ping | Opcode::Pong)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: Opcode,
    pub payload: Vec<u8>,
}

/// Which side of the connection a frame comes from / goes to;
/// masking rules are role-dependent (clients must mask,
/// servers must not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Encode one frame. `mask_key` must be `Some` for client
/// frames and `None` for server frames; control frames must
/// be final and at most 125 bytes. Length is always encoded
/// in the minimal form.
pub fn encode_frame(
    role: Role,
    fin: bool,
    opcode: Opcode,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<Vec<u8>> {
    match (role, mask_key) {
        (Role::Client, None) => {
            return Err(WsError::Protocol("client frames must be masked".into()))
        }
        (Role::Server, Some(_)) => {
            return Err(WsError::Protocol("server frames must not be masked".into()))
        }
        _ => {}
    }
    if opcode.is_control() {
        if !fin {
            return Err(WsError::Protocol(
                "control frames must not be fragmented".into(),
            ));
        }
        if payload.len() > 125 {
            return Err(WsError::Protocol(
                "control frame payload exceeds 125 bytes".into(),
            ));
        }
    }
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(WsError::TooBig(format!(
            "frame payload {} exceeds cap {MAX_MESSAGE_BYTES}",
            payload.len()
        )));
    }
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0 };
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(if fin { 0x80 } else { 0 } | opcode.as_u8());
    match payload.len() {
        len @ 0..=125 => out.push(mask_bit | len as u8),
        len @ 126..=0xffff => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    } else {
        out.extend_from_slice(payload);
    }
    Ok(out)
}

/// Streaming frame decoder for bytes arriving from `peer`.
/// Feed arbitrary chunks (down to one byte at a time); each
/// call returns the frames completed by that chunk. Header
/// violations fail as soon as the header is complete -- in
/// particular an over-cap declared length fails before its
/// payload is buffered. After an error the decoder is dead
/// and every later feed returns the same class of error.
pub struct FrameDecoder {
    peer: Role,
    buffer: Vec<u8>,
    failed: Option<WsError>,
}

impl FrameDecoder {
    pub fn new(peer: Role) -> Self {
        Self {
            peer,
            buffer: Vec::new(),
            failed: None,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Frame>> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        // Bound buffered bytes: a peer that never completes a
        // frame cannot grow this without limit. One maximal
        // frame plus header slack is the ceiling.
        if self.buffer.len() + chunk.len() > MAX_MESSAGE_BYTES + 14 {
            let err = WsError::TooBig("frame exceeds size cap".into());
            self.failed = Some(err.clone());
            return Err(err);
        }
        self.buffer.extend_from_slice(chunk);
        let mut frames = Vec::new();
        loop {
            match self.try_parse_one() {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => break,
                Err(err) => {
                    self.failed = Some(err.clone());
                    return Err(err);
                }
            }
        }
        Ok(frames)
    }

    fn try_parse_one(&mut self) -> Result<Option<Frame>> {
        let buf = &self.buffer;
        if buf.len() < 2 {
            return Ok(None);
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let fin = b0 & 0x80 != 0;
        if b0 & 0x70 != 0 {
            return Err(WsError::Protocol(
                "RSV bits set but no extension was negotiated".into(),
            ));
        }
        let opcode = Opcode::from_u8(b0 & 0x0f)
            .ok_or_else(|| WsError::Protocol(format!("reserved opcode {:#x}", b0 & 0x0f)))?;
        let masked = b1 & 0x80 != 0;
        match self.peer {
            Role::Client if !masked => {
                return Err(WsError::Protocol("unmasked client frame".into()))
            }
            Role::Server if masked => return Err(WsError::Protocol("masked server frame".into())),
            _ => {}
        }
        let len7 = b1 & 0x7f;
        let (payload_len, header_len) = match len7 {
            126 => {
                if buf.len() < 4 {
                    return Ok(None);
                }
                let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                if len < 126 {
                    return Err(WsError::Protocol(
                        "non-minimal length encoding (126 form for <126)".into(),
                    ));
                }
                (len, 4)
            }
            127 => {
                if buf.len() < 10 {
                    return Ok(None);
                }
                let raw = u64::from_be_bytes(buf[2..10].try_into().unwrap());
                if raw & (1u64 << 63) != 0 {
                    return Err(WsError::Protocol(
                        "64-bit length has the high bit set".into(),
                    ));
                }
                if raw <= 0xffff {
                    return Err(WsError::Protocol(
                        "non-minimal length encoding (127 form for <=65535)".into(),
                    ));
                }
                if raw > MAX_MESSAGE_BYTES as u64 {
                    return Err(WsError::TooBig(format!(
                        "declared frame payload {raw} exceeds cap {MAX_MESSAGE_BYTES}"
                    )));
                }
                (raw as usize, 10)
            }
            len => (len as usize, 2),
        };
        if opcode.is_control() {
            if !fin {
                return Err(WsError::Protocol("fragmented control frame".into()));
            }
            if payload_len > 125 {
                return Err(WsError::Protocol(
                    "control frame payload exceeds 125 bytes".into(),
                ));
            }
        }
        if payload_len > MAX_MESSAGE_BYTES {
            return Err(WsError::TooBig(format!(
                "declared frame payload {payload_len} exceeds cap {MAX_MESSAGE_BYTES}"
            )));
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = header_len + mask_len + payload_len;
        if buf.len() < total {
            return Ok(None);
        }
        let payload_start = header_len + mask_len;
        let mut payload = buf[payload_start..total].to_vec();
        if masked {
            let mask: [u8; 4] = buf[header_len..header_len + 4].try_into().unwrap();
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
        }
        self.buffer.drain(..total);
        Ok(Some(Frame {
            fin,
            opcode,
            payload,
        }))
    }
}

// ---------------------------------------------------------------- close rules

/// Codes that may appear in a close frame on the wire
/// (RFC 6455 section 7.4): 1000-1014 except the reserved
/// 1004/1005/1006, plus 3000-4999. 1015 and everything else
/// must never be sent.
pub fn is_valid_wire_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// WHATWG `close(code, reason)`: the code, when given, must
/// be 1000 or in 3000-4999; the reason must encode to at
/// most 123 UTF-8 bytes.
pub fn validate_close_args(code: Option<u16>, reason: &str) -> Result<()> {
    if let Some(code) = code {
        if code != 1000 && !(3000..=4999).contains(&code) {
            return Err(WsError::InvalidClose(format!(
                "close code must be 1000 or 3000-4999, not {code}"
            )));
        }
    }
    if reason.len() > MAX_CLOSE_REASON_BYTES {
        return Err(WsError::InvalidClose(format!(
            "close reason is {} UTF-8 bytes, over the {MAX_CLOSE_REASON_BYTES}-byte limit",
            reason.len()
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseInfo {
    /// `None` when the close frame carried no status code
    /// (reported to JS as 1005).
    pub code: Option<u16>,
    pub reason: String,
}

impl CloseInfo {
    /// Code as a JS `CloseEvent` would report it.
    pub fn event_code(&self) -> u16 {
        self.code.unwrap_or(1005)
    }
}

pub fn close_payload(code: Option<u16>, reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(code) = code {
        out.extend_from_slice(&code.to_be_bytes());
        out.extend_from_slice(reason.as_bytes());
    }
    out
}

fn parse_close_payload(payload: &[u8]) -> Result<CloseInfo> {
    if payload.len() == 1 {
        return Err(WsError::Protocol(
            "close frame with a 1-byte payload".into(),
        ));
    }
    if payload.is_empty() {
        return Ok(CloseInfo {
            code: None,
            reason: String::new(),
        });
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    if !is_valid_wire_close_code(code) {
        return Err(WsError::Protocol(format!(
            "close frame carries reserved/invalid code {code}"
        )));
    }
    let reason = std::str::from_utf8(&payload[2..])
        .map_err(|_| WsError::InvalidPayload("close reason is not valid UTF-8".into()))?
        .to_string();
    Ok(CloseInfo {
        code: Some(code),
        reason,
    })
}

// ---------------------------------------------------------------- messages

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsEvent {
    Message(Message),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(CloseInfo),
}

/// Reassembles fragmented data messages and validates the
/// message-level rules: continuation sequencing, control
/// frames interleaved mid-message, UTF-8 for text (checked
/// on the reassembled bytes, so a multi-byte character may
/// straddle fragments), close payload rules, and the
/// accumulated size cap.
#[derive(Default)]
pub struct MessageAssembler {
    fragment: Option<(Opcode, Vec<u8>)>,
}

impl MessageAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, frame: Frame) -> Result<Option<WsEvent>> {
        match frame.opcode {
            Opcode::Ping => Ok(Some(WsEvent::Ping(frame.payload))),
            Opcode::Pong => Ok(Some(WsEvent::Pong(frame.payload))),
            Opcode::Close => Ok(Some(WsEvent::Close(parse_close_payload(&frame.payload)?))),
            Opcode::Text | Opcode::Binary => {
                if self.fragment.is_some() {
                    return Err(WsError::Protocol(
                        "new data frame while a fragmented message is incomplete".into(),
                    ));
                }
                if frame.fin {
                    Ok(Some(WsEvent::Message(finish_message(
                        frame.opcode,
                        frame.payload,
                    )?)))
                } else {
                    self.fragment = Some((frame.opcode, frame.payload));
                    Ok(None)
                }
            }
            Opcode::Continuation => {
                let Some((kind, mut data)) = self.fragment.take() else {
                    return Err(WsError::Protocol(
                        "continuation frame with no message in progress".into(),
                    ));
                };
                if data.len() + frame.payload.len() > MAX_MESSAGE_BYTES {
                    return Err(WsError::TooBig(format!(
                        "reassembled message exceeds cap {MAX_MESSAGE_BYTES}"
                    )));
                }
                data.extend_from_slice(&frame.payload);
                if frame.fin {
                    Ok(Some(WsEvent::Message(finish_message(kind, data)?)))
                } else {
                    self.fragment = Some((kind, data));
                    Ok(None)
                }
            }
        }
    }
}

fn finish_message(kind: Opcode, data: Vec<u8>) -> Result<Message> {
    match kind {
        Opcode::Text => String::from_utf8(data)
            .map(Message::Text)
            .map_err(|_| WsError::InvalidPayload("text message is not valid UTF-8".into())),
        _ => Ok(Message::Binary(data)),
    }
}

// ---------------------------------------------------------------- connection

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadyState {
    Connecting,
    Open,
    Closing,
    Closed,
}

impl ReadyState {
    /// WHATWG numeric `readyState`.
    pub fn as_u8(self) -> u8 {
        match self {
            ReadyState::Connecting => 0,
            ReadyState::Open => 1,
            ReadyState::Closing => 2,
            ReadyState::Closed => 3,
        }
    }
}

/// What a `receive` produced: events for the page plus reply
/// bytes the transport must write (automatic pong, close
/// echo, or a failure close frame).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiveOutcome {
    pub events: Vec<WsEvent>,
    pub replies: Vec<u8>,
}

/// The client connection state machine over the codec above.
/// The transport owns the socket: it writes the bytes these
/// methods return, feeds inbound bytes to `receive`, and
/// reports flush progress via `mark_flushed` so
/// `buffered_amount` tracks WHATWG semantics.
pub struct WsConnection {
    state: ReadyState,
    decoder: FrameDecoder,
    assembler: MessageAssembler,
    buffered_amount: usize,
    close_sent: bool,
    /// (code, reason, was_clean) once fully closed.
    close_event: Option<(u16, String, bool)>,
    protocol: String,
}

impl Default for WsConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl WsConnection {
    pub fn new() -> Self {
        Self {
            state: ReadyState::Connecting,
            decoder: FrameDecoder::new(Role::Server),
            assembler: MessageAssembler::new(),
            buffered_amount: 0,
            close_sent: false,
            close_event: None,
            protocol: String::new(),
        }
    }

    pub fn ready_state(&self) -> ReadyState {
        self.state
    }

    /// Negotiated subprotocol (empty until open / when none).
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    pub fn buffered_amount(&self) -> usize {
        self.buffered_amount
    }

    /// (code, reason, was_clean) for the close event, once
    /// the connection is fully closed.
    pub fn close_event(&self) -> Option<&(u16, String, bool)> {
        self.close_event.as_ref()
    }

    /// Handshake verified: Connecting -> Open.
    pub fn mark_open(&mut self, protocol: Option<String>) -> Result<()> {
        if self.state != ReadyState::Connecting {
            return Err(WsError::InvalidState(
                "handshake completed on a connection that is not connecting".into(),
            ));
        }
        self.protocol = protocol.unwrap_or_default();
        self.state = ReadyState::Open;
        Ok(())
    }

    /// Handshake/transport failed before or after open:
    /// Closed with the abnormal-closure code 1006, unclean.
    pub fn mark_failed(&mut self) {
        if self.state != ReadyState::Closed {
            self.state = ReadyState::Closed;
            self.close_event = Some((1006, String::new(), false));
        }
    }

    pub fn send_text(&mut self, text: &str) -> Result<Vec<u8>> {
        self.send_data(Opcode::Text, text.as_bytes(), None)
    }

    pub fn send_binary(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.send_data(Opcode::Binary, data, None)
    }

    fn send_data(
        &mut self,
        opcode: Opcode,
        payload: &[u8],
        mask: Option<[u8; 4]>,
    ) -> Result<Vec<u8>> {
        // WHATWG send(): CONNECTING throws; CLOSING/CLOSED
        // discard the data but still count it in
        // bufferedAmount.
        if self.state == ReadyState::Connecting {
            return Err(WsError::InvalidState(
                "send() while the WebSocket is still connecting".into(),
            ));
        }
        self.buffered_amount = self.buffered_amount.saturating_add(payload.len());
        if self.state != ReadyState::Open {
            return Ok(Vec::new());
        }
        let mask = match mask {
            Some(m) => m,
            None => random_mask()?,
        };
        encode_frame(Role::Client, true, opcode, payload, Some(mask))
    }

    /// Queue a ping (browsers do not expose this to JS; it is
    /// for the transport's keepalive). No-op unless Open.
    pub fn ping(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.state != ReadyState::Open {
            return Ok(Vec::new());
        }
        encode_frame(
            Role::Client,
            true,
            Opcode::Ping,
            payload,
            Some(random_mask()?),
        )
    }

    /// WHATWG `close(code, reason)`. Returns the close frame
    /// bytes to write (empty when already closing/closed, or
    /// when aborting a still-connecting handshake, which
    /// closes uncleanly with 1006 and sends nothing).
    pub fn close(&mut self, code: Option<u16>, reason: &str) -> Result<Vec<u8>> {
        validate_close_args(code, reason)?;
        match self.state {
            ReadyState::Connecting => {
                self.state = ReadyState::Closed;
                self.close_event = Some((1006, String::new(), false));
                Ok(Vec::new())
            }
            ReadyState::Open => {
                self.state = ReadyState::Closing;
                self.close_sent = true;
                let payload = close_payload(code.or(Some(1000)), reason);
                self.buffered_amount = self.buffered_amount.saturating_add(payload.len());
                encode_frame(
                    Role::Client,
                    true,
                    Opcode::Close,
                    &payload,
                    Some(random_mask()?),
                )
            }
            ReadyState::Closing | ReadyState::Closed => Ok(Vec::new()),
        }
    }

    /// Transport flushed `n` queued bytes.
    pub fn mark_flushed(&mut self, n: usize) {
        self.buffered_amount = self.buffered_amount.saturating_sub(n);
    }

    /// Feed inbound bytes. On a protocol/UTF-8/size failure
    /// the connection fails: the outcome carries a failure
    /// close frame (1002/1007/1009) as `replies`, the state
    /// becomes Closed with event code 1006 unclean, and the
    /// error is returned alongside via `Err` only when no
    /// events were produced first -- callers that need the
    /// error use `take_failure` semantics: check
    /// `ready_state`/`close_event` after every call. To keep
    /// that unambiguous this returns `Err` whenever the
    /// connection failed, with any events already produced
    /// dropped; a failing peer's earlier frames in the same
    /// chunk are not delivered, matching fail-fast handling.
    pub fn receive(&mut self, chunk: &[u8]) -> Result<ReceiveOutcome> {
        if self.state == ReadyState::Closed {
            return Ok(ReceiveOutcome::default());
        }
        let frames = match self.decoder.feed(chunk) {
            Ok(frames) => frames,
            Err(err) => return Err(self.fail(err)),
        };
        let mut outcome = ReceiveOutcome::default();
        for frame in frames {
            let event = match self.assembler.push(frame) {
                Ok(event) => event,
                Err(err) => return Err(self.fail(err)),
            };
            match event {
                None => {}
                Some(WsEvent::Ping(payload)) => {
                    // Automatic pong echoing the payload
                    // (unless we have already sent close).
                    if !self.close_sent {
                        if let Ok(pong) = encode_frame(
                            Role::Client,
                            true,
                            Opcode::Pong,
                            &payload,
                            Some(random_mask()?),
                        ) {
                            outcome.replies.extend_from_slice(&pong);
                        }
                    }
                    outcome.events.push(WsEvent::Ping(payload));
                }
                Some(WsEvent::Close(info)) => {
                    if !self.close_sent {
                        // Echo the close (same code/reason)
                        // and finish cleanly.
                        let payload = close_payload(info.code, &info.reason);
                        if let Ok(echo) = encode_frame(
                            Role::Client,
                            true,
                            Opcode::Close,
                            &payload,
                            Some(random_mask()?),
                        ) {
                            outcome.replies.extend_from_slice(&echo);
                        }
                        self.close_sent = true;
                    }
                    self.state = ReadyState::Closed;
                    self.close_event = Some((info.event_code(), info.reason.clone(), true));
                    outcome.events.push(WsEvent::Close(info));
                    break;
                }
                Some(other) => outcome.events.push(other),
            }
        }
        Ok(outcome)
    }

    /// Fail the connection for a peer violation: Closed,
    /// 1006 unclean, and the error (whose `fail_close_code`
    /// the transport should send before dropping the socket;
    /// `fail_close_frame` builds those bytes).
    fn fail(&mut self, err: WsError) -> WsError {
        self.state = ReadyState::Closed;
        self.close_event = Some((1006, String::new(), false));
        err
    }

    /// Failure close frame bytes for `err`, if the connection
    /// had opened and no close was already sent.
    pub fn fail_close_frame(&self, err: &WsError) -> Vec<u8> {
        let Some(code) = err.fail_close_code() else {
            return Vec::new();
        };
        if self.close_sent {
            return Vec::new();
        }
        let payload = close_payload(Some(code), "");
        encode_frame(
            Role::Client,
            true,
            Opcode::Close,
            &payload,
            random_mask().ok(),
        )
        .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_frame(fin: bool, opcode: Opcode, payload: &[u8]) -> Vec<u8> {
        encode_frame(Role::Server, fin, opcode, payload, None).unwrap()
    }

    fn decode_all(peer: Role, bytes: &[u8]) -> Result<Vec<Frame>> {
        FrameDecoder::new(peer).feed(bytes)
    }

    // ---- RFC 6455 section 1.3 / 5.7 spec vectors ----

    #[test]
    fn rfc6455_accept_vector() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn rfc6455_frame_examples() {
        // Single-frame unmasked text "Hello".
        let wire = [0x81, 0x05, b'H', b'e', b'l', b'l', b'o'];
        assert_eq!(server_frame(true, Opcode::Text, b"Hello"), wire);
        let frames = decode_all(Role::Server, &wire).unwrap();
        assert_eq!(frames[0].payload, b"Hello");

        // Masked client "Hello", mask 37 fa 21 3d.
        let wire = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        assert_eq!(
            encode_frame(
                Role::Client,
                true,
                Opcode::Text,
                b"Hello",
                Some([0x37, 0xfa, 0x21, 0x3d])
            )
            .unwrap(),
            wire
        );
        let frames = decode_all(Role::Client, &wire).unwrap();
        assert_eq!(frames[0].payload, b"Hello");

        // Fragmented "Hel" + "lo".
        let mut wire = vec![0x01, 0x03, b'H', b'e', b'l'];
        wire.extend_from_slice(&[0x80, 0x02, b'l', b'o']);
        let frames = decode_all(Role::Server, &wire).unwrap();
        let mut asm = MessageAssembler::new();
        assert_eq!(asm.push(frames[0].clone()).unwrap(), None);
        assert_eq!(
            asm.push(frames[1].clone()).unwrap(),
            Some(WsEvent::Message(Message::Text("Hello".into())))
        );

        // Ping and pong, masked pong.
        assert_eq!(
            server_frame(true, Opcode::Ping, b"Hello"),
            [0x89, 0x05, b'H', b'e', b'l', b'l', b'o']
        );
        assert_eq!(
            encode_frame(
                Role::Client,
                true,
                Opcode::Pong,
                b"Hello",
                Some([0x37, 0xfa, 0x21, 0x3d])
            )
            .unwrap(),
            [0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]
        );

        // 256-byte binary: 126 form. 64KiB: 127 form.
        let f = server_frame(true, Opcode::Binary, &vec![0u8; 256]);
        assert_eq!(&f[..4], &[0x82, 126, 0x01, 0x00]);
        let f = server_frame(true, Opcode::Binary, &vec![0u8; 65536]);
        assert_eq!(&f[..10], &[0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn length_boundaries_roundtrip() {
        for len in [0usize, 1, 125, 126, 127, 65535, 65536, 70000] {
            let payload = vec![0xabu8; len];
            let wire = server_frame(true, Opcode::Binary, &payload);
            let frames = decode_all(Role::Server, &wire).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].payload, payload, "len {len}");
            // Minimal form check.
            let expect_header = if len <= 125 {
                2
            } else if len <= 65535 {
                4
            } else {
                10
            };
            assert_eq!(wire.len(), expect_header + len, "len {len}");
        }
    }

    #[test]
    fn incremental_feed_matches_whole() {
        let mut wire = server_frame(false, Opcode::Text, b"Hel");
        wire.extend(server_frame(true, Opcode::Ping, b"p"));
        wire.extend(server_frame(true, Opcode::Continuation, b"lo"));
        let whole = decode_all(Role::Server, &wire).unwrap();
        let mut dec = FrameDecoder::new(Role::Server);
        let mut drip = Vec::new();
        for byte in &wire {
            drip.extend(dec.feed(&[*byte]).unwrap());
        }
        assert_eq!(whole, drip);
        assert_eq!(whole.len(), 3);
    }

    // ---- hostile framing ----

    #[test]
    fn hostile_frames_rejected() {
        let cases: Vec<(&str, Role, Vec<u8>)> = vec![
            ("rsv1 set", Role::Server, vec![0xc1, 0x00]),
            ("rsv2 set", Role::Server, vec![0xa1, 0x00]),
            ("rsv3 set", Role::Server, vec![0x91, 0x00]),
            ("reserved data opcode 3", Role::Server, vec![0x83, 0x00]),
            ("reserved control opcode 11", Role::Server, vec![0x8b, 0x00]),
            (
                "masked server frame",
                Role::Server,
                vec![0x81, 0x80, 1, 2, 3, 4],
            ),
            ("unmasked client frame", Role::Client, vec![0x81, 0x00]),
            (
                "non-minimal 126 form",
                Role::Server,
                vec![0x82, 126, 0x00, 0x7d],
            ),
            (
                "non-minimal 127 form",
                Role::Server,
                vec![0x82, 127, 0, 0, 0, 0, 0, 0, 0xff, 0xff],
            ),
            (
                "64-bit length high bit",
                Role::Server,
                vec![0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0],
            ),
            ("fragmented ping", Role::Server, vec![0x09, 0x00]),
            ("oversize ping", Role::Server, {
                let mut v = vec![0x89, 126, 0x00, 0x7e];
                v.extend(vec![0u8; 126]);
                v
            }),
        ];
        for (name, peer, wire) in cases {
            let err = decode_all(peer, &wire).unwrap_err();
            assert_eq!(err.fail_close_code(), Some(1002), "{name}: {err}");
        }
    }

    #[test]
    fn oversize_declared_length_fails_before_payload() {
        // Header alone declares 16MiB+1: must fail on the
        // header, without waiting for (or buffering) payload.
        let mut wire = vec![0x82, 127];
        wire.extend_from_slice(&((MAX_MESSAGE_BYTES as u64) + 1).to_be_bytes());
        let err = decode_all(Role::Server, &wire).unwrap_err();
        assert_eq!(err.fail_close_code(), Some(1009));
    }

    #[test]
    fn assembler_sequence_rules() {
        let mut asm = MessageAssembler::new();
        // Continuation with nothing in progress.
        assert!(asm
            .push(Frame {
                fin: true,
                opcode: Opcode::Continuation,
                payload: b"x".to_vec()
            })
            .is_err());
        // New data frame mid-fragment.
        let mut asm = MessageAssembler::new();
        assert_eq!(
            asm.push(Frame {
                fin: false,
                opcode: Opcode::Text,
                payload: b"a".to_vec()
            })
            .unwrap(),
            None
        );
        // Control interleaved mid-message is fine.
        assert_eq!(
            asm.push(Frame {
                fin: true,
                opcode: Opcode::Ping,
                payload: b"p".to_vec()
            })
            .unwrap(),
            Some(WsEvent::Ping(b"p".to_vec()))
        );
        assert!(asm
            .push(Frame {
                fin: true,
                opcode: Opcode::Binary,
                payload: b"b".to_vec()
            })
            .is_err());
    }

    #[test]
    fn text_utf8_rules() {
        // Invalid UTF-8 in a whole text message: 1007.
        let mut asm = MessageAssembler::new();
        let err = asm
            .push(Frame {
                fin: true,
                opcode: Opcode::Text,
                payload: vec![0xff, 0xfe],
            })
            .unwrap_err();
        assert_eq!(err.fail_close_code(), Some(1007));
        // A multi-byte character split across fragments is
        // valid once reassembled ("é" = c3 a9).
        let mut asm = MessageAssembler::new();
        assert_eq!(
            asm.push(Frame {
                fin: false,
                opcode: Opcode::Text,
                payload: vec![b'a', 0xc3],
            })
            .unwrap(),
            None
        );
        assert_eq!(
            asm.push(Frame {
                fin: true,
                opcode: Opcode::Continuation,
                payload: vec![0xa9, b'b'],
            })
            .unwrap(),
            Some(WsEvent::Message(Message::Text("aéb".into())))
        );
        // Overlong / surrogate encodings are invalid UTF-8.
        for bad in [
            vec![0xc0, 0x80],
            vec![0xed, 0xa0, 0x80],
            vec![0xf4, 0x90, 0x80, 0x80],
        ] {
            let mut asm = MessageAssembler::new();
            assert!(asm
                .push(Frame {
                    fin: true,
                    opcode: Opcode::Text,
                    payload: bad,
                })
                .is_err());
        }
    }

    #[test]
    fn close_payload_rules() {
        let mut asm = MessageAssembler::new();
        // Empty payload: no code, event code 1005.
        match asm
            .push(Frame {
                fin: true,
                opcode: Opcode::Close,
                payload: vec![],
            })
            .unwrap()
        {
            Some(WsEvent::Close(info)) => {
                assert_eq!(info.code, None);
                assert_eq!(info.event_code(), 1005);
            }
            other => panic!("expected close, got {other:?}"),
        }
        // 1-byte payload, reserved codes, bad reason UTF-8.
        for (payload, code) in [
            (vec![0x03], Some(1002)),
            (close_payload(Some(1006), ""), Some(1002)),
            (close_payload(Some(1005), ""), Some(1002)),
            (close_payload(Some(1015), ""), Some(1002)),
            (close_payload(Some(999), ""), Some(1002)),
            (close_payload(Some(5000), ""), Some(1002)),
            (vec![0x03, 0xe8, 0xff], Some(1007)),
        ] {
            let mut asm = MessageAssembler::new();
            let err = asm
                .push(Frame {
                    fin: true,
                    opcode: Opcode::Close,
                    payload,
                })
                .unwrap_err();
            assert_eq!(err.fail_close_code(), code);
        }
        // Valid codes incl. application range.
        for code in [1000u16, 1001, 1012, 3000, 4999] {
            assert!(is_valid_wire_close_code(code));
        }
        // WHATWG close() argument rules are stricter.
        assert!(validate_close_args(Some(1000), "").is_ok());
        assert!(validate_close_args(Some(3000), "bye").is_ok());
        assert!(validate_close_args(None, "").is_ok());
        assert!(validate_close_args(Some(1001), "").is_err());
        assert!(validate_close_args(Some(1012), "").is_err());
        assert!(validate_close_args(Some(5000), "").is_err());
        assert!(validate_close_args(Some(1000), &"x".repeat(124)).is_err());
        assert!(validate_close_args(Some(1000), &"é".repeat(61)).is_ok()); // 122 bytes
        assert!(validate_close_args(Some(1000), &"é".repeat(62)).is_err()); // 124 bytes
    }

    // ---- URL / subprotocol rules ----

    #[test]
    fn url_rules() {
        assert_eq!(
            validate_url("ws://example.com/chat", None).unwrap().scheme,
            "ws"
        );
        assert_eq!(
            validate_url("http://example.com/chat", None)
                .unwrap()
                .scheme,
            "ws"
        );
        assert_eq!(
            validate_url("https://example.com/chat", None)
                .unwrap()
                .scheme,
            "wss"
        );
        assert_eq!(
            validate_url("wss://example.com:443/chat", None)
                .unwrap()
                .port,
            None
        );
        assert_eq!(
            validate_url("ws://example.com:8080/chat", None)
                .unwrap()
                .port,
            Some(8080)
        );
        for bad in [
            "ftp://example.com/",
            "ws://example.com/chat#frag",
            "ws://example.com/chat#",
            "ws://user:pass@example.com/",
            "ws:///no-host",
            "not a url",
            "example.com/chat",
        ] {
            assert!(validate_url(bad, None).is_err(), "{bad}");
        }
        // Mixed content.
        assert!(matches!(
            validate_url("ws://example.com/", Some("https://example.com/")),
            Err(WsError::MixedContent(_))
        ));
        assert!(validate_url("wss://example.com/", Some("https://example.com/")).is_ok());
        assert!(validate_url("ws://example.com/", Some("http://example.com/")).is_ok());
        // Loopback ws from an https page is potentially trustworthy.
        assert!(validate_url("ws://127.0.0.1:8080/", Some("https://example.com/")).is_ok());
        assert!(validate_url("ws://localhost:8080/", Some("https://example.com/")).is_ok());
    }

    #[test]
    fn subprotocol_rules() {
        let ok: Vec<String> = ["chat", "superchat", "v1.json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(validate_subprotocols(&ok).is_ok());
        for bad in ["", "has space", "semi;colon", "paren(x)", "comma,x", "é"] {
            assert!(
                validate_subprotocols(&[bad.to_string()]).is_err(),
                "{bad:?}"
            );
        }
        let dup = vec!["chat".to_string(), "chat".to_string()];
        assert!(validate_subprotocols(&dup).is_err());
    }

    // ---- handshake ----

    fn handshake() -> ClientHandshake {
        ClientHandshake::with_key(
            "wss://example.com:8443/chat?room=1",
            &["chat".to_string(), "superchat".to_string()],
            None,
            "dGhlIHNhbXBsZSBub25jZQ==".to_string(),
        )
        .unwrap()
    }

    #[test]
    fn handshake_request_shape() {
        let hs = handshake();
        assert_eq!(hs.connect_port(), 8443);
        let head = String::from_utf8(hs.request_head(Some("https://example.com"), Some("sid=abc")))
            .unwrap();
        assert!(head.starts_with("GET /chat?room=1 HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Host: example.com:8443\r\n"));
        assert!(head.contains("Upgrade: websocket\r\n"));
        assert!(head.contains("Connection: Upgrade\r\n"));
        assert!(head.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        assert!(head.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(head.contains("Origin: https://example.com\r\n"));
        assert!(head.contains("Sec-WebSocket-Protocol: chat, superchat\r\n"));
        assert!(head.contains("Cookie: sid=abc\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
        // No extensions offered, ever (none implemented).
        assert!(!head.contains("Extensions"));
    }

    fn ok_response(extra: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
             {extra}\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn handshake_response_validation() {
        let hs = handshake();
        // Happy path with selected subprotocol + trailing
        // frame bytes in the same read.
        let mut wire = ok_response("Sec-WebSocket-Protocol: chat\r\n");
        let head_len = wire.len();
        wire.extend(server_frame(true, Opcode::Text, b"hi"));
        let out = hs.validate_response(&wire).unwrap();
        assert_eq!(out.protocol.as_deref(), Some("chat"));
        assert_eq!(out.consumed, head_len);
        // No subprotocol selected is fine.
        assert_eq!(
            hs.validate_response(&ok_response("")).unwrap().protocol,
            None
        );
        // Case-insensitive header names/tokens, token lists.
        let wire = b"HTTP/1.1 101 Switching Protocols\r\n\
                     upgrade: WebSocket\r\n\
                     connection: keep-alive, Upgrade\r\n\
                     sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        assert!(hs.validate_response(wire).is_ok());

        let bad: Vec<(&str, Vec<u8>)> = vec![
            (
                "200 not 101",
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ),
            (
                "redirect not followed",
                b"HTTP/1.1 302 Found\r\nLocation: wss://elsewhere.example/\r\n\r\n".to_vec(),
            ),
            (
                "426 version",
                b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\n\r\n".to_vec(),
            ),
            (
                "unoffered protocol",
                ok_response("Sec-WebSocket-Protocol: other\r\n"),
            ),
            (
                "extension selected",
                ok_response("Sec-WebSocket-Extensions: permessage-deflate\r\n"),
            ),
            (
                "duplicate accept",
                ok_response("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
            ),
            ("folded header", ok_response("X-Fold: a\r\n b\r\n")),
        ];
        for (name, wire) in bad {
            assert!(hs.validate_response(&wire).is_err(), "{name}");
        }
        let wire = String::from_utf8(ok_response("")).unwrap().replace(
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        assert!(hs.validate_response(wire.as_bytes()).is_err());
        // Missing upgrade/connection/accept each fail.
        for drop_line in ["Upgrade: websocket\r\n", "Connection: Upgrade\r\n"] {
            let wire = String::from_utf8(ok_response(""))
                .unwrap()
                .replace(drop_line, "");
            assert!(
                hs.validate_response(wire.as_bytes()).is_err(),
                "{drop_line}"
            );
        }
        // Incomplete head is an error, not a panic.
        assert!(hs.validate_response(b"HTTP/1.1 101").is_err());
        assert!(hs.validate_response(&[]).is_err());
    }

    // ---- connection state machine ----

    fn open_connection() -> WsConnection {
        let mut conn = WsConnection::new();
        conn.mark_open(Some("chat".into())).unwrap();
        conn
    }

    #[test]
    fn connection_send_and_buffered_amount() {
        let mut conn = WsConnection::new();
        assert_eq!(conn.ready_state().as_u8(), 0);
        // send() while connecting throws.
        assert!(matches!(
            conn.send_text("early"),
            Err(WsError::InvalidState(_))
        ));
        conn.mark_open(None).unwrap();
        let wire = conn.send_text("hello").unwrap();
        // Client frame: masked, text, 5 payload bytes.
        assert_eq!(wire[0], 0x81);
        assert_eq!(wire[1], 0x80 | 5);
        assert_eq!(conn.buffered_amount(), 5);
        conn.mark_flushed(3);
        assert_eq!(conn.buffered_amount(), 2);
        conn.mark_flushed(100);
        assert_eq!(conn.buffered_amount(), 0);
        // The masked wire decodes back as a client frame.
        let frames = decode_all(Role::Client, &wire).unwrap();
        assert_eq!(frames[0].payload, b"hello");
    }

    #[test]
    fn connection_ping_pong_and_peer_close() {
        let mut conn = open_connection();
        assert_eq!(conn.protocol(), "chat");
        let mut wire = server_frame(true, Opcode::Text, b"hi");
        wire.extend(server_frame(true, Opcode::Ping, b"beat"));
        let out = conn.receive(&wire).unwrap();
        assert_eq!(
            out.events,
            vec![
                WsEvent::Message(Message::Text("hi".into())),
                WsEvent::Ping(b"beat".to_vec()),
            ]
        );
        // Automatic pong echoes the payload, masked.
        let replies = decode_all(Role::Client, &out.replies).unwrap();
        assert_eq!(replies[0].opcode, Opcode::Pong);
        assert_eq!(replies[0].payload, b"beat");

        // Peer closes with code+reason: echo, clean close.
        let wire = server_frame(
            true,
            Opcode::Close,
            &close_payload(Some(1001), "going away"),
        );
        let out = conn.receive(&wire).unwrap();
        let replies = decode_all(Role::Client, &out.replies).unwrap();
        assert_eq!(replies[0].opcode, Opcode::Close);
        assert_eq!(
            parse_close_payload(&replies[0].payload).unwrap(),
            CloseInfo {
                code: Some(1001),
                reason: "going away".into()
            }
        );
        assert_eq!(conn.ready_state(), ReadyState::Closed);
        assert_eq!(
            conn.close_event(),
            Some(&(1001, "going away".to_string(), true))
        );
        // Further receives are inert; sends discard but count.
        assert_eq!(conn.receive(b"junk").unwrap(), ReceiveOutcome::default());
        let before = conn.buffered_amount();
        assert!(conn.send_text("late").unwrap().is_empty());
        assert_eq!(conn.buffered_amount(), before + 4);
    }

    #[test]
    fn connection_our_close_then_peer_echo() {
        let mut conn = open_connection();
        let wire = conn.close(Some(1000), "done").unwrap();
        assert_eq!(conn.ready_state(), ReadyState::Closing);
        let frames = decode_all(Role::Client, &wire).unwrap();
        assert_eq!(
            parse_close_payload(&frames[0].payload).unwrap().code,
            Some(1000)
        );
        // Double close is a no-op; invalid code still throws.
        assert!(conn.close(None, "").unwrap().is_empty());
        assert!(conn.close(Some(1001), "").is_err());
        // Peer echo completes cleanly with the peer's code.
        let wire = server_frame(true, Opcode::Close, &close_payload(Some(1000), ""));
        let out = conn.receive(&wire).unwrap();
        assert!(out.replies.is_empty());
        assert_eq!(conn.close_event(), Some(&(1000, String::new(), true)));
    }

    #[test]
    fn connection_protocol_failure() {
        let mut conn = open_connection();
        // Masked server frame: protocol failure, 1006 unclean,
        // failure close frame carries 1002.
        let err = conn.receive(&[0x81, 0x80, 1, 2, 3, 4]).unwrap_err();
        assert_eq!(err.fail_close_code(), Some(1002));
        assert_eq!(conn.ready_state(), ReadyState::Closed);
        assert_eq!(conn.close_event(), Some(&(1006, String::new(), false)));
        let fail = conn.fail_close_frame(&err);
        let frames = decode_all(Role::Client, &fail).unwrap();
        assert_eq!(
            parse_close_payload(&frames[0].payload).unwrap().code,
            Some(1002)
        );
        // Invalid UTF-8 text fails with 1007.
        let mut conn = open_connection();
        let err = conn
            .receive(&server_frame(true, Opcode::Text, &[0xff]))
            .unwrap_err();
        assert_eq!(err.fail_close_code(), Some(1007));
    }

    #[test]
    fn connection_close_while_connecting_aborts() {
        let mut conn = WsConnection::new();
        assert!(conn.close(None, "").unwrap().is_empty());
        assert_eq!(conn.ready_state(), ReadyState::Closed);
        assert_eq!(conn.close_event(), Some(&(1006, String::new(), false)));
        // Handshake failure path.
        let mut conn = WsConnection::new();
        conn.mark_failed();
        assert_eq!(conn.close_event(), Some(&(1006, String::new(), false)));
    }

    // ---- deterministic corpus: roundtrips + mutation fuzz ----

    fn splitmix(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn corpus_roundtrip_and_mutations_never_panic() {
        let mut state = 0x0111_2026u64;
        for round in 0..200 {
            let len = (splitmix(&mut state) % 300) as usize;
            let payload: Vec<u8> = (0..len).map(|_| splitmix(&mut state) as u8).collect();
            let opcode = [Opcode::Text, Opcode::Binary, Opcode::Ping][round % 3];
            let payload = if opcode == Opcode::Ping {
                payload[..len.min(125)].to_vec()
            } else {
                payload
            };
            let mask = (splitmix(&mut state) as u32).to_be_bytes();
            let wire = encode_frame(Role::Client, true, opcode, &payload, Some(mask)).unwrap();
            let frames = decode_all(Role::Client, &wire).unwrap();
            assert_eq!(frames[0].payload, payload);
            // Mutate random bytes: decoder must error or
            // return frames, never panic or hang.
            for _ in 0..20 {
                let mut mutated = wire.clone();
                let idx = (splitmix(&mut state) as usize) % mutated.len().max(1);
                if idx < mutated.len() {
                    mutated[idx] ^= splitmix(&mut state) as u8;
                }
                let mut dec = FrameDecoder::new(Role::Client);
                let _ = dec.feed(&mutated);
                let _ = dec.feed(&mutated);
            }
            // Pure garbage likewise.
            let garbage: Vec<u8> = (0..64).map(|_| splitmix(&mut state) as u8).collect();
            let _ = FrameDecoder::new(Role::Server).feed(&garbage);
        }
    }
}
