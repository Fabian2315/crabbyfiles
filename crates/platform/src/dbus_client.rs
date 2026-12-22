//! D-Bus client connection: bus-address parsing, SASL `EXTERNAL` auth,
//! `Hello`, framed message send/receive, and synchronous method calls,
//! built on the wire codec in [`crate::dbus`]. Std only; D-Bus is an OS
//! protocol, not a dependency (ADR 0001).
//!
//! This is the transport half of the AT-SPI bridge (`ui::atspi_server`)
//! and is deliberately generic: portals, notifications, and trash will
//! use the same connection type.
//!
//! Honest limits:
//! - Unix sockets (path + abstract) are the supported transport. TCP
//!   addresses parse and connect, but `AUTH EXTERNAL` is normally
//!   rejected there (cookie auth is not implemented), so TCP buses will
//!   fail auth with a clear error.
//! - No unix-fd passing (`NEGOTIATE_UNIX_FD` is not sent); messages
//!   carrying `h` values decode as indices we cannot resolve.
//! - One outstanding synchronous [`Connection::call`] at a time.
//!   Messages that arrive while waiting for a reply (signals, calls
//!   addressed to us) are queued and returned by later
//!   [`Connection::recv_message`] calls, in order.

use crate::dbus::{self, Message, MessageType, Value, FLAG_NO_REPLY_EXPECTED};
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Default timeout for a synchronous method call.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Caps on peer/env-supplied data: address strings, queued
/// messages while waiting for a reply, and remote error text.
pub const MAX_ADDRESS_BYTES: usize = 8192;
pub const MAX_ADDRESSES: usize = 16;
pub const MAX_QUEUED_MESSAGES: usize = 1024;
pub const MAX_REMOTE_ERROR_BYTES: usize = 4096;

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Codec(dbus::Error),
    /// Authentication was rejected or the auth dialogue broke down.
    Auth(String),
    /// The peer replied with a D-Bus error message.
    Remote {
        name: String,
        message: String,
    },
    Timeout,
    /// The bus closed the connection.
    Closed,
    InvalidAddress(String),
    Unsupported(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "D-Bus I/O error: {e}"),
            ClientError::Codec(e) => write!(f, "D-Bus codec error: {e}"),
            ClientError::Auth(m) => write!(f, "D-Bus authentication failed: {m}"),
            ClientError::Remote { name, message } => {
                write!(f, "D-Bus error {name}: {message}")
            }
            ClientError::Timeout => write!(f, "D-Bus call timed out"),
            ClientError::Closed => write!(f, "D-Bus connection closed by peer"),
            ClientError::InvalidAddress(m) => write!(f, "invalid D-Bus address: {m}"),
            ClientError::Unsupported(m) => write!(f, "unsupported D-Bus feature: {m}"),
        }
    }
}
impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Io(e)
    }
}
impl From<dbus::Error> for ClientError {
    fn from(e: dbus::Error) -> Self {
        ClientError::Codec(e)
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// One parsed bus address (a D-Bus address string may list several,
/// separated by `;`, tried in order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BusAddress {
    UnixPath(PathBuf),
    /// Linux abstract-namespace socket name (without the leading NUL).
    UnixAbstract(String),
    Tcp {
        host: String,
        port: u16,
    },
}

fn percent_decode(value: &str) -> Result<String> {
    // Literal whitespace/control/format chars in a raw value are
    // non-canonical: the address grammar percent-encodes them
    // (%20 for a space in a path stays valid).
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || crate::dnd::is_format_char(c))
    {
        return Err(ClientError::InvalidAddress(
            "unescaped special character in address value".into(),
        ));
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value.get(i + 1..i + 3).ok_or_else(|| {
                ClientError::InvalidAddress("bad % escape in address value".into())
            })?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| ClientError::InvalidAddress("bad % escape in address value".into()))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out)
        .map_err(|_| ClientError::InvalidAddress("address value is not UTF-8".into()))?;
    if decoded
        .chars()
        .any(|c| c.is_control() || crate::dnd::is_format_char(c))
    {
        return Err(ClientError::InvalidAddress(
            "control character in address value".into(),
        ));
    }
    Ok(decoded)
}

/// Parse a D-Bus address string such as
/// `unix:path=/run/user/1000/bus,guid=...` or
/// `unix:abstract=/tmp/dbus-XXXX,guid=...`.
pub fn parse_bus_addresses(address: &str) -> Result<Vec<BusAddress>> {
    if address.len() > MAX_ADDRESS_BYTES {
        return Err(ClientError::InvalidAddress(
            "address string too long".into(),
        ));
    }
    let mut out = Vec::new();
    for part in address.split(';') {
        if out.len() >= MAX_ADDRESSES {
            return Err(ClientError::InvalidAddress("too many bus addresses".into()));
        }
        // No padded or empty address parts: " unix:...", a
        // leading/trailing ';' or ';;' are second spellings of
        // the same endpoint list.
        if part.is_empty() || part != part.trim() {
            return Err(ClientError::InvalidAddress(
                "empty or padded bus address".into(),
            ));
        }
        let (transport, params) = part
            .split_once(':')
            .ok_or_else(|| ClientError::InvalidAddress("address has no transport".into()))?;
        // Duplicate keys are ambiguous (first-wins previously let
        // a crafted address hide the real path behind a decoy);
        // malformed pairs and a bad guid are likewise refused.
        // Error messages never echo the address (it can contain
        // paths/credentials a user pasted into the env var).
        let mut seen: Vec<&str> = Vec::new();
        for pair in params.split(',') {
            if pair.is_empty() {
                return Err(ClientError::InvalidAddress(
                    "empty address parameter".into(),
                ));
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| ClientError::InvalidAddress("malformed address parameter".into()))?;
            if seen.contains(&k) {
                return Err(ClientError::InvalidAddress(
                    "duplicate address parameter".into(),
                ));
            }
            seen.push(k);
            if k == "guid" {
                // Plain hex only; a percent-escaped guid is a
                // second spelling of the same identity.
                if v.len() != 32 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ClientError::InvalidAddress("bad guid in address".into()));
                }
            }
        }
        let get = |key: &str| -> Result<Option<String>> {
            for pair in params.split(',') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == key {
                        return percent_decode(v).map(Some);
                    }
                }
            }
            Ok(None)
        };
        match transport {
            "unix" => {
                // path/abstract/runtime are mutually exclusive;
                // ambiguity must not silently pick one endpoint.
                let selectors = ["path", "abstract", "runtime"]
                    .iter()
                    .filter(|k| seen.contains(k))
                    .count();
                if selectors > 1 {
                    return Err(ClientError::InvalidAddress(
                        "ambiguous unix bus address".into(),
                    ));
                }
                if let Some(path) = get("path")? {
                    let path = PathBuf::from(path);
                    if !path.is_absolute() {
                        return Err(ClientError::InvalidAddress(
                            "unix bus path must be absolute".into(),
                        ));
                    }
                    out.push(BusAddress::UnixPath(path));
                } else if let Some(name) = get("abstract")? {
                    if name.is_empty() || name.len() > 107 {
                        return Err(ClientError::InvalidAddress(
                            "bad abstract socket name".into(),
                        ));
                    }
                    out.push(BusAddress::UnixAbstract(name));
                } else if get("runtime")?.as_deref() == Some("yes") {
                    let dir = std::env::var_os("XDG_RUNTIME_DIR")
                        .filter(|d| PathBuf::from(d).is_absolute())
                        .ok_or_else(|| {
                            ClientError::InvalidAddress(
                                "unix:runtime=yes but XDG_RUNTIME_DIR is unset or relative".into(),
                            )
                        })?;
                    out.push(BusAddress::UnixPath(PathBuf::from(dir).join("bus")));
                } else {
                    return Err(ClientError::Unsupported(
                        "unix address without path/abstract/runtime".into(),
                    ));
                }
            }
            "tcp" => {
                let host = get("host")?.ok_or_else(|| {
                    ClientError::InvalidAddress("tcp address without host".into())
                })?;
                if host.is_empty()
                    || host.len() > 255
                    || host.chars().any(|c| {
                        c.is_whitespace() || c.is_control() || crate::dnd::is_format_char(c)
                    })
                {
                    return Err(ClientError::InvalidAddress("bad tcp host".into()));
                }
                let port_text = get("port")?.ok_or_else(|| {
                    ClientError::InvalidAddress("tcp address without port".into())
                })?;
                // Canonical decimal port (no sign / leading zeros).
                if port_text.is_empty()
                    || !port_text.bytes().all(|b| b.is_ascii_digit())
                    || (port_text.len() > 1 && port_text.starts_with('0'))
                {
                    return Err(ClientError::InvalidAddress("bad tcp port".into()));
                }
                let port = port_text
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| ClientError::InvalidAddress("bad tcp port".into()))?;
                out.push(BusAddress::Tcp { host, port });
            }
            _ => {
                return Err(ClientError::Unsupported(
                    "unsupported D-Bus transport".into(),
                ))
            }
        }
    }
    if out.is_empty() {
        return Err(ClientError::InvalidAddress("empty address".into()));
    }
    Ok(out)
}

/// Session-bus addresses: `$DBUS_SESSION_BUS_ADDRESS`, falling back to
/// `$XDG_RUNTIME_DIR/bus` (the systemd user-bus location).
pub fn session_bus_addresses() -> Result<Vec<BusAddress>> {
    if let Some(addr) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        if !addr.is_empty() {
            // Non-UTF8 env is refused, not lossily rewritten into
            // a different socket path.
            let addr = addr.into_string().map_err(|_| {
                ClientError::InvalidAddress("DBUS_SESSION_BUS_ADDRESS is not UTF-8".into())
            })?;
            return parse_bus_addresses(&addr);
        }
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let dir = PathBuf::from(dir);
        if dir.is_absolute() {
            return Ok(vec![BusAddress::UnixPath(dir.join("bus"))]);
        }
    }
    Err(ClientError::InvalidAddress(
        "DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are both unset".into(),
    ))
}

fn current_uid() -> u32 {
    extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid takes no arguments and cannot fail.
    unsafe { getuid() }
}

enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Stream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Stream::Unix(s) => s.set_read_timeout(timeout),
            Stream::Tcp(s) => s.set_read_timeout(timeout),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Unix(s) => s.read(buf),
            Stream::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Unix(s) => s.write(buf),
            Stream::Tcp(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Unix(s) => s.flush(),
            Stream::Tcp(s) => s.flush(),
        }
    }
}

/// An authenticated D-Bus connection that has completed `Hello`.
pub struct Connection {
    stream: Stream,
    /// Bytes read from the socket but not yet consumed as a message.
    buf: Vec<u8>,
    next_serial: u32,
    unique_name: String,
    guid: String,
    /// Messages received while waiting for a call reply, in order.
    inbox: VecDeque<Message>,
}

impl Connection {
    /// Connect to the first reachable address, authenticate, and `Hello`.
    pub fn connect_any(addresses: &[BusAddress]) -> Result<Connection> {
        let mut last_err = None;
        for address in addresses {
            match Self::connect(address) {
                Ok(conn) => return Ok(conn),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| ClientError::InvalidAddress("no addresses to try".into())))
    }

    /// Connect to one bus address, authenticate, and `Hello`.
    pub fn connect(address: &BusAddress) -> Result<Connection> {
        let stream = match address {
            BusAddress::UnixPath(path) => Stream::Unix(UnixStream::connect(path)?),
            BusAddress::UnixAbstract(name) => {
                #[cfg(target_os = "linux")]
                {
                    use std::os::linux::net::SocketAddrExt;
                    use std::os::unix::net::SocketAddr;
                    let addr =
                        SocketAddr::from_abstract_name(name.as_bytes()).map_err(ClientError::Io)?;
                    Stream::Unix(UnixStream::connect_addr(&addr)?)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = name;
                    return Err(ClientError::Unsupported(
                        "abstract unix sockets are Linux-only".into(),
                    ));
                }
            }
            BusAddress::Tcp { host, port } => {
                // Bounded connect: a routable-but-silent host must
                // not hang startup for the OS TCP timeout (minutes).
                use std::net::ToSocketAddrs;
                let mut last_err = None;
                let mut stream = None;
                for addr in (host.as_str(), *port).to_socket_addrs()?.take(8) {
                    match TcpStream::connect_timeout(&addr, DEFAULT_CALL_TIMEOUT) {
                        Ok(s) => {
                            stream = Some(s);
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                Stream::Tcp(stream.ok_or_else(|| {
                    last_err.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "tcp host resolved to nothing")
                    })
                })?)
            }
        };
        Self::from_stream(stream)
    }

    /// Authenticate and `Hello` over an already-connected Unix stream
    /// (used by tests with a socketpair fake bus).
    pub fn from_unix_stream(stream: UnixStream) -> Result<Connection> {
        Self::from_stream(Stream::Unix(stream))
    }

    fn from_stream(stream: Stream) -> Result<Connection> {
        let mut conn = Connection {
            stream,
            buf: Vec::new(),
            next_serial: 1,
            unique_name: String::new(),
            guid: String::new(),
            inbox: VecDeque::new(),
        };
        conn.authenticate()?;
        conn.hello()?;
        Ok(conn)
    }

    fn authenticate(&mut self) -> Result<()> {
        self.stream.set_read_timeout(Some(DEFAULT_CALL_TIMEOUT))?;
        self.stream.write_all(&dbus::auth_external(current_uid()))?;
        self.stream.flush()?;
        let line = self.read_auth_line()?;
        match dbus::parse_auth_reply(&line)? {
            dbus::AuthReply::Ok(guid) => {
                self.guid = guid;
            }
            dbus::AuthReply::Rejected(mechanisms) => {
                return Err(ClientError::Auth(format!(
                    "EXTERNAL rejected; bus offers [{}] (cookie/anonymous auth not implemented)",
                    mechanisms.join(" ")
                )));
            }
            dbus::AuthReply::Error(_message) => {
                // Peer-supplied text is not echoed into errors/logs.
                return Err(ClientError::Auth("bus replied ERROR".into()));
            }
            other => {
                return Err(ClientError::Auth(format!(
                    "unexpected auth reply {other:?}"
                )));
            }
        }
        self.stream.write_all(&dbus::auth_begin())?;
        self.stream.flush()?;
        Ok(())
    }

    /// Read one CRLF-terminated auth line, keeping any extra bytes in the
    /// message buffer (a conforming bus sends nothing extra, but do not
    /// lose bytes if it does).
    fn read_auth_line(&mut self) -> Result<Vec<u8>> {
        let mut line = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            if let Some(pos) = line.windows(2).position(|w| w == b"\r\n") {
                let rest = line.split_off(pos + 2);
                line.truncate(pos);
                self.buf.extend_from_slice(&rest);
                return Ok(line);
            }
            if line.len() > 4096 {
                return Err(ClientError::Auth("auth reply line too long".into()));
            }
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(ClientError::Closed),
                Ok(n) => line.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Err(ClientError::Timeout)
                }
                Err(e) => return Err(ClientError::Io(e)),
            }
        }
    }

    fn hello(&mut self) -> Result<()> {
        let values = self.call(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "Hello",
            &[],
        )?;
        match values.into_iter().next() {
            Some(Value::String(name))
                if dbus::validate_bus_name(&name).is_ok() && name.starts_with(':') =>
            {
                self.unique_name = name;
                Ok(())
            }
            other => Err(ClientError::Codec(dbus::Error::InvalidMessage(format!(
                "Hello reply was {other:?}, expected a string"
            )))),
        }
    }

    /// Our unique bus name (e.g. `:1.42`), assigned by `Hello`.
    pub fn unique_name(&self) -> &str {
        &self.unique_name
    }

    /// The bus GUID from the auth handshake.
    pub fn guid(&self) -> &str {
        &self.guid
    }

    /// Allocate the next outgoing serial number.
    pub fn next_serial(&mut self) -> u32 {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        serial
    }

    /// Send one already-built message.
    pub fn send(&mut self, message: &Message) -> Result<()> {
        let bytes = message.encode()?;
        self.stream.write_all(&bytes)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Send a signal.
    pub fn send_signal(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Value],
    ) -> Result<()> {
        let serial = self.next_serial();
        let message = Message::signal(serial, path, interface, member, args)?;
        self.send(&message)
    }

    /// Send a method call without waiting for a reply
    /// (`FLAG_NO_REPLY_EXPECTED`).
    pub fn call_no_reply(
        &mut self,
        destination: Option<&str>,
        path: &str,
        interface: Option<&str>,
        member: &str,
        args: &[Value],
    ) -> Result<()> {
        let serial = self.next_serial();
        let mut message = Message::method_call(serial, destination, path, interface, member, args)?;
        message.flags |= FLAG_NO_REPLY_EXPECTED;
        self.send(&message)
    }

    /// Synchronous method call with [`DEFAULT_CALL_TIMEOUT`]. Returns the
    /// reply body values; a D-Bus error reply becomes
    /// [`ClientError::Remote`].
    pub fn call(
        &mut self,
        destination: Option<&str>,
        path: &str,
        interface: Option<&str>,
        member: &str,
        args: &[Value],
    ) -> Result<Vec<Value>> {
        self.call_timeout(
            destination,
            path,
            interface,
            member,
            args,
            DEFAULT_CALL_TIMEOUT,
        )
    }

    /// Synchronous method call with an explicit timeout. Unrelated
    /// messages arriving meanwhile are queued for `recv_message`.
    pub fn call_timeout(
        &mut self,
        destination: Option<&str>,
        path: &str,
        interface: Option<&str>,
        member: &str,
        args: &[Value],
        timeout: Duration,
    ) -> Result<Vec<Value>> {
        let serial = self.next_serial();
        let message = Message::method_call(serial, destination, path, interface, member, args)?;
        self.send(&message)?;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ClientError::Timeout);
            }
            // Read straight from the socket here (not the inbox): queued
            // messages are by definition not this call's reply.
            let incoming = self.read_message(remaining)?.ok_or(ClientError::Timeout)?;
            let is_reply = matches!(
                incoming.message_type,
                MessageType::MethodReturn | MessageType::Error
            ) && incoming.fields.reply_serial == Some(serial);
            if !is_reply {
                if self.inbox.len() >= MAX_QUEUED_MESSAGES {
                    return Err(ClientError::Codec(dbus::Error::InvalidMessage(
                        "peer flooded queued messages while awaiting reply".into(),
                    )));
                }
                self.inbox.push_back(incoming);
                continue;
            }
            let values = incoming.body_values()?;
            if incoming.message_type == MessageType::Error {
                let name = incoming
                    .fields
                    .error_name
                    .clone()
                    .unwrap_or_else(|| "org.freedesktop.DBus.Error.Failed".into());
                let message = match values.into_iter().next() {
                    Some(Value::String(s)) => {
                        let mut out = String::new();
                        for c in s
                            .chars()
                            .filter(|c| !c.is_control() && !crate::dnd::is_format_char(*c))
                        {
                            if out.len() + c.len_utf8() > MAX_REMOTE_ERROR_BYTES {
                                break;
                            }
                            out.push(c);
                        }
                        out
                    }
                    _ => String::new(),
                };
                return Err(ClientError::Remote { name, message });
            }
            return Ok(values);
        }
    }

    /// `org.freedesktop.DBus.RequestName`; returns the reply code
    /// (1 = primary owner, 2 = in queue, 3 = exists, 4 = already owner).
    pub fn request_name(&mut self, name: &str, flags: u32) -> Result<u32> {
        let values = self.call(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "RequestName",
            &[Value::String(name.to_string()), Value::UInt32(flags)],
        )?;
        match values.into_iter().next() {
            Some(Value::UInt32(code)) => Ok(code),
            other => Err(ClientError::Codec(dbus::Error::InvalidMessage(format!(
                "RequestName reply was {other:?}, expected u32"
            )))),
        }
    }

    /// `org.freedesktop.DBus.AddMatch`.
    pub fn add_match(&mut self, rule: &str) -> Result<()> {
        self.call(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "AddMatch",
            &[Value::String(rule.to_string())],
        )?;
        Ok(())
    }

    /// Receive the next message addressed to us (method call, signal, or
    /// a stray reply), waiting up to `timeout`. `Ok(None)` on timeout.
    pub fn recv_message(&mut self, timeout: Duration) -> Result<Option<Message>> {
        if let Some(message) = self.inbox.pop_front() {
            return Ok(Some(message));
        }
        self.read_message(timeout)
    }

    /// Read one framed message from the socket, waiting up to `timeout`.
    fn read_message(&mut self, timeout: Duration) -> Result<Option<Message>> {
        let deadline = Instant::now() + timeout;
        let mut chunk = [0u8; 8192];
        loop {
            if !self.buf.is_empty() {
                match Message::decode(&self.buf) {
                    Ok((message, consumed)) => {
                        self.buf.drain(..consumed);
                        return Ok(Some(message));
                    }
                    Err(dbus::Error::Truncated) => {
                        // Fail fast on declared lengths instead of
                        // buffering up to 128 MiB from a hostile peer
                        // before discovering the message is absurd.
                        if self.buf.len() >= 16 {
                            let endian = self.buf[0];
                            let read_u32 = |off: usize| -> u32 {
                                let b: [u8; 4] = self.buf[off..off + 4].try_into().unwrap();
                                if endian == b'B' {
                                    u32::from_be_bytes(b)
                                } else {
                                    u32::from_le_bytes(b)
                                }
                            };
                            let body_len = read_u32(4) as usize;
                            let header_len = read_u32(12) as usize;
                            if header_len > dbus::MAX_HEADER_LEN || body_len > dbus::MAX_MESSAGE_LEN
                            {
                                return Err(ClientError::Codec(dbus::Error::InvalidMessage(
                                    "declared message length implausible".into(),
                                )));
                            }
                        }
                        if self.buf.len() > dbus::MAX_MESSAGE_LEN {
                            return Err(ClientError::Codec(dbus::Error::InvalidMessage(
                                "message exceeds 128 MiB".into(),
                            )));
                        }
                        // Incomplete: fall through and read more.
                    }
                    Err(e) => return Err(ClientError::Codec(e)),
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            // >=1ms: zero timeval is EINVAL on macOS.
            self.stream
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(ClientError::Closed),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Ok(None)
                }
                Err(e) => return Err(ClientError::Io(e)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::thread;

    #[test]
    fn parse_addresses() {
        assert_eq!(
            parse_bus_addresses(
                "unix:path=/run/user/1000/bus,guid=0123456789abcdef0123456789abcdef"
            )
            .unwrap(),
            vec![BusAddress::UnixPath(PathBuf::from("/run/user/1000/bus"))]
        );
        assert_eq!(
            parse_bus_addresses(
                "unix:abstract=/tmp/dbus-XyZ,guid=0123456789abcdef0123456789abcdef"
            )
            .unwrap(),
            vec![BusAddress::UnixAbstract("/tmp/dbus-XyZ".into())]
        );
        // Percent-encoded path and multiple addresses.
        assert_eq!(
            parse_bus_addresses("unix:path=/tmp/a%20b;tcp:host=localhost,port=1234").unwrap(),
            vec![
                BusAddress::UnixPath(PathBuf::from("/tmp/a b")),
                BusAddress::Tcp {
                    host: "localhost".into(),
                    port: 1234
                },
            ]
        );
        assert!(parse_bus_addresses("").is_err());
        assert!(parse_bus_addresses("nonsense").is_err());
        assert!(parse_bus_addresses("unix:tmpdir=/tmp").is_err());
        assert!(parse_bus_addresses("tcp:host=x").is_err());
    }

    /// Minimal fake bus over a socketpair: auth, Hello (with a
    /// NameAcquired signal sent *before* the reply, to exercise the
    /// inbox), then one Echo call and one error reply.
    fn fake_bus(stream: UnixStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        // Auth: NUL + "AUTH EXTERNAL <hex>\r\n".
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).unwrap();
        assert_eq!(line[0], 0);
        assert!(String::from_utf8_lossy(&line).contains("AUTH EXTERNAL"));
        writer
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .unwrap();
        line.clear();
        reader.read_until(b'\n', &mut line).unwrap();
        assert_eq!(line, b"BEGIN\r\n");

        let mut buf = Vec::new();
        let mut next_message = |reader: &mut BufReader<UnixStream>| -> Message {
            loop {
                if !buf.is_empty() {
                    if let Ok((message, consumed)) = Message::decode(&buf) {
                        buf.drain(..consumed);
                        return message;
                    }
                }
                let mut chunk = [0u8; 4096];
                let n = reader.read(&mut chunk).unwrap();
                assert!(n > 0, "client closed early");
                buf.extend_from_slice(&chunk[..n]);
            }
        };

        // Hello.
        let hello = next_message(&mut reader);
        assert_eq!(hello.fields.member.as_deref(), Some("Hello"));
        let signal = Message::signal(
            1,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameAcquired",
            &[Value::String(":1.7".into())],
        )
        .unwrap();
        writer.write_all(&signal.encode().unwrap()).unwrap();
        let reply =
            Message::method_return(2, hello.serial, None, &[Value::String(":1.7".into())]).unwrap();
        writer.write_all(&reply.encode().unwrap()).unwrap();

        // Echo.
        let echo = next_message(&mut reader);
        assert_eq!(echo.fields.member.as_deref(), Some("Echo"));
        let args = echo.body_values().unwrap();
        let reply = Message::method_return(3, echo.serial, None, &args).unwrap();
        writer.write_all(&reply.encode().unwrap()).unwrap();

        // Boom -> error reply.
        let boom = next_message(&mut reader);
        let reply =
            Message::error(4, boom.serial, None, "org.example.Boom", "it went boom").unwrap();
        writer.write_all(&reply.encode().unwrap()).unwrap();
    }

    #[test]
    fn fake_bus_auth_hello_call_and_error() {
        let (client, server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || fake_bus(server));
        let mut conn = Connection::from_unix_stream(client).unwrap();
        assert_eq!(conn.unique_name(), ":1.7");
        assert_eq!(conn.guid(), "0123456789abcdef0123456789abcdef");

        // The NameAcquired signal queued during Hello comes out first.
        let queued = conn
            .recv_message(Duration::from_millis(100))
            .unwrap()
            .expect("queued signal");
        assert_eq!(queued.fields.member.as_deref(), Some("NameAcquired"));

        let values = conn
            .call(
                Some("org.example.Echo"),
                "/org/example",
                Some("org.example.Echo"),
                "Echo",
                &[Value::String("hello".into()), Value::Int32(42)],
            )
            .unwrap();
        assert_eq!(
            values,
            vec![Value::String("hello".into()), Value::Int32(42)]
        );

        let err = conn
            .call(Some("org.example.Echo"), "/org/example", None, "Boom", &[])
            .unwrap_err();
        match err {
            ClientError::Remote { name, message } => {
                assert_eq!(name, "org.example.Boom");
                assert_eq!(message, "it went boom");
            }
            other => panic!("expected Remote error, got {other:?}"),
        }
        handle.join().unwrap();
    }

    #[test]
    fn recv_timeout_is_none_not_error() {
        let (client, server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            // Auth + Hello only, then hold the connection open.
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut writer = server;
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).unwrap();
            writer
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .unwrap();
            line.clear();
            reader.read_until(b'\n', &mut line).unwrap();
            let mut buf = Vec::new();
            let hello = loop {
                if let Ok((message, _)) = Message::decode(&buf) {
                    break message;
                }
                let mut chunk = [0u8; 4096];
                let n = reader.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
            };
            let reply =
                Message::method_return(1, hello.serial, None, &[Value::String(":1.1".into())])
                    .unwrap();
            writer.write_all(&reply.encode().unwrap()).unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let mut conn = Connection::from_unix_stream(client).unwrap();
        assert!(conn
            .recv_message(Duration::from_millis(50))
            .unwrap()
            .is_none());
        handle.join().unwrap();
    }

    /// Real `dbus-daemon` session bus, when the binary is available.
    #[test]
    fn real_dbus_daemon_session_bus() {
        use std::process::{Child, Command, Stdio};
        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = match Command::new("dbus-daemon")
            .args(["--session", "--print-address=1", "--nofork"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => KillOnDrop(child),
            Err(_) => {
                eprintln!("dbus-daemon not available; skipping");
                return;
            }
        };
        let stdout = child.0.stdout.take().unwrap();
        let mut lines = BufReader::new(stdout).lines();
        let address = lines
            .next()
            .expect("dbus-daemon printed no address")
            .expect("reading dbus-daemon address");
        let addresses = parse_bus_addresses(&address).unwrap();
        let mut conn = Connection::connect_any(&addresses).unwrap();
        assert!(conn.unique_name().starts_with(':'));

        let names = conn
            .call(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "ListNames",
                &[],
            )
            .unwrap();
        match &names[0] {
            Value::Array { items, .. } => {
                assert!(items.contains(&Value::String("org.freedesktop.DBus".into())));
                assert!(items.contains(&Value::String(conn.unique_name().to_string())));
            }
            other => panic!("ListNames reply was {other:?}"),
        }

        // RequestName + a call to our own well-known name routed by the
        // daemon back to us (proves we can also *serve* on a real bus).
        let code = conn.request_name("org.crabbyfiles.TestEcho", 0).unwrap();
        assert_eq!(code, 1);
        conn.call_no_reply(
            Some("org.crabbyfiles.TestEcho"),
            "/org/crabbyfiles/TestEcho",
            Some("org.crabbyfiles.TestEcho"),
            "Ping",
            &[Value::String("ping".into())],
        )
        .unwrap();
        // Skip NameAcquired etc. until our Ping call arrives.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let message = conn
                .recv_message(Duration::from_millis(500))
                .unwrap()
                .expect("timed out waiting for routed Ping");
            if message.fields.member.as_deref() == Some("Ping") {
                assert_eq!(
                    message.body_values().unwrap(),
                    vec![Value::String("ping".into())]
                );
                break;
            }
            assert!(Instant::now() < deadline, "Ping never arrived");
        }
    }

    #[test]
    fn hostile_bus_addresses_rejected() {
        for bad in [
            "unix:path=relative/bus",
            "unix:path=/run/bus,path=/etc/passwd",
            "unix:abstract=",
            "unix:path=/run/bus,guid=xyz",
            "tcp:host=,port=1234",
            "tcp:host=example.com,port=0",
            "tcp:host=exa mple.com,port=1234",
            "unix:path=/run/%00bus",
            "unix:path",
            "nonce-tcp:host=x,port=1",
        ] {
            assert!(parse_bus_addresses(bad).is_err(), "{bad}");
        }
        assert!(parse_bus_addresses(&"unix:path=/x;".repeat(100)).is_err());
        assert!(parse_bus_addresses(&"x".repeat(MAX_ADDRESS_BYTES + 1)).is_err());
        // Errors never echo the address contents.
        let err = parse_bus_addresses("unix:path=relative/secret-token").unwrap_err();
        assert!(!format!("{err}").contains("secret-token"));
        assert!(parse_bus_addresses(
            "unix:path=/run/user/1000/bus,guid=0123456789abcdef0123456789abcdef"
        )
        .is_ok());
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    #[test]
    fn proof40_bus_address_ambiguity_and_canonical_port() {
        assert!(parse_bus_addresses("unix:path=/run/bus,abstract=/tmp/bus").is_err());
        assert!(parse_bus_addresses("unix:path=/run/bus,runtime=yes").is_err());
        assert!(parse_bus_addresses("tcp:host=localhost,port=+1234").is_err());
        assert!(parse_bus_addresses("tcp:host=localhost,port=01234").is_err());
        assert!(parse_bus_addresses("tcp:host=local\u{202e}host,port=1234").is_err());
        assert!(parse_bus_addresses("unix:path=/run/bus").is_ok());
        assert!(parse_bus_addresses("tcp:host=localhost,port=1234").is_ok());
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_bus_address_format_chars_refused() {
        // Percent-encoded invisible/format chars in any value, and
        // extended format chars in a tcp host, are refused.
        assert!(parse_bus_addresses("unix:path=/run/%e2%81%a1bus").is_err());
        assert!(parse_bus_addresses("unix:path=/run/\u{061c}bus").is_err());
        assert!(parse_bus_addresses("tcp:host=local\u{2061}host,port=1234").is_err());
        assert!(parse_bus_addresses("tcp:host=local\u{3164}host,port=1234").is_err());
        assert!(parse_bus_addresses("unix:path=/run/bus").is_ok());
    }
}

#[cfg(test)]
mod proof125_tests {
    use super::*;
    #[test]
    fn proof125_bus_address_canonical_parts() {
        // Padded / empty address parts and empty parameter pairs
        // are second spellings of the same endpoint.
        for bad in [
            " unix:path=/run/bus",
            "unix:path=/run/bus ",
            ";unix:path=/run/bus",
            "unix:path=/run/bus;",
            "unix:path=/run/bus,,guid=0123456789abcdef0123456789abcdef",
            "unix:path=/run/bus,",
            // Literal space in a value must be percent-encoded.
            "unix:path=/run/my bus",
            "unix:abstract=/tmp/my bus",
            // Guid is plain hex, not percent-escaped hex.
            "unix:path=/run/bus,guid=%30123456789abcdef0123456789abcdef",
        ] {
            assert!(parse_bus_addresses(bad).is_err(), "{bad:?}");
        }
        assert!(parse_bus_addresses("unix:path=/run/my%20bus").is_ok());
        assert!(
            parse_bus_addresses("unix:path=/run/bus,guid=0123456789abcdef0123456789abcdef").is_ok()
        );
    }
}
