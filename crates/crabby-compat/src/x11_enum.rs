//! Native X11/EWMH window enumerator (Leap 8): the in-guest
//! display-protocol enumerator the windows seam was missing.
//!
//! Until now the feed file was produced by piping an external
//! enumerator (`wmctrl -l`, `swaymsg`, `hyprctl`) through
//! [`crate::window_feed`]. This module speaks the X11 wire
//! protocol directly over the display's Unix socket — pure
//! std, no spawn, no libX11 — and reads the EWMH properties a
//! window manager maintains: `_NET_CLIENT_LIST` for the window
//! set, `_NET_ACTIVE_WINDOW` for focus (real focus, which
//! `wmctrl -l` cannot report), `_NET_WM_NAME`/`WM_NAME` for
//! titles. Hidden (minimized) windows and desktop/dock window
//! types are skipped, matching the Sway/Hyprland producers.
//!
//! Honesty rules:
//! - Local displays only (`:0`, `unix/:0`). A TCP display is
//!   refused by name, never silently dialled.
//! - `MIT-MAGIC-COOKIE-1` auth comes from `$XAUTHORITY` or
//!   `~/.Xauthority` (bounded regular-file read); the cookie
//!   is never printed or logged.
//! - No EWMH client list means the WM does not maintain one:
//!   that is an error naming the gap, not an empty desktop.
//! - Every read is bounded and timed; a hostile or broken
//!   server can refuse or stall the enumeration, never hang
//!   it or grow it without limit.
//! - Untitled windows are skipped (the protocol requires a
//!   title); titles are sanitized exactly like the piped
//!   producers.

use crate::guest_agent::MAX_WINDOWS;
use crate::guest_agent_daemon::GuestWindow;
use crate::window_feed::{sanitize_title, validate_windows};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Default per-read timeout for the X connection.
pub const DEFAULT_X11_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_XAUTHORITY_BYTES: usize = 1024 * 1024;
const MAX_SETUP_BYTES: usize = 1024 * 1024;
const MAX_TITLE_READ_BYTES: u32 = 4096;
const MAX_ATOM_LIST: u32 = 64;

// Predefined atoms (X11 protocol appendix).
#[cfg(test)]
const XA_ATOM: u32 = 4;
const XA_STRING: u32 = 31;
#[cfg(test)]
const XA_WINDOW: u32 = 33;
const XA_WM_NAME: u32 = 39;

const OP_INTERN_ATOM: u8 = 16;
const OP_GET_PROPERTY: u8 = 20;

/// A parsed local display name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X11Display {
    pub number: u32,
    pub screen: usize,
    pub socket: PathBuf,
}

/// Parse a `DISPLAY` value. Only local Unix-socket displays
/// (`:N`, `unix/:N`, optional `.screen`) are supported; a
/// named host would mean TCP, which this enumerator refuses
/// rather than dials.
pub fn parse_display(spec: &str) -> Result<X11Display, String> {
    // No trimming: surrounding whitespace/newline means the
    // value is not a DISPLAY spelling any session exports,
    // and silently accepting it hides a forged environment.
    if spec.trim() != spec {
        return Err(format!("DISPLAY {spec:?} has surrounding whitespace"));
    }
    if spec.is_empty() {
        return Err("DISPLAY is empty".into());
    }
    let (host, rest) = spec
        .split_once(':')
        .ok_or_else(|| format!("DISPLAY {spec:?} has no ':' separator"))?;
    if !host.is_empty() && host != "unix" && host != "unix/" {
        return Err(format!(
            "DISPLAY {spec:?} names host {host:?}; only local Unix-socket \
             displays (:N) are enumerated, TCP displays are refused"
        ));
    }
    let (number, screen) = match rest.split_once('.') {
        Some((n, s)) => (n, s),
        None => (rest, "0"),
    };
    // Canonical decimal: `+0`/`00` alias display 0 in a
    // spelling no X server exports.
    let canonical = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s.len() == 1 || !s.starts_with('0'))
    };
    if !canonical(number) {
        return Err(format!("DISPLAY {spec:?} has a non-numeric display number"));
    }
    let number: u32 = number
        .parse()
        .map_err(|_| format!("DISPLAY {spec:?} has a non-numeric display number"))?;
    if number > 999 {
        return Err(format!(
            "DISPLAY {spec:?} display number is implausibly large"
        ));
    }
    if !canonical(screen) {
        return Err(format!("DISPLAY {spec:?} has a non-numeric screen"));
    }
    let screen: usize = screen
        .parse()
        .map_err(|_| format!("DISPLAY {spec:?} has a non-numeric screen"))?;
    if screen > 63 {
        return Err(format!("DISPLAY {spec:?} screen is implausibly large"));
    }
    Ok(X11Display {
        number,
        screen,
        socket: PathBuf::from(format!("/tmp/.X11-unix/X{number}")),
    })
}

/// Read the `MIT-MAGIC-COOKIE-1` for `display_number` from an
/// Xauthority file. `Ok(None)` when the file is absent or has
/// no matching entry (the server may still accept the
/// connection); malformed or oversized files are errors, and
/// the cookie bytes are never included in any message.
pub fn read_xauthority_cookie(
    path: &Path,
    display_number: u32,
    hostname: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let bytes = match read_bounded_regular(path, MAX_XAUTHORITY_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    parse_xauthority(&bytes, display_number, hostname)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_xauthority(
    bytes: &[u8],
    display_number: u32,
    hostname: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    // Xauthority fields are big-endian CARD16 lengths.
    let mut pos = 0usize;
    let field = |bytes: &[u8], pos: &mut usize| -> Result<Vec<u8>, String> {
        if bytes.len() - *pos < 2 {
            return Err("truncated Xauthority entry".into());
        }
        let len = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]) as usize;
        *pos += 2;
        if bytes.len() - *pos < len {
            return Err("truncated Xauthority entry".into());
        }
        let out = bytes[*pos..*pos + len].to_vec();
        *pos += len;
        Ok(out)
    };
    let want_number = display_number.to_string();
    // The whole file is walked even after a match: a corrupt
    // tail or a second, conflicting cookie for the same
    // display means the file is torn or forged, and picking
    // the first match would hide that.
    let mut found: Option<Vec<u8>> = None;
    while pos < bytes.len() {
        if bytes.len() - pos < 2 {
            return Err("truncated Xauthority entry".into());
        }
        let family = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        pos += 2;
        let address = field(bytes, &mut pos)?;
        let number = field(bytes, &mut pos)?;
        let name = field(bytes, &mut pos)?;
        let data = field(bytes, &mut pos)?;
        // FamilyLocal (256) entries are keyed by hostname,
        // FamilyWild (65535) matches anything.
        let family_ok = family == 65535
            || (family == 256
                && match hostname {
                    Some(h) => address == h.as_bytes(),
                    None => true,
                });
        if family_ok && number == want_number.as_bytes() && name == b"MIT-MAGIC-COOKIE-1" {
            if data.is_empty() || data.len() > 64 {
                return Err("MIT-MAGIC-COOKIE-1 entry has an implausible length".into());
            }
            match &found {
                None => found = Some(data),
                Some(prev) if *prev == data => {}
                Some(_) => {
                    return Err("conflicting MIT-MAGIC-COOKIE-1 entries for this display".into())
                }
            }
        }
    }
    Ok(found)
}

fn read_bounded_regular(path: &Path, cap: usize) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nonblock())
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a regular file",
            ));
        }
        let mut buf = Vec::new();
        Read::by_ref(&mut file)
            .take(cap as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file over size cap",
            ));
        }
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, cap);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "X11 enumeration is Unix-only",
        ))
    }
}

#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    // O_NONBLOCK per platform (the crate is dependency-free):
    // Linux/Android 0o4000, macOS/BSD 0x0004. The Linux value
    // alone would be a different flag on macOS and a fifo
    // Xauthority/hostname path could block the open there.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o4000
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0x0004
    }
}

/// Enumerate windows on the display named by `spec` (a
/// `DISPLAY` value), reading auth from `$XAUTHORITY` or
/// `~/.Xauthority`.
#[cfg(unix)]
pub fn enumerate_x11_windows(spec: &str) -> Result<Vec<GuestWindow>, String> {
    let (mut conn, root) = connect_x11(spec)?;
    conn.enumerate(root)
}

/// Connect to the display named by `spec` (a `DISPLAY`
/// value), reading auth from `$XAUTHORITY` or
/// `~/.Xauthority`. Shared with the native clipboard client
/// (`crate::x11_clipboard`) so both speak to the display
/// with identical local-only/auth rules.
#[cfg(unix)]
pub(crate) fn connect_x11(spec: &str) -> Result<(XConn, u32), String> {
    let display = parse_display(spec)?;
    let auth_path = std::env::var_os("XAUTHORITY")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".Xauthority")));
    let hostname = read_bounded_regular(Path::new("/etc/hostname"), 256)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cookie = match &auth_path {
        Some(path) => read_xauthority_cookie(path, display.number, hostname.as_deref())?,
        None => None,
    };
    connect_x11_at(
        &display.socket,
        display.screen,
        cookie.as_deref(),
        DEFAULT_X11_TIMEOUT,
    )
}

#[cfg(not(unix))]
pub fn enumerate_x11_windows(_spec: &str) -> Result<Vec<GuestWindow>, String> {
    Err("X11 enumeration is only available on Unix guests".into())
}

/// Enumerate windows over an already-located X socket. Split
/// from [`enumerate_x11_windows`] so tests can point it at a
/// fixture server.
#[cfg(unix)]
pub fn enumerate_x11_windows_at(
    socket: &Path,
    screen: usize,
    cookie: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<GuestWindow>, String> {
    let (mut conn, root) = connect_x11_at(socket, screen, cookie, timeout)?;
    conn.enumerate(root)
}

/// Connect to an already-located X socket and complete the
/// setup handshake; returns the connection and the root
/// window of `screen`.
#[cfg(unix)]
pub(crate) fn connect_x11_at(
    socket: &Path,
    screen: usize,
    cookie: Option<&[u8]>,
    timeout: Duration,
) -> Result<(XConn, u32), String> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to X display {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("cannot set X read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("cannot set X write timeout: {e}"))?;
    let mut conn = XConn {
        stream,
        seq: 0,
        rid_base: 0,
        rid_mask: 0,
        rid_next: 0,
        pending: Vec::new(),
    };
    let root = conn.handshake(cookie, screen)?;
    Ok((conn, root))
}

#[cfg(unix)]
pub(crate) struct XConn {
    stream: UnixStream,
    seq: u32,
    rid_base: u32,
    rid_mask: u32,
    rid_next: u32,
    /// Bytes already read from the socket toward an
    /// incomplete message when a read timed out or failed.
    /// They belong at the head of the next read, so a
    /// mid-message timeout never misaligns the stream.
    pending: Vec<u8>,
}

/// A failed X read. `Timeout` is kept distinct so event
/// waits can report "nothing yet" and resume later on the
/// same (still aligned) stream.
#[cfg(unix)]
pub(crate) enum XReadError {
    Timeout,
    Other(String),
}

#[cfg(unix)]
impl From<XReadError> for String {
    fn from(err: XReadError) -> String {
        match err {
            XReadError::Timeout => "X read timed out".into(),
            XReadError::Other(message) => message,
        }
    }
}

/// Why a request failed. An aligned X error reply (the
/// server answered this exact request with an error, e.g.
/// BadWindow for a window that vanished) leaves the stream
/// aligned and may be skipped per-window during enumeration.
/// Everything else — sequence mismatch, oversized extra
/// length, timeout/partial read, closed connection, write
/// failure — is a transport/protocol failure: the stream can
/// no longer be trusted to be aligned, so it is fatal to the
/// whole operation and must never be skipped as if one
/// window merely vanished.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum XRequestError {
    XError(String),
    Fatal(String),
}

#[cfg(unix)]
impl XRequestError {
    pub(crate) fn message(self) -> String {
        match self {
            Self::XError(m) | Self::Fatal(m) => m,
        }
    }
    fn fatal(message: String) -> Self {
        Self::Fatal(message)
    }
}

#[cfg(unix)]
impl From<XReadError> for XRequestError {
    fn from(err: XReadError) -> Self {
        // Timeout/partial/closed: fatal, never skippable.
        Self::Fatal(err.into())
    }
}

/// One server message that is not a reply: the events the
/// selection protocol runs on, plus anything else by code.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum XEvent {
    SelectionClear {
        selection: u32,
    },
    SelectionRequest {
        requestor: u32,
        selection: u32,
        target: u32,
        property: u32,
    },
    SelectionNotify {
        selection: u32,
        target: u32,
        property: u32,
    },
    PropertyNotify {
        window: u32,
        atom: u32,
        state: u8,
    },
    Other(u8),
}

#[cfg(unix)]
impl XConn {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("X write failed: {e}"))
    }

    /// Fill `buf` completely. A timeout or failure part-way
    /// through stashes the bytes already read in `pending`,
    /// so retrying the read resumes the same message
    /// instead of parsing the remainder as a new one.
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), XReadError> {
        let mut filled = 0;
        if !self.pending.is_empty() {
            let take = self.pending.len().min(buf.len());
            buf[..take].copy_from_slice(&self.pending[..take]);
            self.pending.drain(..take);
            filled = take;
        }
        while filled < buf.len() {
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    self.pending.extend_from_slice(&buf[..filled]);
                    return Err(XReadError::Other("X read failed: connection closed".into()));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    self.pending.extend_from_slice(&buf[..filled]);
                    return Err(XReadError::Timeout);
                }
                Err(e) => {
                    self.pending.extend_from_slice(&buf[..filled]);
                    return Err(XReadError::Other(format!("X read failed: {e}")));
                }
            }
        }
        Ok(())
    }

    /// Connection setup; returns the root window of `screen`.
    fn handshake(&mut self, cookie: Option<&[u8]>, screen: usize) -> Result<u32, String> {
        let (name, data): (&[u8], &[u8]) = match cookie {
            Some(c) => (b"MIT-MAGIC-COOKIE-1", c),
            None => (b"", b""),
        };
        let mut req = Vec::with_capacity(12 + pad4(name.len()) + pad4(data.len()));
        req.push(b'l'); // little-endian
        req.push(0);
        req.extend_from_slice(&11u16.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&(name.len() as u16).to_le_bytes());
        req.extend_from_slice(&(data.len() as u16).to_le_bytes());
        req.extend_from_slice(&[0, 0]);
        req.extend_from_slice(name);
        req.resize(req.len() + pad4(name.len()) - name.len(), 0);
        req.extend_from_slice(data);
        req.resize(req.len() + pad4(data.len()) - data.len(), 0);
        self.write_all(&req)?;

        let mut head = [0u8; 8];
        self.read_exact(&mut head)?;
        let extra_len = u16::from_le_bytes([head[6], head[7]]) as usize * 4;
        if extra_len > MAX_SETUP_BYTES {
            return Err("X setup reply is implausibly large".into());
        }
        let mut extra = vec![0u8; extra_len];
        self.read_exact(&mut extra)?;
        match head[0] {
            1 => {
                let (root, rid_base, rid_mask) = parse_setup(&extra, screen)?;
                self.rid_base = rid_base;
                self.rid_mask = rid_mask;
                Ok(root)
            }
            0 => {
                let reason_len = head[1] as usize;
                let reason = String::from_utf8_lossy(&extra[..reason_len.min(extra.len())]);
                Err(format!("X display refused the connection: {reason}"))
            }
            2 => Err("X display requires further authentication".into()),
            other => Err(format!("X display sent unknown setup status {other}")),
        }
    }

    /// Send a request and return its 32-byte reply plus any
    /// additional data. Events interleaved before the reply
    /// are skipped (bounded); error replies are errors.
    pub(crate) fn request(&mut self, req: &[u8]) -> Result<(u8, Vec<u8>), String> {
        self.request_typed(req).map_err(XRequestError::message)
    }

    /// [`Self::request`] keeping the failure class: only an
    /// X error reply whose sequence matches this request is
    /// [`XRequestError::XError`] (aligned, skippable by the
    /// caller); a sequence mismatch, an oversized extra
    /// length, or a timeout/partial/failed read is
    /// [`XRequestError::Fatal`].
    pub(crate) fn request_typed(&mut self, req: &[u8]) -> Result<(u8, Vec<u8>), XRequestError> {
        self.seq = self.seq.wrapping_add(1);
        let want_seq = (self.seq & 0xffff) as u16;
        self.write_all(req).map_err(XRequestError::fatal)?;
        for _ in 0..1024 {
            let mut head = [0u8; 32];
            self.read_exact(&mut head)?;
            let seq = u16::from_le_bytes([head[2], head[3]]);
            // The high bit marks synthetic (SendEvent) events;
            // mask it so a synthetic GenericEvent is still
            // recognised and its extra payload skipped instead
            // of misaligning every following message.
            match head[0] & 0x7f {
                1 => {
                    if seq != want_seq {
                        return Err(XRequestError::fatal(format!(
                            "X reply sequence {seq} does not match request {want_seq}"
                        )));
                    }
                    let extra_len = extra_len(&head).ok_or_else(|| {
                        XRequestError::fatal("X reply is implausibly large".into())
                    })?;
                    let mut body = head.to_vec();
                    let start = body.len();
                    body.resize(start + extra_len, 0);
                    self.read_exact(&mut body[start..])?;
                    return Ok((head[1], body));
                }
                0 => {
                    if seq != want_seq {
                        return Err(XRequestError::fatal(format!(
                            "X error sequence {seq} does not match request {want_seq}"
                        )));
                    }
                    return Err(XRequestError::XError(format!(
                        "X error {} on request opcode {}",
                        head[1], head[10]
                    )));
                }
                35 => {
                    // GenericEvent: length field counts extra
                    // 4-byte units beyond the 32-byte head.
                    let extra_len = extra_len(&head).ok_or_else(|| {
                        XRequestError::fatal("X event is implausibly large".into())
                    })?;
                    let mut skip = vec![0u8; extra_len];
                    self.read_exact(&mut skip)?;
                }
                _ => {} // ordinary 32-byte event; skip
            }
        }
        Err(XRequestError::fatal(
            "X display sent over 1024 events without a reply".into(),
        ))
    }

    pub(crate) fn intern_atom(&mut self, name: &str) -> Result<u32, String> {
        self.intern_atom_mode(name, true)
    }

    /// InternAtom; `only_if_exists` false creates the atom
    /// (the selection client needs its property/target atoms
    /// to exist even on a fresh server).
    pub(crate) fn intern_atom_mode(
        &mut self,
        name: &str,
        only_if_exists: bool,
    ) -> Result<u32, String> {
        self.intern_atom_mode_typed(name, only_if_exists)
            .map_err(XRequestError::message)
    }

    fn intern_atom_mode_typed(
        &mut self,
        name: &str,
        only_if_exists: bool,
    ) -> Result<u32, XRequestError> {
        let mut req = Vec::with_capacity(8 + pad4(name.len()));
        req.push(OP_INTERN_ATOM);
        req.push(u8::from(only_if_exists));
        req.extend_from_slice(&(((8 + pad4(name.len())) / 4) as u16).to_le_bytes());
        req.extend_from_slice(&(name.len() as u16).to_le_bytes());
        req.extend_from_slice(&[0, 0]);
        req.extend_from_slice(name.as_bytes());
        req.resize(req.len() + pad4(name.len()) - name.len(), 0);
        let (_, body) = self.request_typed(&req)?;
        Ok(u32::from_le_bytes([body[8], body[9], body[10], body[11]]))
    }

    /// GetProperty bounded to `max_bytes` of value. Returns
    /// (format, type, value bytes); a missing property is
    /// format 0 with an empty value.
    pub(crate) fn get_property(
        &mut self,
        window: u32,
        property: u32,
        max_bytes: u32,
    ) -> Result<(u8, u32, Vec<u8>), String> {
        self.get_property_typed(window, property, max_bytes)
            .map_err(XRequestError::message)
    }

    fn get_property_typed(
        &mut self,
        window: u32,
        property: u32,
        max_bytes: u32,
    ) -> Result<(u8, u32, Vec<u8>), XRequestError> {
        let (format, ty, _bytes_after, value) =
            self.get_property_full_typed(window, property, max_bytes, 0, false)?;
        Ok((format, ty, value))
    }

    /// GetProperty with the delete flag and the reply's
    /// bytes-after count (how much value remains beyond the
    /// bound). The selection client needs both: delete to
    /// drive INCR transfers, bytes-after to refuse an
    /// over-cap value instead of truncating it.
    pub(crate) fn get_property_full(
        &mut self,
        window: u32,
        property: u32,
        max_bytes: u32,
        offset_bytes: u32,
        delete: bool,
    ) -> Result<(u8, u32, u32, Vec<u8>), String> {
        self.get_property_full_typed(window, property, max_bytes, offset_bytes, delete)
            .map_err(XRequestError::message)
    }

    fn get_property_full_typed(
        &mut self,
        window: u32,
        property: u32,
        max_bytes: u32,
        offset_bytes: u32,
        delete: bool,
    ) -> Result<(u8, u32, u32, Vec<u8>), XRequestError> {
        let mut req = Vec::with_capacity(24);
        req.push(OP_GET_PROPERTY);
        req.push(u8::from(delete));
        req.extend_from_slice(&6u16.to_le_bytes());
        req.extend_from_slice(&window.to_le_bytes());
        req.extend_from_slice(&property.to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes()); // AnyPropertyType
        req.extend_from_slice(&(offset_bytes / 4).to_le_bytes()); // long-offset
        req.extend_from_slice(&(max_bytes.div_ceil(4)).to_le_bytes());
        let (format, body) = self.request_typed(&req)?;
        let ty = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        let value_len = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
        let byte_len = match format {
            0 => 0,
            8 => value_len,
            16 => value_len * 2,
            32 => value_len * 4,
            other => {
                return Err(XRequestError::fatal(format!(
                    "X property has unknown format {other}"
                )))
            }
        };
        if byte_len > max_bytes as usize {
            return Err(XRequestError::fatal(
                "X property value exceeds the requested bound".into(),
            ));
        }
        if body.len() < 32 + byte_len {
            return Err(XRequestError::fatal("X property reply is truncated".into()));
        }
        let bytes_after = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);
        Ok((format, ty, bytes_after, body[32..32 + byte_len].to_vec()))
    }

    /// Allocate a resource id from the setup reply's
    /// base/mask (our own window for selection requests).
    pub(crate) fn alloc_id(&mut self) -> Result<u32, String> {
        if self.rid_mask == 0 {
            return Err("X display gave no resource id mask".into());
        }
        let id = self.rid_base | (self.rid_next & self.rid_mask);
        self.rid_next = self.rid_next.wrapping_add(1);
        if self.rid_next & !self.rid_mask != 0 && self.rid_next > self.rid_mask {
            return Err("X resource id space exhausted".into());
        }
        Ok(id)
    }

    pub(crate) fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), String> {
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("cannot set X read timeout: {e}"))
    }

    /// Send a request that has no reply (selection requests,
    /// property writes, owner changes). Errors still surface
    /// as error messages on the next read.
    pub(crate) fn send(&mut self, req: &[u8]) -> Result<(), String> {
        self.seq = self.seq.wrapping_add(1);
        self.write_all(req)
    }

    /// Read one event. A read timeout is reported as
    /// `Ok(None)` so bounded serve/wait loops can end on
    /// their own deadline; replies and errors here are
    /// protocol violations for the selection client (it
    /// never has a reply outstanding while waiting).
    pub(crate) fn read_event(&mut self) -> Result<Option<XEvent>, String> {
        let mut head = [0u8; 32];
        match self.read_exact(&mut head) {
            Ok(()) => {}
            // Partial bytes stay buffered in the connection,
            // so the next call resumes this same event.
            Err(XReadError::Timeout) => return Ok(None),
            Err(err) => return Err(err.into()),
        }
        let u32at =
            |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        match head[0] & 0x7f {
            0 => Err(format!(
                "X error {} on request opcode {}",
                head[1], head[10]
            )),
            1 => Err("X display sent an unexpected reply".into()),
            28 => Ok(Some(XEvent::PropertyNotify {
                window: u32at(4),
                atom: u32at(8),
                state: head[16],
            })),
            29 => Ok(Some(XEvent::SelectionClear {
                selection: u32at(12),
            })),
            30 => Ok(Some(XEvent::SelectionRequest {
                // Layout: time, owner, requestor, selection,
                // target, property.
                requestor: u32at(12),
                selection: u32at(16),
                target: u32at(20),
                property: u32at(24),
            })),
            31 => Ok(Some(XEvent::SelectionNotify {
                selection: u32at(12),
                target: u32at(16),
                property: u32at(20),
            })),
            35 => {
                // GenericEvent (synthetic bit already masked
                // above): skip its extra payload so the next
                // event stays aligned.
                let Some(extra_len) = extra_len(&head) else {
                    return Err("X event is implausibly large".into());
                };
                let mut skip = vec![0u8; extra_len];
                self.read_exact(&mut skip)?;
                Ok(Some(XEvent::Other(35)))
            }
            other => Ok(Some(XEvent::Other(other))),
        }
    }

    fn atom_list(&mut self, window: u32, property: u32) -> Result<Vec<u32>, XRequestError> {
        if property == 0 {
            return Ok(Vec::new());
        }
        let (format, _ty, value) = self.get_property_typed(window, property, MAX_ATOM_LIST * 4)?;
        if format != 32 {
            return Ok(Vec::new());
        }
        Ok(value
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect())
    }

    fn enumerate(&mut self, root: u32) -> Result<Vec<GuestWindow>, String> {
        let client_list = self.intern_atom("_NET_CLIENT_LIST")?;
        if client_list == 0 {
            return Err(
                "window manager does not maintain _NET_CLIENT_LIST (no EWMH window list)".into(),
            );
        }
        let active_atom = self.intern_atom("_NET_ACTIVE_WINDOW")?;
        let wm_name_atom = self.intern_atom("_NET_WM_NAME")?;
        let state_atom = self.intern_atom("_NET_WM_STATE")?;
        let hidden_atom = self.intern_atom("_NET_WM_STATE_HIDDEN")?;
        let type_atom = self.intern_atom("_NET_WM_WINDOW_TYPE")?;
        let desktop_atom = self.intern_atom("_NET_WM_WINDOW_TYPE_DESKTOP")?;
        let dock_atom = self.intern_atom("_NET_WM_WINDOW_TYPE_DOCK")?;

        let (format, _ty, value) =
            self.get_property(root, client_list, (MAX_WINDOWS as u32 + 64) * 4)?;
        if format != 32 {
            return Err(
                "window manager does not maintain _NET_CLIENT_LIST (no EWMH window list)".into(),
            );
        }
        let ids: Vec<u32> = value
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .filter(|id| *id != 0)
            .collect();
        if ids.len() > MAX_WINDOWS {
            return Err(format!(
                "window manager lists {} windows, over the {MAX_WINDOWS} cap",
                ids.len()
            ));
        }

        let active = if active_atom != 0 {
            let (format, _ty, value) = self.get_property(root, active_atom, 4)?;
            if format == 32 && value.len() == 4 {
                u32::from_le_bytes([value[0], value[1], value[2], value[3]])
            } else {
                0
            }
        } else {
            0
        };

        let mut windows = Vec::new();
        for id in ids {
            // A window can vanish mid-enumeration; its
            // property reads then get an X error reply
            // (BadWindow). That is a race, not a failure of
            // the whole list: skip it and keep the rest exact.
            // Only an aligned X error reply (BadWindow: the
            // window vanished) skips this window. A transport
            // or protocol failure (sequence mismatch,
            // oversized extra length, timeout/partial read)
            // means the stream is no longer trustworthy and
            // fails the whole enumeration — never a silently
            // truncated window list.
            let title = match self.window_title(id, wm_name_atom) {
                Ok(t) => t,
                Err(XRequestError::XError(_)) => continue,
                Err(XRequestError::Fatal(message)) => return Err(message),
            };
            let Some(title) = title else { continue };
            if hidden_atom != 0 {
                let hidden = match self.atom_list(id, state_atom) {
                    Ok(states) => states.contains(&hidden_atom),
                    Err(XRequestError::XError(_)) => false,
                    Err(XRequestError::Fatal(message)) => return Err(message),
                };
                if hidden {
                    continue;
                }
            }
            if type_atom != 0 {
                let types = match self.atom_list(id, type_atom) {
                    Ok(types) => types,
                    Err(XRequestError::XError(_)) => Vec::new(),
                    Err(XRequestError::Fatal(message)) => return Err(message),
                };
                if (desktop_atom != 0 && types.contains(&desktop_atom))
                    || (dock_atom != 0 && types.contains(&dock_atom))
                {
                    continue;
                }
            }
            windows.push(GuestWindow {
                id,
                title,
                focused: id == active && active != 0,
            });
        }
        validate_windows(windows)
    }

    fn window_title(
        &mut self,
        window: u32,
        wm_name_atom: u32,
    ) -> Result<Option<String>, XRequestError> {
        if wm_name_atom != 0 {
            let (format, _ty, value) =
                self.get_property_typed(window, wm_name_atom, MAX_TITLE_READ_BYTES)?;
            if format == 8 && !value.is_empty() {
                // _NET_WM_NAME is UTF8_STRING by spec; lossy
                // conversion keeps a broken title readable
                // instead of dropping the window.
                let text = String::from_utf8_lossy(&value);
                if let Some(title) = sanitize_title(&text) {
                    return Ok(Some(title));
                }
            }
        }
        let (format, ty, value) =
            self.get_property_typed(window, XA_WM_NAME, MAX_TITLE_READ_BYTES)?;
        if format == 8 && !value.is_empty() {
            // WM_NAME is STRING (Latin-1) unless typed
            // otherwise; map bytes 1:1 so nothing is lost.
            let text: String = if ty == XA_STRING {
                value.iter().map(|b| *b as char).collect()
            } else {
                String::from_utf8_lossy(&value).into_owned()
            };
            return Ok(sanitize_title(&text));
        }
        Ok(None)
    }
}

/// Extra payload length of a reply/GenericEvent head, in
/// bytes, or `None` when it overflows or exceeds the cap
/// (a fatal protocol error — the payload is never read).
#[cfg(unix)]
fn extra_len(head: &[u8; 32]) -> Option<usize> {
    let units = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    units.checked_mul(4).filter(|len| *len <= MAX_SETUP_BYTES)
}

fn pad4(len: usize) -> usize {
    len.div_ceil(4) * 4
}

/// Root window of `screen` from the setup reply body (the
/// bytes after the 8-byte head).
fn parse_setup(extra: &[u8], screen: usize) -> Result<(u32, u32, u32), String> {
    // Setup fixed part is 32 bytes: release, rid base/mask,
    // motion buffer, vendor len, max request len, roots,
    // formats, byte orders, scanline, keycodes, pad.
    if extra.len() < 32 {
        return Err("X setup reply is truncated".into());
    }
    let vendor_len = u16::from_le_bytes([extra[16], extra[17]]) as usize;
    let roots = extra[20] as usize;
    let formats = extra[21] as usize;
    if roots == 0 {
        return Err("X display reports no screens".into());
    }
    if screen >= roots {
        return Err(format!(
            "X display has {roots} screen(s); screen {screen} does not exist"
        ));
    }
    let roots_at = 32 + pad4(vendor_len) + formats * 8;
    let root_at = roots_at + screen * 40;
    if extra.len() < root_at + 4 {
        return Err("X setup reply is truncated".into());
    }
    let root = u32::from_le_bytes([
        extra[root_at],
        extra[root_at + 1],
        extra[root_at + 2],
        extra[root_at + 3],
    ]);
    let rid_base = u32::from_le_bytes([extra[4], extra[5], extra[6], extra[7]]);
    let rid_mask = u32::from_le_bytes([extra[8], extra[9], extra[10], extra[11]]);
    Ok((root, rid_base, rid_mask))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn display_parsing() {
        let d = parse_display(":0").unwrap();
        assert_eq!(d.number, 0);
        assert_eq!(d.screen, 0);
        assert_eq!(d.socket, PathBuf::from("/tmp/.X11-unix/X0"));
        let d = parse_display("unix/:2.1").unwrap();
        assert_eq!((d.number, d.screen), (2, 1));
        assert!(parse_display("otherhost:0").unwrap_err().contains("TCP"));
        assert!(parse_display("").is_err());
        assert!(parse_display(":x").is_err());
        assert!(parse_display("0").is_err());
    }

    #[test]
    fn xauthority_matching() {
        let entry = |family: u16, addr: &[u8], number: &[u8], name: &[u8], data: &[u8]| {
            let mut v = family.to_be_bytes().to_vec();
            for f in [addr, number, name, data] {
                v.extend_from_slice(&(f.len() as u16).to_be_bytes());
                v.extend_from_slice(f);
            }
            v
        };
        let mut bytes = entry(256, b"otherhost", b"0", b"MIT-MAGIC-COOKIE-1", b"wrong");
        bytes.extend(entry(
            256,
            b"guest",
            b"0",
            b"MIT-MAGIC-COOKIE-1",
            b"cookie0",
        ));
        bytes.extend(entry(65535, b"", b"1", b"MIT-MAGIC-COOKIE-1", b"cookie1"));
        assert_eq!(
            parse_xauthority(&bytes, 0, Some("guest")).unwrap(),
            Some(b"cookie0".to_vec())
        );
        assert_eq!(
            parse_xauthority(&bytes, 1, Some("guest")).unwrap(),
            Some(b"cookie1".to_vec())
        );
        assert_eq!(parse_xauthority(&bytes, 2, Some("guest")).unwrap(), None);
        assert!(parse_xauthority(&bytes[..5], 0, None).is_err());
    }

    /// Minimal fixture X server: setup reply with one screen,
    /// InternAtom from a fixed table, GetProperty from a fixed
    /// (window, property) map. Records the auth name/data the
    /// client offered.
    struct FakeX {
        atoms: Vec<(String, u32)>,
        props: Vec<((u32, u32), (u8, u32, Vec<u8>))>,
        root: u32,
        /// (window, property) reads answered with an aligned
        /// X error reply (BadWindow).
        error_props: Vec<(u32, u32)>,
        /// (window, property) reads answered with a reply
        /// whose sequence does not match the request.
        bad_seq_props: Vec<(u32, u32)>,
    }

    fn run_fake_x(
        listener: UnixListener,
        fake: FakeX,
    ) -> std::thread::JoinHandle<(Vec<u8>, Vec<u8>)> {
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut head = [0u8; 12];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(head[0], b'l');
            let name_len = u16::from_le_bytes([head[6], head[7]]) as usize;
            let data_len = u16::from_le_bytes([head[8], head[9]]) as usize;
            let mut auth = vec![0u8; pad4(name_len) + pad4(data_len)];
            stream.read_exact(&mut auth).unwrap();
            let auth_name = auth[..name_len].to_vec();
            let auth_data = auth[pad4(name_len)..pad4(name_len) + data_len].to_vec();

            // Setup success: 8-byte head + 32-byte setup +
            // vendor + 1 format + 1 root (40 bytes).
            let vendor = b"FakeX";
            let mut extra = vec![0u8; 32];
            extra[4..8].copy_from_slice(&0x400000u32.to_le_bytes()); // rid base
            extra[8..12].copy_from_slice(&0x1fffffu32.to_le_bytes()); // rid mask
            extra[16..18].copy_from_slice(&(vendor.len() as u16).to_le_bytes());
            extra[20] = 1; // roots
            extra[21] = 1; // formats
            extra.extend_from_slice(vendor);
            extra.resize(extra.len() + pad4(vendor.len()) - vendor.len(), 0);
            extra.extend_from_slice(&[0u8; 8]); // one pixmap format
            let mut root_rec = [0u8; 40];
            root_rec[0..4].copy_from_slice(&fake.root.to_le_bytes());
            extra.extend_from_slice(&root_rec);
            let mut reply = vec![1u8, 0];
            reply.extend_from_slice(&11u16.to_le_bytes());
            reply.extend_from_slice(&0u16.to_le_bytes());
            reply.extend_from_slice(&((extra.len() / 4) as u16).to_le_bytes());
            reply.extend_from_slice(&extra);
            stream.write_all(&reply).unwrap();

            let mut seq = 0u16;
            loop {
                let mut req_head = [0u8; 4];
                if stream.read_exact(&mut req_head).is_err() {
                    break;
                }
                seq = seq.wrapping_add(1);
                let len = u16::from_le_bytes([req_head[2], req_head[3]]) as usize * 4;
                let mut req = req_head.to_vec();
                req.resize(len, 0);
                stream.read_exact(&mut req[4..]).unwrap();
                let mut out = vec![0u8; 32];
                out[0] = 1;
                out[2..4].copy_from_slice(&seq.to_le_bytes());
                match req[0] {
                    OP_INTERN_ATOM => {
                        let name_len = u16::from_le_bytes([req[4], req[5]]) as usize;
                        let name = String::from_utf8_lossy(&req[8..8 + name_len]);
                        let atom = fake
                            .atoms
                            .iter()
                            .find(|(n, _)| n == &name)
                            .map(|(_, a)| *a)
                            .unwrap_or(0);
                        out[8..12].copy_from_slice(&atom.to_le_bytes());
                        stream.write_all(&out).unwrap();
                    }
                    OP_GET_PROPERTY => {
                        let window = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                        let property = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                        if fake.error_props.contains(&(window, property)) {
                            out[0] = 0; // X error reply, aligned
                            out[1] = 3; // BadWindow
                            out[10] = OP_GET_PROPERTY;
                            stream.write_all(&out).unwrap();
                            continue;
                        }
                        if fake.bad_seq_props.contains(&(window, property)) {
                            out[2..4].copy_from_slice(&seq.wrapping_add(99).to_le_bytes());
                            stream.write_all(&out).unwrap();
                            continue;
                        }
                        match fake
                            .props
                            .iter()
                            .find(|((w, p), _)| *w == window && *p == property)
                        {
                            Some((_, (format, ty, value))) => {
                                out[1] = *format;
                                out[8..12].copy_from_slice(&ty.to_le_bytes());
                                let units = match format {
                                    8 => value.len(),
                                    16 => value.len() / 2,
                                    32 => value.len() / 4,
                                    _ => 0,
                                };
                                out[16..20].copy_from_slice(&(units as u32).to_le_bytes());
                                let padded = pad4(value.len());
                                out[4..8].copy_from_slice(&((padded / 4) as u32).to_le_bytes());
                                out.extend_from_slice(value);
                                out.resize(32 + padded, 0);
                                stream.write_all(&out).unwrap();
                            }
                            None => {
                                out[1] = 0;
                                stream.write_all(&out).unwrap();
                            }
                        }
                    }
                    other => panic!("unexpected opcode {other}"),
                }
            }
            (auth_name, auth_data)
        })
    }

    fn u32s(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    #[test]
    fn enumerates_ewmh_windows_with_focus_and_skips() {
        let dir = std::env::temp_dir().join(format!("crabby-x11enum-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("X0");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        // Atoms: client list 100, active 101, wm name 102,
        // state 103, hidden 104, type 105, desktop 106, dock 107.
        let fake = FakeX {
            root: 0x100,
            atoms: vec![
                ("_NET_CLIENT_LIST".into(), 100),
                ("_NET_ACTIVE_WINDOW".into(), 101),
                ("_NET_WM_NAME".into(), 102),
                ("_NET_WM_STATE".into(), 103),
                ("_NET_WM_STATE_HIDDEN".into(), 104),
                ("_NET_WM_WINDOW_TYPE".into(), 105),
                ("_NET_WM_WINDOW_TYPE_DESKTOP".into(), 106),
                ("_NET_WM_WINDOW_TYPE_DOCK".into(), 107),
            ],
            props: vec![
                (
                    (0x100, 100),
                    (32, XA_WINDOW, u32s(&[0x201, 0x202, 0x203, 0x204])),
                ),
                ((0x100, 101), (32, XA_WINDOW, u32s(&[0x202]))),
                // 0x201: UTF-8 title. 0x202: WM_NAME fallback,
                // focused. 0x203: hidden. 0x204: desktop type.
                ((0x201, 102), (8, 999, "Editor — notes".as_bytes().to_vec())),
                ((0x202, XA_WM_NAME), (8, XA_STRING, b"Terminal".to_vec())),
                ((0x203, 102), (8, 999, b"Minimized".to_vec())),
                ((0x203, 103), (32, XA_ATOM, u32s(&[104]))),
                ((0x204, 102), (8, 999, b"Desktop".to_vec())),
                ((0x204, 105), (32, XA_ATOM, u32s(&[106]))),
            ],
            error_props: Vec::new(),
            bad_seq_props: Vec::new(),
        };
        let server = run_fake_x(listener, fake);
        let windows =
            enumerate_x11_windows_at(&socket, 0, Some(b"sekrit-cookie"), Duration::from_secs(5))
                .unwrap();
        assert_eq!(
            windows,
            vec![
                GuestWindow {
                    id: 0x201,
                    title: "Editor — notes".into(),
                    focused: false,
                },
                GuestWindow {
                    id: 0x202,
                    title: "Terminal".into(),
                    focused: true,
                },
            ]
        );
        drop(windows);
        // Closing the client ends the server loop.
        let (auth_name, auth_data) = server.join().unwrap();
        assert_eq!(auth_name, b"MIT-MAGIC-COOKIE-1");
        assert_eq!(auth_data, b"sekrit-cookie");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_client_list_is_an_honest_error() {
        let dir = std::env::temp_dir().join(format!("crabby-x11enum-none-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("X0");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let fake = FakeX {
            root: 0x100,
            atoms: vec![],
            props: vec![],
            error_props: Vec::new(),
            bad_seq_props: Vec::new(),
        };
        let server = run_fake_x(listener, fake);
        let err = enumerate_x11_windows_at(&socket, 0, None, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("_NET_CLIENT_LIST"), "{err}");
        let _ = server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pair_conn(timeout: Duration) -> (UnixStream, XConn) {
        let (peer, stream) = UnixStream::pair().unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        (
            peer,
            XConn {
                stream,
                seq: 0,
                rid_base: 0,
                rid_mask: 0,
                rid_next: 0,
                pending: Vec::new(),
            },
        )
    }

    fn head32(code: u8, seq: u16) -> [u8; 32] {
        let mut head = [0u8; 32];
        head[0] = code;
        head[2..4].copy_from_slice(&seq.to_le_bytes());
        head
    }

    #[test]
    fn request_masks_synthetic_and_skips_generic_extra() {
        let (mut peer, mut conn) = pair_conn(Duration::from_secs(5));
        // Synthetic ordinary event, then a synthetic
        // GenericEvent carrying 8 extra bytes, then the reply.
        let mut wire = Vec::new();
        wire.extend_from_slice(&head32(0x80 | 28, 0));
        let mut generic = head32(0x80 | 35, 0);
        generic[4..8].copy_from_slice(&2u32.to_le_bytes());
        wire.extend_from_slice(&generic);
        wire.extend_from_slice(&[0xaa; 8]);
        wire.extend_from_slice(&head32(1, 1));
        peer.write_all(&wire).unwrap();
        let (_format, body) = conn.request(&[OP_GET_PROPERTY, 0, 1, 0]).unwrap();
        assert_eq!(body.len(), 32);
        // read_event path: synthetic GenericEvent extra is
        // skipped there too, keeping the next event aligned.
        let mut wire = Vec::new();
        let mut generic = head32(0x80 | 35, 0);
        generic[4..8].copy_from_slice(&1u32.to_le_bytes());
        wire.extend_from_slice(&generic);
        wire.extend_from_slice(&[0xbb; 4]);
        let mut clear = head32(29, 0);
        clear[12..16].copy_from_slice(&0x1234u32.to_le_bytes());
        wire.extend_from_slice(&clear);
        peer.write_all(&wire).unwrap();
        assert_eq!(conn.read_event().unwrap(), Some(XEvent::Other(35)));
        assert_eq!(
            conn.read_event().unwrap(),
            Some(XEvent::SelectionClear { selection: 0x1234 })
        );
    }

    #[test]
    fn request_distinguishes_x_errors_from_fatal() {
        // Aligned X error reply: skippable class.
        let (mut peer, mut conn) = pair_conn(Duration::from_secs(5));
        let mut err = head32(0, 1);
        err[1] = 3; // BadWindow
        err[10] = OP_GET_PROPERTY;
        peer.write_all(&err).unwrap();
        assert!(matches!(
            conn.request_typed(&[OP_GET_PROPERTY, 0, 1, 0]),
            Err(XRequestError::XError(_))
        ));
        // X error with a mismatched sequence: fatal.
        let (mut peer, mut conn) = pair_conn(Duration::from_secs(5));
        peer.write_all(&head32(0, 9)).unwrap();
        assert!(matches!(
            conn.request_typed(&[OP_GET_PROPERTY, 0, 1, 0]),
            Err(XRequestError::Fatal(_))
        ));
        // Reply sequence mismatch: fatal.
        let (mut peer, mut conn) = pair_conn(Duration::from_secs(5));
        peer.write_all(&head32(1, 9)).unwrap();
        assert!(matches!(
            conn.request_typed(&[OP_GET_PROPERTY, 0, 1, 0]),
            Err(XRequestError::Fatal(_))
        ));
        // Oversized reply extra length: fatal, payload unread.
        let (mut peer, mut conn) = pair_conn(Duration::from_secs(5));
        let mut reply = head32(1, 1);
        reply[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        peer.write_all(&reply).unwrap();
        assert!(matches!(
            conn.request_typed(&[OP_GET_PROPERTY, 0, 1, 0]),
            Err(XRequestError::Fatal(_))
        ));
        // Oversized GenericEvent extra length: fatal.
        let (mut peer, mut conn) = pair_conn(Duration::from_secs(5));
        let mut generic = head32(35, 0);
        generic[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        peer.write_all(&generic).unwrap();
        assert!(matches!(
            conn.request_typed(&[OP_GET_PROPERTY, 0, 1, 0]),
            Err(XRequestError::Fatal(_))
        ));
        // Timeout on a partial head: fatal, never skippable.
        let (mut peer, mut conn) = pair_conn(Duration::from_millis(100));
        peer.write_all(&head32(1, 1)[..10]).unwrap();
        assert!(matches!(
            conn.request_typed(&[OP_GET_PROPERTY, 0, 1, 0]),
            Err(XRequestError::Fatal(_))
        ));
    }

    #[test]
    fn enumerate_skips_bad_window_but_not_protocol_failure() {
        let atoms = || {
            vec![
                ("_NET_CLIENT_LIST".to_string(), 100),
                ("_NET_ACTIVE_WINDOW".to_string(), 101),
                ("_NET_WM_NAME".to_string(), 102),
                ("_NET_WM_STATE".to_string(), 103),
                ("_NET_WM_STATE_HIDDEN".to_string(), 104),
                ("_NET_WM_WINDOW_TYPE".to_string(), 105),
                ("_NET_WM_WINDOW_TYPE_DESKTOP".to_string(), 106),
                ("_NET_WM_WINDOW_TYPE_DOCK".to_string(), 107),
            ]
        };
        let props = || {
            vec![
                ((0x100, 100), (32, XA_WINDOW, u32s(&[0x201, 0x202]))),
                ((0x201, 102), (8, 999, b"Gone".to_vec())),
                ((0x202, 102), (8, 999, b"Editor".to_vec())),
            ]
        };
        // 0x201 vanished: aligned BadWindow on its title read
        // skips it, the rest enumerate exactly.
        let dir =
            std::env::temp_dir().join(format!("crabby-x11enum-badwin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("X0");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = run_fake_x(
            listener,
            FakeX {
                root: 0x100,
                atoms: atoms(),
                props: props(),
                error_props: vec![(0x201, 102)],
                bad_seq_props: Vec::new(),
            },
        );
        let windows = enumerate_x11_windows_at(&socket, 0, None, Duration::from_secs(5)).unwrap();
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].id, 0x202);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
        // Same shape but a sequence mismatch on the title
        // read: fatal to the whole enumeration, not a skip.
        let dir =
            std::env::temp_dir().join(format!("crabby-x11enum-badseq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("X0");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = run_fake_x(
            listener,
            FakeX {
                root: 0x100,
                atoms: atoms(),
                props: props(),
                error_props: Vec::new(),
                bad_seq_props: vec![(0x201, 102)],
            },
        );
        let err = enumerate_x11_windows_at(&socket, 0, None, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("sequence"), "{err}");
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mid_event_timeout_resumes_the_same_event() {
        // A read timeout part-way through a 32-byte event
        // must not consume the partial bytes: the next
        // read_event resumes and parses the whole event.
        let (mut peer, stream) = UnixStream::pair().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut conn = XConn {
            stream,
            seq: 0,
            rid_base: 0,
            rid_mask: 0,
            rid_next: 0,
            pending: Vec::new(),
        };
        let mut event = [0u8; 32];
        event[0] = 29; // SelectionClear
        event[12..16].copy_from_slice(&0x1234u32.to_le_bytes());
        peer.write_all(&event[..10]).unwrap();
        assert_eq!(conn.read_event().unwrap(), None, "partial event times out");
        peer.write_all(&event[10..]).unwrap();
        assert_eq!(
            conn.read_event().unwrap(),
            Some(XEvent::SelectionClear { selection: 0x1234 }),
            "resumed event parses whole, stream still aligned"
        );
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_display_canonical_spelling() {
        for bad in [":+0", ":00", ":0.00", " :0", ":0\n", ":0 ", "unix/:01"] {
            assert!(parse_display(bad).is_err(), "{bad:?} accepted");
        }
        assert!(parse_display(":0").is_ok());
        assert!(parse_display("unix/:0.1").is_ok());
    }
    #[test]
    fn proof89_xauthority_whole_file_and_duplicate_cookie() {
        let entry = |family: u16, addr: &[u8], num: &[u8], data: &[u8]| {
            let mut v = family.to_be_bytes().to_vec();
            for f in [addr, num, b"MIT-MAGIC-COOKIE-1".as_slice(), data] {
                v.extend_from_slice(&(f.len() as u16).to_be_bytes());
                v.extend_from_slice(f);
            }
            v
        };
        let mut trailing = entry(65535, b"", b"0", b"cookie0");
        trailing.extend_from_slice(&[0x01, 0x00, 0x05]); // truncated tail entry
        assert!(
            parse_xauthority(&trailing, 0, None).is_err(),
            "corrupt tail after match accepted"
        );
        let mut dup = entry(65535, b"", b"0", b"cookie0");
        dup.extend(entry(65535, b"", b"0", b"cookieX"));
        assert!(
            parse_xauthority(&dup, 0, None).is_err(),
            "conflicting duplicate cookie accepted"
        );
        let mut same = entry(65535, b"", b"0", b"cookie0");
        same.extend(entry(65535, b"", b"0", b"cookie0"));
        assert_eq!(
            parse_xauthority(&same, 0, None).unwrap(),
            Some(b"cookie0".to_vec())
        );
    }
}
