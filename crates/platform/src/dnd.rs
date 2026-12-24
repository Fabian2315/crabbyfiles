//! Drag-and-drop protocol logic (XDND on X11; same shapes reused elsewhere).
//! Pure functions: URI-list encode/parse, action negotiation. No display needed.

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropAction {
    Copy,
    Move,
    Link,
    Ask,
    Private,
}

impl DropAction {
    pub fn xdnd_atom_name(self) -> &'static str {
        match self {
            DropAction::Copy => "XdndActionCopy",
            DropAction::Move => "XdndActionMove",
            DropAction::Link => "XdndActionLink",
            DropAction::Ask => "XdndActionAsk",
            DropAction::Private => "XdndActionPrivate",
        }
    }
    pub fn from_xdnd_atom_name(name: &str) -> Option<Self> {
        match name {
            "XdndActionCopy" => Some(DropAction::Copy),
            "XdndActionMove" => Some(DropAction::Move),
            "XdndActionLink" => Some(DropAction::Link),
            "XdndActionAsk" => Some(DropAction::Ask),
            "XdndActionPrivate" => Some(DropAction::Private),
            _ => None,
        }
    }
}

/// XDND protocol version we speak (XdndAware property value).
pub const XDND_VERSION: u32 = 5;
/// MIME types we accept for file drops, in preference order.
pub const ACCEPTED_TYPES: [&str; 2] = ["text/uri-list", "text/plain"];
/// MIME types we offer when dragging files out. Exactly three, so they
/// fit inline in XdndEnter without an XdndTypeList property (we still
/// set the property for targets that look there).
pub const OFFERED_TYPES: [&str; 3] = ["text/uri-list", "text/plain;charset=utf-8", "text/plain"];
/// Actions we offer when dragging out (XdndActionList contents).
/// Copy only for now: a Move drop would oblige the source to delete
/// the originals, which we don't do yet.
pub const OFFERED_ACTIONS: [DropAction; 1] = [DropAction::Copy];

/// Caps for drop payloads from another process: a uri-list is a
/// handful of paths, never an unbounded stream.
pub const MAX_DROP_PATHS: usize = 4096;
pub const MAX_URI_LIST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DROP_PATH_BYTES: usize = 32 * 1024;
/// Cap on a mime string stored from a peer (Wayland target event).
pub const MAX_MIME_BYTES: usize = 256;

pub fn accepts_type(mime: &str) -> bool {
    // Mime types are case-insensitive and may carry one
    // parameter (`text/plain;charset=utf-8`). The essence is
    // exact (a padded spelling is a different offer, proof149)
    // and the only parameter we can honour is a utf-8 charset:
    // a foreign/malformed charset must not be decoded as the
    // UTF-8 payload we read.
    let mut parts = mime.split(';');
    let essence = parts.next().unwrap_or("");
    if !ACCEPTED_TYPES
        .iter()
        .any(|t| t.eq_ignore_ascii_case(essence))
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(param) => {
            if parts.next().is_some() {
                return false;
            }
            let param = param.strip_prefix(' ').unwrap_or(param);
            let Some((name, value)) = param.split_once('=') else {
                return false;
            };
            name.eq_ignore_ascii_case("charset") && value.eq_ignore_ascii_case("utf-8")
        }
    }
}

// ---- XDND ClientMessage codecs -------------------------------------------
//
// All XDND messages are format-32 ClientMessages with five longs. The
// helpers below encode/decode the `data.l[]` payloads; window/atom ids
// travel as plain integers so this stays display-free and testable.

/// XdndEnter data: source window, version in the top byte of l[1] with
/// bit 0 set when more than three types are offered (full list then in
/// the source's XdndTypeList property), then up to three type atoms.
pub fn xdnd_enter_data(source: u64, version: u32, type_atoms: &[u64]) -> [i64; 5] {
    let mut data = [0i64; 5];
    data[0] = source as i64;
    data[1] = ((version.min(XDND_VERSION) as i64) << 24) | i64::from(type_atoms.len() > 3);
    for (slot, atom) in data[2..5].iter_mut().zip(type_atoms.iter()) {
        *slot = *atom as i64;
    }
    data
}

/// Parse XdndEnter data into (source, version, inline type atoms,
/// has_type_list_property).
pub fn parse_xdnd_enter(data: &[i64; 5]) -> (u64, u32, Vec<u64>, bool) {
    let version = ((data[1] >> 24) & 0xff) as u32;
    let types = data[2..5]
        .iter()
        .filter(|&&t| t != 0)
        .map(|&t| t as u64)
        .collect();
    (data[0] as u64, version, types, data[1] & 1 != 0)
}

/// Pack root coordinates for XdndPosition l[2]: x in the high half.
pub fn pack_position(x: i32, y: i32) -> i64 {
    (((x as i64) & 0xffff) << 16) | ((y as i64) & 0xffff)
}

pub fn unpack_position(packed: i64) -> (i32, i32) {
    // Coordinates are signed 16-bit halves.
    let x = ((packed >> 16) & 0xffff) as u16 as i16 as i32;
    let y = (packed & 0xffff) as u16 as i16 as i32;
    (x, y)
}

/// XdndPosition data: source, reserved, packed root coords, timestamp,
/// suggested action atom.
pub fn xdnd_position_data(
    source: u64,
    x: i32,
    y: i32,
    timestamp: u64,
    action_atom: u64,
) -> [i64; 5] {
    [
        source as i64,
        0,
        pack_position(x, y),
        timestamp as i64,
        action_atom as i64,
    ]
}

/// Decoded XdndStatus (target → source reply to XdndPosition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdndStatus {
    pub target: u64,
    pub accept: bool,
    /// Target wants another XdndPosition when the pointer leaves `rect`.
    pub want_position: bool,
    /// Rectangle (root coords) inside which no new Position is needed.
    pub rect: (i32, i32, u32, u32),
    pub action_atom: u64,
}

pub fn parse_xdnd_status(data: &[i64; 5]) -> XdndStatus {
    let (x, y) = unpack_position(data[2]);
    let (w, h) = unpack_position(data[3]);
    XdndStatus {
        target: data[0] as u64,
        accept: data[1] & 1 != 0,
        want_position: data[1] & 2 != 0,
        rect: (x, y, w.max(0) as u32, h.max(0) as u32),
        action_atom: data[4] as u64,
    }
}

/// XdndStatus data (we are the target).
pub fn xdnd_status_data(target: u64, accept: bool, action_atom: u64) -> [i64; 5] {
    // want_position=1, empty rect: source sends Position on every move.
    [
        target as i64,
        i64::from(accept) | 2,
        0,
        0,
        action_atom as i64,
    ]
}

/// XdndDrop data: source, reserved, timestamp.
pub fn xdnd_drop_data(source: u64, timestamp: u64) -> [i64; 5] {
    [source as i64, 0, timestamp as i64, 0, 0]
}

/// XdndFinished data: target, success flag, performed action atom.
pub fn xdnd_finished_data(target: u64, success: bool, action_atom: u64) -> [i64; 5] {
    [target as i64, i64::from(success), action_atom as i64, 0, 0]
}

pub fn parse_xdnd_finished(data: &[i64; 5]) -> (u64, bool, u64) {
    (data[0] as u64, data[1] & 1 != 0, data[2] as u64)
}

/// Choose an action: prefer the source's suggested action if we support it,
/// else Copy. Ctrl forces Copy, Shift forces Move (common convention).
pub fn negotiate_action(suggested: Option<DropAction>, ctrl: bool, shift: bool) -> DropAction {
    if shift {
        return DropAction::Move;
    }
    if ctrl {
        return DropAction::Copy;
    }
    match suggested {
        Some(a @ (DropAction::Copy | DropAction::Move | DropAction::Link)) => a,
        _ => DropAction::Copy,
    }
}

/// Strict percent-decoding: malformed escapes, non-UTF-8 results
/// and decoded NUL/control characters reject the whole path
/// instead of lossily inventing a different one (a path with an
/// embedded NUL or newline must never reach file operations).
pub(crate) fn is_format_char(c: char) -> bool {
    // Canonical extended set (proof93/94/95 parity): the narrower
    // list let Mongolian separators, Hangul fillers, deprecated
    // formats, tag chars and variation-selector supplement spoof
    // an identity past this check.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.chars().any(|c| c.is_control() || is_format_char(c)) {
        return None;
    }
    Some(decoded)
}

fn percent_encode_path(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parse a `text/uri-list` payload into local paths. Comments (#) and
/// non-file URIs are skipped; `file://host/path` with empty/localhost host ok.
pub fn parse_uri_list(data: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if data.len() > MAX_URI_LIST_BYTES {
        return out;
    }
    for line in data.lines() {
        if out.len() >= MAX_DROP_PATHS {
            break;
        }
        let line = line.trim_end_matches('\r');
        // Padded lines are not canonical uri-list entries.
        if line != line.trim() {
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.len() > MAX_DROP_PATH_BYTES {
            continue;
        }
        // Raw query/fragment markers are not part of a file path;
        // a real `?`/`#` in a name arrives percent-encoded.
        if line.contains(['?', '#']) && !line.starts_with('#') {
            continue;
        }
        let lower = line.get(..7).map(str::to_ascii_lowercase);
        if lower.as_deref() == Some("file://") {
            let rest = &line[7..];
            // Host must be empty or exactly `localhost` followed by
            // `/` — `file://localhostevil/x` is a remote host, not
            // a local path (the old prefix strip turned it into the
            // relative path `evil/x`).
            let path = if rest.starts_with('/') {
                rest
            } else if rest.len() > 9
                && rest
                    .get(..9)
                    .is_some_and(|h| h.eq_ignore_ascii_case("localhost"))
                && rest.as_bytes()[9] == b'/'
            {
                &rest[9..]
            } else if cfg!(windows) {
                // file://server/share is a UNC path on Windows.
                match rest.split_once('/') {
                    Some((host, tail)) if !host.is_empty() => {
                        if let Some(decoded) = percent_decode(&format!("{host}/{tail}")) {
                            if decoded.len() <= MAX_DROP_PATH_BYTES {
                                let p =
                                    PathBuf::from(format!("\\\\{}", decoded.replace('/', "\\")));
                                if !out.contains(&p) {
                                    out.push(p);
                                }
                            }
                        }
                        continue;
                    }
                    _ => continue,
                }
            } else {
                continue; // remote host
            };
            if let Some(decoded) = percent_decode(path) {
                // `//host/share` (raw or %2F-encoded) is a UNC /
                // remote shape smuggled past the empty-host check,
                // never a local path.
                if decoded.starts_with('/')
                    && !decoded.starts_with("//")
                    && decoded.len() <= MAX_DROP_PATH_BYTES
                {
                    // /C:/... is a Windows drive path in URI form.
                    let b = decoded.as_bytes();
                    if b.len() >= 4
                        && b[1].is_ascii_alphabetic()
                        && (b[2] == b':' || b[2] == b'|')
                        && b[3] == b'/'
                    {
                        let p = PathBuf::from(format!(
                            "{}:{}",
                            b[1] as char,
                            decoded[3..].replace('/', "\\")
                        ));
                        if !out.contains(&p) {
                            out.push(p);
                        }
                    } else {
                        let p = PathBuf::from(decoded);
                        if !out.contains(&p) {
                            out.push(p);
                        }
                    }
                }
            }
        } else if ((line.starts_with('/') && (cfg!(windows) || !line.starts_with("//")))
            || (cfg!(windows)
                && (line.starts_with("\\\\")
                    || (line.len() >= 3
                        && line.as_bytes()[0].is_ascii_alphabetic()
                        && line.as_bytes()[1] == b':'
                        && matches!(line.as_bytes()[2], b'\\' | b'/')))))
            && !line.chars().any(|c| c.is_control() || is_format_char(c))
        {
            let p = PathBuf::from(line); // plain path fallback (text/plain)
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Encode local paths as a `text/uri-list` payload (CRLF separated).
pub fn encode_uri_list(paths: &[PathBuf]) -> String {
    let mut out = String::new();
    // Only absolute paths can round-trip as file URIs; a relative
    // path would encode as `file://relative`, which receivers
    // (correctly) read as a remote host. Skip those, NUL-bearing
    // and oversize entries, and cap the list.
    for p in paths.iter().take(MAX_DROP_PATHS) {
        // Non-UTF-8 paths would lossy-rewrite to a different file
        // identity; control/format chars encode into entries a
        // strict receiver (including ours) refuses. Skip both.
        let Some(text) = p.to_str() else { continue };
        if !p.is_absolute()
            || text.len() > MAX_DROP_PATH_BYTES
            || text.chars().any(|c| c.is_control() || is_format_char(c))
        {
            continue;
        }
        // Windows shapes: C:\\a b -> file:///C:/a%20b and
        // \\\\srv\\share -> file://srv/share. Percent-encoding the
        // raw text would bury the drive colon/backslashes as
        // %3A/%5C and no receiver could read it back.
        let uri_path = if let Some(rest) = text.strip_prefix("\\\\") {
            percent_encode_path(&rest.replace('\\', "/"))
        } else if text.len() >= 3
            && text.as_bytes()[0].is_ascii_alphabetic()
            && text.as_bytes()[1] == b':'
            && matches!(text.as_bytes()[2], b'\\' | b'/')
        {
            format!("/{}", percent_encode_path(&text.replace('\\', "/")))
        } else {
            percent_encode_path(&text)
        };
        if out.len() + uri_path.len() + 9 > MAX_URI_LIST_BYTES {
            break;
        }
        out.push_str("file://");
        out.push_str(&uri_path);
        out.push_str("\r\n");
    }
    out
}

// ---- Drag-out capability / start outcome ----------------------------------
//
// `start_file_drag` used to return a bare `bool`, so the app reported
// every failure -- empty selection, button already released, pointer
// grab refused, compositor without a data device, backend with no
// drag source at all -- as "not supported on this platform". These
// types keep the three cases apart so the UI (and tests) can say
// which one actually happened. Only `Unsupported` means the protocol
// is unavailable; `Rejected` means it exists but this attempt could
// not start, and retrying with the button held may work.

/// Protocol a backend uses to drag files out to other applications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DragProtocol {
    /// XDND (X11, incl. XWayland).
    Xdnd,
    /// `wl_data_device.start_drag` (native Wayland).
    WaylandDataDevice,
    /// `NSDraggingSession` (macOS).
    NsDraggingSession,
    /// OLE `DoDragDrop` with an `IDropSource`/`IDataObject`
    /// (Windows; `CF_HDROP` + `FileGroupDescriptorW`).
    OleDoDragDrop,
}

impl DragProtocol {
    pub fn label(self) -> &'static str {
        match self {
            DragProtocol::Xdnd => "XDND",
            DragProtocol::WaylandDataDevice => "wl_data_device",
            DragProtocol::NsDraggingSession => "NSDraggingSession",
            DragProtocol::OleDoDragDrop => "OLE DoDragDrop",
        }
    }
}

/// Whether this backend/session can drag files out at all, and with
/// which actions. Queried before a drag starts so callers never have
/// to guess from a failed attempt. `actions` is what we offer the
/// target; today every backend offers Copy only (a Move drop would
/// oblige the source to delete the originals, which we do not do).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DragOutSupport {
    Supported {
        protocol: DragProtocol,
        actions: &'static [DropAction],
    },
    Unsupported {
        reason: &'static str,
    },
}

impl DragOutSupport {
    pub fn is_supported(&self) -> bool {
        matches!(self, DragOutSupport::Supported { .. })
    }
    pub fn protocol(&self) -> Option<DragProtocol> {
        match self {
            DragOutSupport::Supported { protocol, .. } => Some(*protocol),
            DragOutSupport::Unsupported { .. } => None,
        }
    }
    /// One-line honest description, for status text and diagnostics.
    pub fn describe(&self) -> String {
        match self {
            DragOutSupport::Supported { protocol, actions } => {
                let names: Vec<String> = actions.iter().map(|a| format!("{a:?}")).collect();
                format!("drag-out via {} ({})", protocol.label(), names.join(", "))
            }
            DragOutSupport::Unsupported { reason } => {
                format!("drag-out unsupported: {reason}")
            }
        }
    }
}

/// Outcome of one `start_file_drag` attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DragStartOutcome {
    /// The platform took the drag over; completion arrives as
    /// `Event::DragFinished` (the X11 and Windows backends run
    /// modally, so their `DragFinished` is already queued when
    /// this returns).
    Started { protocol: DragProtocol },
    /// No drag-out protocol is available in this backend/session.
    Unsupported { reason: &'static str },
    /// The protocol exists but this attempt could not start
    /// (nothing to drag, button released, grab/serial refused...).
    Rejected { reason: &'static str },
}

impl DragStartOutcome {
    pub fn started(&self) -> bool {
        matches!(self, DragStartOutcome::Started { .. })
    }
    pub fn is_unsupported(&self) -> bool {
        matches!(self, DragStartOutcome::Unsupported { .. })
    }
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            DragStartOutcome::Started { .. } => None,
            DragStartOutcome::Unsupported { reason } | DragStartOutcome::Rejected { reason } => {
                Some(reason)
            }
        }
    }
}

// ---- Wayland data-device drag source model --------------------------------
//
// `wl_data_source` events for a drag (wl_data_device v1-v3):
// `target(mime?)` as the pointer crosses targets, `action(bits)` and
// `dnd_drop_performed` / `dnd_finished` from v3, `send(mime, fd)`
// when a target actually takes the data, and `cancelled` when the
// source dies. Pre-v3 compositors have no drop_performed/finished:
// a successful drop is reported as `cancelled` after `send`, so
// "cancelled" alone does not mean the user cancelled. This model
// resolves exactly one accepted/rejected verdict per drag and
// rejects out-of-order events instead of double-reporting.

/// `wl_data_device_manager.dnd_action` bits.
pub const WAYLAND_ACTION_COPY: u32 = 1;
pub const WAYLAND_ACTION_MOVE: u32 = 2;
pub const WAYLAND_ACTION_ASK: u32 = 4;

/// Encode offered actions as `wl_data_source.set_actions` bits.
/// Link/Private have no Wayland equivalent and contribute nothing.
pub fn wayland_action_bits(actions: &[DropAction]) -> u32 {
    actions.iter().fold(0, |bits, action| {
        bits | match action {
            DropAction::Copy => WAYLAND_ACTION_COPY,
            DropAction::Move => WAYLAND_ACTION_MOVE,
            DropAction::Ask => WAYLAND_ACTION_ASK,
            DropAction::Link | DropAction::Private => 0,
        }
    })
}

/// Decode a single-action bitmask (`wl_data_source.action` /
/// `wl_data_offer.action` carry exactly one action, or 0 for none).
/// Zero, multi-bit and unknown values decode to `None`.
pub fn wayland_action_from_bits(bits: u32) -> Option<DropAction> {
    match bits {
        WAYLAND_ACTION_COPY => Some(DropAction::Copy),
        WAYLAND_ACTION_MOVE => Some(DropAction::Move),
        WAYLAND_ACTION_ASK => Some(DropAction::Ask),
        _ => None,
    }
}

/// The action a target should pick: its preferred action when both
/// sides allow it, else Copy, then Move, then Ask from the
/// intersection of source-offered and target-accepted bits.
pub fn negotiate_wayland_action(
    source_bits: u32,
    target_bits: u32,
    preferred_bits: u32,
) -> Option<DropAction> {
    let both = source_bits & target_bits;
    if let Some(preferred) = wayland_action_from_bits(preferred_bits) {
        if both & preferred_bits != 0 {
            return Some(preferred);
        }
    }
    [WAYLAND_ACTION_COPY, WAYLAND_ACTION_MOVE, WAYLAND_ACTION_ASK]
        .into_iter()
        .find(|bit| both & bit != 0)
        .and_then(wayland_action_from_bits)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaylandDragPhase {
    /// Source created, no target has accepted a mime yet.
    Offered,
    /// A target accepted a mime (pointer over a willing target).
    Targeted,
    /// `dnd_drop_performed`: dropped; target is finishing.
    DropPerformed,
    /// `dnd_finished`: target completed the drop.
    Finished,
    /// `cancelled`: source invalidated (see verdict rules above).
    Cancelled,
}

/// State of one outgoing Wayland drag. Feed it `wl_data_source`
/// events; the terminal events return the single verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaylandDragSource {
    phase: WaylandDragPhase,
    target_mime: Option<String>,
    action: Option<DropAction>,
    sent: bool,
}

impl Default for WaylandDragSource {
    fn default() -> Self {
        Self::new()
    }
}

impl WaylandDragSource {
    pub fn new() -> Self {
        Self {
            phase: WaylandDragPhase::Offered,
            target_mime: None,
            action: None,
            sent: false,
        }
    }
    pub fn phase(&self) -> WaylandDragPhase {
        self.phase
    }
    pub fn target_mime(&self) -> Option<&str> {
        self.target_mime.as_deref()
    }
    pub fn action(&self) -> Option<DropAction> {
        self.action
    }
    /// Whether a target has actually requested the payload (`send`).
    pub fn sent(&self) -> bool {
        self.sent
    }
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.phase,
            WaylandDragPhase::Finished | WaylandDragPhase::Cancelled
        )
    }
    /// `target(mime)`: `Some` = willing target, `None` = none.
    /// Ignored (returns false) once dropped or terminal.
    pub fn on_target(&mut self, mime: Option<&str>) -> bool {
        if !matches!(
            self.phase,
            WaylandDragPhase::Offered | WaylandDragPhase::Targeted
        ) {
            return false;
        }
        // A peer-supplied mime is stored verbatim; cap it and
        // refuse control characters rather than echoing them into
        // logs/UI later.
        let mime = mime.filter(|m| {
            m.len() <= MAX_MIME_BYTES && !m.chars().any(|c| c.is_control() || is_format_char(c))
        });
        self.target_mime = mime.map(str::to_owned);
        self.phase = if mime.is_some() {
            WaylandDragPhase::Targeted
        } else {
            WaylandDragPhase::Offered
        };
        true
    }
    /// `action(bits)` (v3): the action the target will perform.
    pub fn on_action(&mut self, bits: u32) -> bool {
        if self.is_terminal() || self.phase == WaylandDragPhase::DropPerformed {
            return false;
        }
        self.action = wayland_action_from_bits(bits);
        true
    }
    /// `send(mime, fd)`: a target took the payload. Valid before
    /// and after `dnd_drop_performed` (targets receive after drop).
    pub fn on_send(&mut self) -> bool {
        if self.is_terminal() {
            return false;
        }
        self.sent = true;
        true
    }
    /// `dnd_drop_performed` (v3). Not yet a verdict: the target may
    /// still fail, which arrives as `cancelled` instead of
    /// `dnd_finished`.
    pub fn on_drop_performed(&mut self) -> bool {
        if !matches!(
            self.phase,
            WaylandDragPhase::Offered | WaylandDragPhase::Targeted
        ) {
            return false;
        }
        self.phase = WaylandDragPhase::DropPerformed;
        true
    }
    /// `dnd_finished` (v3): the drop completed. Returns the verdict,
    /// or `None` if a verdict was already given.
    pub fn on_finished(&mut self) -> Option<bool> {
        if self.is_terminal() {
            return None;
        }
        // `dnd_finished` without a drop or a send is a protocol
        // violation by the compositor/target; report it as not
        // accepted instead of claiming a drop that never happened.
        let accepted = self.sent || self.phase == WaylandDragPhase::DropPerformed;
        self.phase = WaylandDragPhase::Finished;
        Some(accepted)
    }
    /// `cancelled`: accepted only when the payload was already
    /// delivered (`send` seen, the pre-v3 success signal) or the
    /// drop was performed; otherwise the drag truly was cancelled
    /// or rejected. Returns the verdict once.
    pub fn on_cancelled(&mut self) -> Option<bool> {
        if self.is_terminal() {
            return None;
        }
        let accepted = self.sent || self.phase == WaylandDragPhase::DropPerformed;
        self.phase = WaylandDragPhase::Cancelled;
        Some(accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_list_round_trip() {
        #[cfg(not(windows))]
        let paths = vec![
            PathBuf::from("/home/user/My Documents/report #1.pdf"),
            PathBuf::from("/tmp/a+b.txt"),
        ];
        #[cfg(windows)]
        let paths = vec![
            PathBuf::from(r"C:\Users\user\My Documents\report #1.pdf"),
            PathBuf::from(r"C:\tmp\a+b.txt"),
        ];
        let encoded = encode_uri_list(&paths);
        assert!(encoded.contains("%20") && encoded.contains("%23"));
        assert_eq!(parse_uri_list(&encoded), paths);
    }

    #[test]
    fn parse_skips_comments_and_remote() {
        let data = "# comment\r\nfile:///tmp/x.txt\r\nfile://otherhost/share/y\r\nhttps://example.com/z\r\n/plain/path\r\n";
        // A file:// host is a remote host on Unix (skipped)
        // and a UNC share on Windows (kept as \\host\\share).
        #[cfg(not(windows))]
        let expected = vec![PathBuf::from("/tmp/x.txt"), PathBuf::from("/plain/path")];
        #[cfg(windows)]
        let expected = vec![
            PathBuf::from("/tmp/x.txt"),
            PathBuf::from(r"\\otherhost\share\y"),
            PathBuf::from("/plain/path"),
        ];
        assert_eq!(parse_uri_list(data), expected);
        assert_eq!(
            parse_uri_list("file://localhost/tmp/a"),
            vec![PathBuf::from("/tmp/a")]
        );
    }

    #[test]
    fn action_negotiation() {
        assert_eq!(
            negotiate_action(Some(DropAction::Move), false, false),
            DropAction::Move
        );
        assert_eq!(
            negotiate_action(Some(DropAction::Move), true, false),
            DropAction::Copy
        );
        assert_eq!(
            negotiate_action(Some(DropAction::Copy), false, true),
            DropAction::Move
        );
        assert_eq!(negotiate_action(None, false, false), DropAction::Copy);
        assert_eq!(
            negotiate_action(Some(DropAction::Ask), false, false),
            DropAction::Copy
        );
        assert!(accepts_type("text/uri-list") && !accepts_type("image/png"));
        assert_eq!(
            DropAction::from_xdnd_atom_name("XdndActionLink"),
            Some(DropAction::Link)
        );
    }

    #[test]
    fn xdnd_message_codecs() {
        let enter = xdnd_enter_data(0x400001, 5, &[10, 20, 30]);
        let (source, version, types, has_list) = parse_xdnd_enter(&enter);
        assert_eq!(source, 0x400001);
        assert_eq!(version, 5);
        assert_eq!(types, vec![10, 20, 30]);
        assert!(!has_list);
        // More than three types: flag set, first three inline.
        let enter = xdnd_enter_data(7, 9, &[1, 2, 3, 4]);
        let (_, version, types, has_list) = parse_xdnd_enter(&enter);
        assert_eq!(version, XDND_VERSION); // clamped to ours
        assert_eq!(types, vec![1, 2, 3]);
        assert!(has_list);

        for (x, y) in [(0, 0), (500, 100), (1920, 1080), (-5, -12)] {
            assert_eq!(unpack_position(pack_position(x, y)), (x, y));
        }
        let pos = xdnd_position_data(7, 500, 100, 12345, 99);
        assert_eq!(unpack_position(pos[2]), (500, 100));
        assert_eq!((pos[3], pos[4]), (12345, 99));

        let status = parse_xdnd_status(&xdnd_status_data(42, true, 99));
        assert_eq!(status.target, 42);
        assert!(status.accept && status.want_position);
        assert_eq!(status.action_atom, 99);
        let status = parse_xdnd_status(&[42, 0, pack_position(10, 20), pack_position(30, 40), 0]);
        assert!(!status.accept && !status.want_position);
        assert_eq!(status.rect, (10, 20, 30, 40));

        assert_eq!(xdnd_drop_data(7, 555), [7, 0, 555, 0, 0]);
        assert_eq!(
            parse_xdnd_finished(&xdnd_finished_data(42, true, 99)),
            (42, true, 99)
        );
        assert_eq!(
            parse_xdnd_finished(&xdnd_finished_data(42, false, 0)),
            (42, false, 0)
        );
    }
    #[test]
    fn drag_out_support_and_outcome() {
        let supported = DragOutSupport::Supported {
            protocol: DragProtocol::Xdnd,
            actions: &OFFERED_ACTIONS,
        };
        assert!(supported.is_supported());
        assert_eq!(supported.protocol(), Some(DragProtocol::Xdnd));
        assert_eq!(supported.describe(), "drag-out via XDND (Copy)");
        let unsupported = DragOutSupport::Unsupported {
            reason: "no wl_data_device",
        };
        assert!(!unsupported.is_supported());
        assert_eq!(unsupported.protocol(), None);
        assert!(unsupported.describe().contains("no wl_data_device"));

        let started = DragStartOutcome::Started {
            protocol: DragProtocol::WaylandDataDevice,
        };
        assert!(started.started() && !started.is_unsupported());
        assert_eq!(started.reason(), None);
        // Rejected (retryable) must not read as unsupported.
        let rejected = DragStartOutcome::Rejected {
            reason: "button already released",
        };
        assert!(!rejected.started() && !rejected.is_unsupported());
        assert_eq!(rejected.reason(), Some("button already released"));
        assert!(DragStartOutcome::Unsupported { reason: "x" }.is_unsupported());
    }

    #[test]
    fn wayland_action_bits_and_negotiation() {
        assert_eq!(wayland_action_bits(&OFFERED_ACTIONS), WAYLAND_ACTION_COPY);
        assert_eq!(
            wayland_action_bits(&[DropAction::Copy, DropAction::Move, DropAction::Link]),
            WAYLAND_ACTION_COPY | WAYLAND_ACTION_MOVE
        );
        assert_eq!(wayland_action_bits(&[DropAction::Private]), 0);
        assert_eq!(
            wayland_action_from_bits(WAYLAND_ACTION_ASK),
            Some(DropAction::Ask)
        );
        assert_eq!(wayland_action_from_bits(0), None);
        assert_eq!(
            wayland_action_from_bits(WAYLAND_ACTION_COPY | WAYLAND_ACTION_MOVE),
            None
        );
        assert_eq!(wayland_action_from_bits(8), None);

        let both = WAYLAND_ACTION_COPY | WAYLAND_ACTION_MOVE;
        // Preferred wins when both sides allow it...
        assert_eq!(
            negotiate_wayland_action(both, both, WAYLAND_ACTION_MOVE),
            Some(DropAction::Move)
        );
        // ...but not when the source never offered it.
        assert_eq!(
            negotiate_wayland_action(WAYLAND_ACTION_COPY, both, WAYLAND_ACTION_MOVE),
            Some(DropAction::Copy)
        );
        assert_eq!(
            negotiate_wayland_action(WAYLAND_ACTION_MOVE, WAYLAND_ACTION_COPY, 0),
            None
        );
        assert_eq!(negotiate_wayland_action(0, both, 0), None);
    }

    #[test]
    fn wayland_drag_source_verdicts() {
        // Happy path v3: target -> action -> drop -> send -> finished.
        let mut drag = WaylandDragSource::new();
        assert_eq!(drag.phase(), WaylandDragPhase::Offered);
        assert!(drag.on_target(Some("text/uri-list")));
        assert_eq!(drag.target_mime(), Some("text/uri-list"));
        assert!(drag.on_action(WAYLAND_ACTION_COPY));
        assert_eq!(drag.action(), Some(DropAction::Copy));
        assert!(drag.on_drop_performed());
        assert!(!drag.on_drop_performed()); // not twice
        assert!(!drag.on_target(None)); // too late to retarget
        assert!(drag.on_send());
        assert_eq!(drag.on_finished(), Some(true));
        assert!(drag.is_terminal());
        assert_eq!(drag.on_cancelled(), None); // single verdict

        // Pointer leaves every target, then cancelled: not accepted.
        let mut drag = WaylandDragSource::new();
        assert!(drag.on_target(Some("text/uri-list")));
        assert!(drag.on_target(None));
        assert_eq!(drag.phase(), WaylandDragPhase::Offered);
        assert_eq!(drag.on_cancelled(), Some(false));
        assert_eq!(drag.on_finished(), None);

        // Pre-v3 compositor: no drop_performed/finished; a taken
        // drop is send-then-cancelled and must read as accepted.
        let mut drag = WaylandDragSource::new();
        assert!(drag.on_target(Some("text/uri-list")));
        assert!(drag.on_send());
        assert!(drag.sent());
        assert_eq!(drag.on_cancelled(), Some(true));

        // Drop performed but target then fails (cancelled, no send):
        // the drop happened, so accepted; action is frozen by then.
        let mut drag = WaylandDragSource::new();
        assert!(drag.on_drop_performed());
        assert!(!drag.on_action(WAYLAND_ACTION_MOVE));
        assert_eq!(drag.on_cancelled(), Some(true));
    }

    #[test]
    fn uri_list_hostile_inputs() {
        // Remote / lookalike hosts never become local paths
        // on Unix. On Windows a file:// host is by definition
        // a UNC share, so it stays an explicitly remote
        // \\host\\share path, never a local one.
        #[cfg(not(windows))]
        {
            assert!(parse_uri_list("file://evil.example/etc/passwd\r\n").is_empty());
            assert!(parse_uri_list("file://localhostevil/etc/passwd\r\n").is_empty());
            assert!(
                parse_uri_list("file://\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}/etc/passwd\r\n").is_empty()
            );
        }
        #[cfg(windows)]
        assert_eq!(
            parse_uri_list("file://evil.example/etc/passwd\r\n"),
            vec![PathBuf::from(r"\\evil.example\etc\passwd")]
        );
        assert!(parse_uri_list("file://localhost\r\n").is_empty());
        assert_eq!(
            parse_uri_list("file://LOCALHOST/tmp/a%20b\r\n"),
            vec![PathBuf::from("/tmp/a b")]
        );
        // Malformed escapes / NUL / controls / query reject the line.
        for bad in [
            "file:///tmp/%zz\r\n",
            "file:///tmp/%00etc\r\n",
            "file:///tmp/%0aetc\r\n",
            "file:///tmp/a?x=1\r\n",
            "file:///tmp/%ff%fe\r\n",
        ] {
            assert!(parse_uri_list(bad).is_empty(), "{bad:?}");
        }
        // Caps: oversize payload and path count.
        assert!(parse_uri_list(&"x".repeat(MAX_URI_LIST_BYTES + 1)).is_empty());
        // Unique paths (duplicates de-duplicate, proof64).
        let many: String = (0..MAX_DROP_PATHS + 50)
            .map(|i| format!("file:///tmp/a{i}\r\n"))
            .collect();
        assert_eq!(parse_uri_list(&many).len(), MAX_DROP_PATHS);
        // Encode skips relative paths (would read as remote host).
        #[cfg(not(windows))]
        let ok = PathBuf::from("/tmp/ok");
        #[cfg(windows)]
        let ok = PathBuf::from(r"C:\tmp\ok");
        let encoded = encode_uri_list(&[PathBuf::from("relative/x"), ok.clone()]);
        assert_eq!(parse_uri_list(&encoded), vec![ok]);
        assert!(accepts_type("Text/Plain; charset=utf-8"));
        assert!(!accepts_type("text/html"));
    }

    #[test]
    fn wayland_finished_without_drop_is_not_accepted() {
        let mut drag = WaylandDragSource::new();
        assert_eq!(drag.on_finished(), Some(false));
        let mut drag = WaylandDragSource::new();
        assert!(drag.on_target(Some(&"x".repeat(MAX_MIME_BYTES + 1))));
        assert_eq!(drag.target_mime(), None);
        assert!(drag.on_drop_performed());
        assert_eq!(drag.on_finished(), Some(true));
        assert_eq!(drag.on_cancelled(), None); // verdict given once
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    #[test]
    fn proof40_uri_list_format_chars_and_padding_refused() {
        assert!(parse_uri_list("file:///tmp/%E2%80%AEevil\r\n").is_empty());
        assert!(parse_uri_list("/tmp/\u{202e}evil\n").is_empty());
        assert!(parse_uri_list("  file:///tmp/a  \n").is_empty());
        assert_eq!(
            parse_uri_list("file:///tmp/a\r\n"),
            vec![PathBuf::from("/tmp/a")]
        );
    }
}

#[cfg(test)]
mod proof52_tests {
    use super::*;
    #[test]
    fn proof52_uri_list_double_slash_remote_bypass_refused() {
        // Empty-host file URI whose path is //host/share is a UNC /
        // remote shape, not a local path; same for encoded slashes
        // and the plain-path fallback.
        #[cfg(not(windows))]
        {
            assert!(parse_uri_list("file:////evil.example/share/x\r\n").is_empty());
            assert!(parse_uri_list("file:///%2F%2Fevil.example/share\r\n").is_empty());
            assert!(parse_uri_list("//evil.example/share/x\n").is_empty());
            assert_eq!(
                parse_uri_list("file:///tmp/ok\r\n"),
                vec![PathBuf::from("/tmp/ok")]
            );
        }
    }
    #[test]
    fn proof52_encode_uri_list_skips_unroundtrippable_paths() {
        // Control/format chars percent-encode into entries our own
        // parser refuses; non-UTF-8 lossy-rewrites to a different
        // file identity. Both must be skipped, not emitted.
        #[cfg(not(windows))]
        {
            let ok = PathBuf::from("/tmp/ok");
            let mut paths = vec![
                PathBuf::from("/tmp/a\nb"),
                PathBuf::from("/tmp/\u{202e}evil"),
                ok.clone(),
            ];
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                paths.push(PathBuf::from(std::ffi::OsString::from_vec(
                    b"/tmp/\xff".to_vec(),
                )));
            }
            assert_eq!(parse_uri_list(&encode_uri_list(&paths)), vec![ok]);
        }
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_uri_list_format_and_duplicates() {
        let payload = "file:///tmp/a%20b\r\nfile:///tmp/a%20b\r\nfile:///tmp/%e2%81%a1evil\r\n/tmp/\u{3164}evil\n/tmp/ok\n";
        assert_eq!(
            parse_uri_list(payload),
            vec![PathBuf::from("/tmp/a b"), PathBuf::from("/tmp/ok")]
        );
    }
}

#[cfg(test)]
mod proof96_tests {
    use super::*;
    #[test]
    fn proof96_canonical_extended_format_set() {
        // Narrow set missed these canonical (proof93/94/95) spoof chars.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_format_char(c), "{c:?} must be refused/stripped");
        }
        assert!(!is_format_char('a'));
    }
}

#[cfg(test)]
mod proof104_tests {
    use super::*;
    #[test]
    fn proof104_on_target_mime_format_spoof_refused() {
        // Peer mime with invisible format chars was stored verbatim
        // (is_control-only) and echoed into logs/UI as a willing target.
        for mime in [
            "text/\u{034f}plain",
            "text/plain\u{e0041}",
            "text/\u{202e}plain",
        ] {
            let mut drag = WaylandDragSource::new();
            assert!(drag.on_target(Some(mime)));
            assert_eq!(drag.target_mime(), None, "{mime:?} must not be stored");
        }
        let mut drag = WaylandDragSource::new();
        assert!(drag.on_target(Some("text/plain")));
        assert_eq!(drag.target_mime(), Some("text/plain"));
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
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
            assert!(is_format_char(c), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof149_tests {
    use super::*;
    #[test]
    fn proof149_accepts_type_exact_params() {
        // Pins: bare types and a single utf-8 charset parameter
        // (case-insensitive type/parameter spelling is the MIME
        // grammar, not repair).
        assert!(accepts_type("text/uri-list"));
        assert!(accepts_type("Text/Plain; charset=utf-8"));
        assert!(accepts_type("text/plain;charset=UTF-8"));
        // Padded / NBSP essences are not the offered type, and a
        // foreign or malformed charset must not be read as the
        // UTF-8 payload we decode.
        for mime in [
            " text/plain",
            "text/plain ",
            "text/plain\u{a0}",
            "text/plain ; charset=utf-8",
            "text/plain;",
            "text/plain; charset",
            "text/plain; charset=",
            "text/plain; charset=iso-8859-1",
            "text/plain; charset=\"utf-8\"",
            "text/plain; charset=utf-8; charset=utf-8",
            "text/plain; foo=bar",
            "text/uri-list; charset=iso-8859-1",
        ] {
            assert!(!accepts_type(mime), "{mime:?} must be refused");
        }
    }
}
