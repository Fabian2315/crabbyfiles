//! Guest-side client for the guest-agent protocol (Leap 8).
//!
//! `guest_agent.rs` is the wire protocol plus the *host*-side
//! session validator; nothing spoke the protocol as the guest.
//! This module is that other half: a client session validator
//! (the host's hello-ack is pinned to the version and caps the
//! guest offered, outbound messages are held to the negotiated
//! caps and the advertised clipboard ceiling, inbound host
//! messages are validated and guest-originated kinds refused)
//! plus a Unix-socket transport that connects to an existing
//! socket, handshakes, sends a scripted set of messages, and
//! optionally collects host messages for a bounded wait.
//!
//! Window control (`caps::WINDOW_CONTROL`) is host ->
//! guest only: inbound focus/close requests are accepted
//! only when the cap was negotiated and the window is one
//! the guest currently reports open, and counted in the
//! report; sending either kind outbound is refused.
//!
//! File resume (`caps::FILE_RESUME`, offered whenever file
//! transfer is offered) lets an interrupted receive retain
//! its partial bytes in the inbox and ask the sender to
//! continue from that offset on a later offer of the same
//! file; it is usable only when the host also grants the
//! cap, otherwise receives start fresh from offset 0 and
//! partials are cleaned up as before.
//!
//! Honest limits: this is a client library + CLI, not the
//! guest agent binary (that is `guest_agent_daemon.rs` /
//! `crabby-guest-agent`, which reuses this session validator).
//! Nothing here enumerates real guest windows or reads a real
//! guest clipboard. The
//! socket is never created by the client (a missing or
//! non-socket path is refused), frames are capped from the
//! header before allocation, and evidence is fixture socket
//! servers, not a live virtio-serial/vdagent channel.

use crate::guest_agent::{
    caps, decode_frame, encode_message, AgentMessage, MAX_CONCURRENT_TRANSFERS, MAX_FILE_BYTES,
    MAX_FRAME_BYTES, MAX_WINDOWS, PROTOCOL_VERSION,
};
use crate::guest_transport::sanitize_wire_reason;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

/// Cap on host messages collected during the bounded wait, so a
/// hostile or broken host cannot stream unbounded frames at the
/// guest.
pub const MAX_RECEIVED_MESSAGES: usize = 1024;

/// Guest-side ceiling on one inbound (host -> guest) clipboard
/// payload, matching the `ClipboardPolicy` cap the host side
/// enforces. The frame cap alone would allow slightly more;
/// a host exceeding the policy ceiling is refused, not
/// truncated.
pub const MAX_INBOUND_CLIPBOARD_BYTES: usize = 1024 * 1024;

/// One in-flight file transfer as the guest session tracks it
/// (`moved` = bytes sent outbound / received inbound).
#[derive(Debug)]
struct ClientTransfer {
    size: u64,
    moved: u64,
    accepted: bool,
    completed: bool,
}

/// Guest-side session state: what was offered, what the host
/// granted, and the lifecycle the guest must keep consistent
/// (open windows, heartbeat sequence, file transfers) before
/// anything is sent.
#[derive(Debug)]
pub struct ClientSession {
    offered_caps: u32,
    negotiated_caps: Option<u32>,
    clipboard_max_bytes: u32,
    windows: BTreeSet<u32>,
    focused: Option<u32>,
    last_heartbeat: Option<u64>,
    closed: bool,
    /// Guest -> host transfers the guest offered.
    outbound_transfers: BTreeMap<u32, ClientTransfer>,
    /// Host -> guest transfers the host offered.
    inbound_transfers: BTreeMap<u32, ClientTransfer>,
    /// Accepted inbound host window-focus requests.
    window_focus_requests_received: usize,
    /// Accepted inbound host window-close requests.
    window_close_requests_received: usize,
}

impl ClientSession {
    /// Offered caps are masked to the known set: the guest never
    /// advertises a capability this build does not implement.
    /// Offering file transfer also offers file resume — this
    /// build implements both, and resume is meaningless
    /// without the transfer it resumes. The host may still
    /// grant file transfer alone, in which case resume is
    /// simply not negotiated and every transfer starts at 0.
    pub fn new(offered_caps: u32) -> Self {
        let offered_caps = if offered_caps & caps::FILE_TRANSFER != 0 {
            offered_caps | caps::FILE_RESUME
        } else {
            offered_caps & !caps::FILE_RESUME
        };
        Self {
            offered_caps: offered_caps & caps::KNOWN,
            negotiated_caps: None,
            clipboard_max_bytes: 0,
            windows: BTreeSet::new(),
            focused: None,
            last_heartbeat: None,
            closed: false,
            outbound_transfers: BTreeMap::new(),
            inbound_transfers: BTreeMap::new(),
            window_focus_requests_received: 0,
            window_close_requests_received: 0,
        }
    }

    /// Transfers currently in flight, both directions.
    pub fn active_transfers(&self) -> usize {
        self.outbound_transfers.len() + self.inbound_transfers.len()
    }

    pub fn offered_caps(&self) -> u32 {
        self.offered_caps
    }

    pub fn negotiated_caps(&self) -> Option<u32> {
        self.negotiated_caps
    }

    pub fn clipboard_max_bytes(&self) -> u32 {
        self.clipboard_max_bytes
    }

    /// The window last reported focused outbound, if any.
    pub fn focused_window(&self) -> Option<u32> {
        self.focused
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Accepted inbound host window-focus requests so far.
    pub fn window_focus_requests_received(&self) -> usize {
        self.window_focus_requests_received
    }

    /// Accepted inbound host window-close requests so far.
    pub fn window_close_requests_received(&self) -> usize {
        self.window_close_requests_received
    }

    /// The hello to send first. Refused once the session has
    /// handshaked or closed: one hello per connection.
    pub fn hello(&self, agent_name: &str) -> Result<AgentMessage, String> {
        if self.closed {
            return Err("session is closed".into());
        }
        if self.negotiated_caps.is_some() {
            return Err("hello already sent and acked in this session".into());
        }
        let msg = AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: agent_name.to_string(),
            caps: self.offered_caps,
        };
        // Same validation the host decoder applies (name caps,
        // control characters) fails here instead of on the wire.
        encode_message(&msg)?;
        Ok(msg)
    }

    /// Validate the host's hello-ack: it must be the first inbound
    /// message, pin the protocol version, grant only caps the
    /// guest offered (a host granting unoffered caps is refused,
    /// not silently enabled), and carry the clipboard ceiling.
    pub fn accept_ack(&mut self, msg: &AgentMessage) -> Result<(), String> {
        // Structural validation first, exactly as the wire
        // decoder applies it: a constructed Error with control
        // characters in its message must not ride into the
        // refusal string (and from there into logs/terminals).
        encode_message(msg)?;
        if self.closed {
            return Err("message after session closed".into());
        }
        if self.negotiated_caps.is_some() {
            return Err("duplicate hello-ack in one session".into());
        }
        match msg {
            AgentMessage::HelloAck {
                version,
                caps: granted,
                clipboard_max_bytes,
            } => {
                if *version != PROTOCOL_VERSION {
                    return Err(format!(
                        "host acked protocol v{version}, guest speaks v{PROTOCOL_VERSION}"
                    ));
                }
                if granted & !self.offered_caps != 0 {
                    return Err(format!(
                        "host granted caps 0x{granted:08x} the guest never offered \
                         (offered 0x{:08x})",
                        self.offered_caps
                    ));
                }
                self.negotiated_caps = Some(*granted);
                self.clipboard_max_bytes = *clipboard_max_bytes;
                Ok(())
            }
            AgentMessage::Error { code, message } => {
                self.closed = true;
                Err(format!("host refused the session: error {code}: {message}"))
            }
            other => Err(format!(
                "first host message must be hello-ack, got {}",
                other.describe()
            )),
        }
    }

    fn require_cap(&self, cap: u32, what: &str) -> Result<(), String> {
        match self.negotiated_caps {
            None => Err(format!("{what} before the hello handshake completed")),
            Some(granted) if granted & cap == 0 => {
                Err(format!("{what} but that capability was not negotiated"))
            }
            Some(_) => Ok(()),
        }
    }

    /// Validate one outbound (guest -> host) message against the
    /// negotiated caps, the clipboard ceiling, and the window /
    /// heartbeat lifecycle, updating that lifecycle on success.
    /// Host-originated kinds (`HelloAck`, host->guest clipboard
    /// or drag-drop, window focus/close requests, `Error`) are
    /// refused outbound.
    pub fn check_outbound(&mut self, msg: &AgentMessage) -> Result<(), String> {
        // Structural validation before any state mutation,
        // mirroring the host session: a codec-refused message
        // (empty/oversize chunk, path-like name, window id 0)
        // must leave the lifecycle exactly as it was. The
        // outbound chunk path previously advanced `moved`
        // before encoding, so a refused oversize chunk still
        // consumed its offset and desynced the transfer.
        encode_message(msg)?;
        if self.closed {
            return Err("message after session closed".into());
        }
        match msg {
            AgentMessage::Hello { .. } => {
                Err("hello is sent via the handshake, not as a scripted message".into())
            }
            AgentMessage::HelloAck { .. } => {
                Err("hello-ack is host-originated, refused outbound".into())
            }
            AgentMessage::Error { .. } => {
                Err("error is host-originated in this protocol, refused outbound".into())
            }
            AgentMessage::WindowFocusRequest { .. } => {
                Err("window-focus-request is host-originated, refused outbound".into())
            }
            AgentMessage::WindowCloseRequest { .. } => {
                Err("window-close-request is host-originated, refused outbound".into())
            }
            AgentMessage::WindowOpened { id, .. } => {
                self.require_cap(caps::WINDOWS, "window-opened")?;
                if self.windows.contains(id) {
                    return Err(format!("window id {id} opened twice"));
                }
                if self.windows.len() >= MAX_WINDOWS {
                    return Err(format!("over the {MAX_WINDOWS} open-window cap"));
                }
                encode_message(msg)?;
                self.windows.insert(*id);
                Ok(())
            }
            AgentMessage::WindowFocused { id } => {
                self.require_cap(caps::WINDOWS, "window-focused")?;
                if !self.windows.contains(id) {
                    return Err(format!("focus for unknown window id {id}"));
                }
                self.focused = Some(*id);
                Ok(())
            }
            AgentMessage::WindowClosed { id } => {
                self.require_cap(caps::WINDOWS, "window-closed")?;
                if !self.windows.remove(id) {
                    return Err(format!("close for unknown window id {id}"));
                }
                if self.focused == Some(*id) {
                    self.focused = None;
                }
                Ok(())
            }
            AgentMessage::WindowFocusCleared => {
                self.require_cap(caps::WINDOWS, "window-focus-cleared")?;
                self.focused = None;
                Ok(())
            }
            AgentMessage::Clipboard {
                guest_to_host,
                data,
                ..
            } => {
                self.require_cap(caps::CLIPBOARD, "clipboard")?;
                if !guest_to_host {
                    return Err("host->guest clipboard is host-originated, refused outbound".into());
                }
                if self.clipboard_max_bytes == 0 {
                    return Err(
                        "host advertised a 0 clipboard ceiling (disabled); refusing to send".into(),
                    );
                }
                if data.len() > self.clipboard_max_bytes as usize {
                    return Err(format!(
                        "clipboard payload {} bytes over the host's {}-byte ceiling",
                        data.len(),
                        self.clipboard_max_bytes
                    ));
                }
                encode_message(msg)?;
                Ok(())
            }
            AgentMessage::DragDropOffer { guest_to_host, .. } => {
                self.require_cap(caps::DRAG_DROP, "drag-drop")?;
                if !guest_to_host {
                    return Err("host->guest drag-drop is host-originated, refused outbound".into());
                }
                encode_message(msg)?;
                Ok(())
            }
            AgentMessage::Heartbeat { seq } => {
                self.require_cap(caps::HEARTBEAT, "heartbeat")?;
                if let Some(last) = self.last_heartbeat {
                    if *seq <= last {
                        return Err(format!("heartbeat seq {seq} does not advance past {last}"));
                    }
                }
                self.last_heartbeat = Some(*seq);
                Ok(())
            }
            AgentMessage::FileOffer {
                transfer_id,
                guest_to_host,
                size,
                ..
            } => {
                self.require_cap(caps::FILE_TRANSFER, "file-offer")?;
                if !guest_to_host {
                    return Err(
                        "host->guest file offer is host-originated, refused outbound".into(),
                    );
                }
                if self.outbound_transfers.contains_key(transfer_id)
                    || self.inbound_transfers.contains_key(transfer_id)
                {
                    return Err(format!("file transfer id {transfer_id} already in use"));
                }
                if self.active_transfers() >= MAX_CONCURRENT_TRANSFERS {
                    return Err(format!(
                        "over the {MAX_CONCURRENT_TRANSFERS} concurrent-transfer cap"
                    ));
                }
                encode_message(msg)?;
                self.outbound_transfers.insert(
                    *transfer_id,
                    ClientTransfer {
                        size: *size,
                        moved: 0,
                        accepted: false,
                        completed: false,
                    },
                );
                Ok(())
            }
            AgentMessage::FileAccept { transfer_id } => {
                // Guest accepting a host -> guest offer.
                self.require_cap(caps::FILE_TRANSFER, "file-accept")?;
                match self.inbound_transfers.get_mut(transfer_id) {
                    Some(state) if !state.accepted => {
                        state.accepted = true;
                        Ok(())
                    }
                    Some(_) => Err(format!("file transfer {transfer_id} accepted twice")),
                    None => Err(format!("file-accept for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileResume {
                transfer_id,
                offset,
            } => {
                // Guest asking the host to resume a host ->
                // guest offer from the bytes already retained
                // in the inbox. Like accept, it starts the
                // chunk sequence — at `offset`, not 0.
                self.require_cap(caps::FILE_TRANSFER, "file-resume")?;
                self.require_cap(caps::FILE_RESUME, "file-resume")?;
                match self.inbound_transfers.get_mut(transfer_id) {
                    Some(state) if !state.accepted => {
                        if *offset == 0 || *offset > state.size {
                            return Err(format!(
                                "file resume offset {offset} outside 1..={} for transfer {transfer_id}",
                                state.size
                            ));
                        }
                        encode_message(msg)?;
                        state.accepted = true;
                        state.moved = *offset;
                        Ok(())
                    }
                    Some(_) => Err(format!("file transfer {transfer_id} accepted twice")),
                    None => Err(format!("file-resume for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileChunk {
                transfer_id,
                offset,
                data,
            } => {
                self.require_cap(caps::FILE_TRANSFER, "file-chunk")?;
                match self.outbound_transfers.get_mut(transfer_id) {
                    Some(state) => {
                        if !state.accepted {
                            return Err(format!(
                                "file chunk for transfer {transfer_id} before host accept"
                            ));
                        }
                        if *offset != state.moved {
                            return Err(format!(
                                "file chunk offset {offset} does not continue transfer \
                                 {transfer_id} at {}",
                                state.moved
                            ));
                        }
                        state.moved = state
                            .moved
                            .checked_add(data.len() as u64)
                            .filter(|end| *end <= state.size)
                            .ok_or_else(|| {
                                format!(
                                    "file chunk ends past transfer {transfer_id} size {}",
                                    state.size
                                )
                            })?;
                        encode_message(msg)?;
                        Ok(())
                    }
                    None => Err(format!("file chunk for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileComplete { transfer_id } => {
                self.require_cap(caps::FILE_TRANSFER, "file-complete")?;
                match self.outbound_transfers.get_mut(transfer_id) {
                    Some(state)
                        if state.accepted && !state.completed && state.moved == state.size =>
                    {
                        state.completed = true;
                        Ok(())
                    }
                    Some(state) => Err(format!(
                        "file complete for transfer {transfer_id} with {} of {} bytes sent",
                        state.moved, state.size
                    )),
                    None => Err(format!("file complete for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileAbort { transfer_id, .. } => {
                self.require_cap(caps::FILE_TRANSFER, "file-abort")?;
                encode_message(msg)?;
                if self.outbound_transfers.remove(transfer_id).is_none()
                    && self.inbound_transfers.remove(transfer_id).is_none()
                {
                    return Err(format!("file abort for unknown transfer {transfer_id}"));
                }
                Ok(())
            }
            AgentMessage::FileStored { transfer_id } => {
                // Guest confirming a host -> guest file stored;
                // only after the host's complete arrived.
                self.require_cap(caps::FILE_TRANSFER, "file-stored")?;
                match self.inbound_transfers.get(transfer_id) {
                    Some(state) if state.completed => {
                        self.inbound_transfers.remove(transfer_id);
                        Ok(())
                    }
                    Some(_) => Err(format!(
                        "file stored for transfer {transfer_id} before complete"
                    )),
                    None => Err(format!("file stored for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::Shutdown { .. } => {
                if self.negotiated_caps.is_none() {
                    return Err("shutdown before the hello handshake completed".into());
                }
                encode_message(msg)?;
                self.closed = true;
                Ok(())
            }
        }
    }

    /// Validate one inbound (host -> guest) message after the
    /// handshake. Only host->guest clipboard / drag-drop,
    /// window focus/close requests for a known-open window
    /// (with `caps::WINDOW_CONTROL` negotiated), file-transfer
    /// replies, shutdown, and error are legitimate;
    /// guest-originated kinds arriving inbound are refused.
    pub fn accept_inbound(&mut self, msg: &AgentMessage) -> Result<(), String> {
        // Structural validation before any state mutation,
        // mirroring the host session: drag-drop/file-offer
        // names, chunk size/offset bounds, and abort/shutdown/
        // error text are held to the wire contract even for
        // direct API consumers, not only decoded frames.
        encode_message(msg)?;
        if self.closed {
            return Err("message after session closed".into());
        }
        if self.negotiated_caps.is_none() {
            return Err("host message before the hello handshake completed".into());
        }
        match msg {
            AgentMessage::WindowFocusRequest { id } => {
                self.require_cap(caps::WINDOW_CONTROL, "window-focus-request")?;
                if !self.windows.contains(id) {
                    return Err(format!("window-focus-request for unknown window id {id}"));
                }
                encode_message(msg)?;
                self.window_focus_requests_received += 1;
                Ok(())
            }
            AgentMessage::WindowCloseRequest { id } => {
                self.require_cap(caps::WINDOW_CONTROL, "window-close-request")?;
                if !self.windows.contains(id) {
                    return Err(format!("window-close-request for unknown window id {id}"));
                }
                encode_message(msg)?;
                self.window_close_requests_received += 1;
                Ok(())
            }
            AgentMessage::Clipboard {
                guest_to_host,
                data,
                ..
            } => {
                self.require_cap(caps::CLIPBOARD, "clipboard")?;
                if *guest_to_host {
                    return Err("guest->host clipboard is guest-originated, refused inbound".into());
                }
                if data.len() > MAX_INBOUND_CLIPBOARD_BYTES {
                    return Err(format!(
                        "inbound clipboard payload {} bytes over the guest's \
                         {MAX_INBOUND_CLIPBOARD_BYTES}-byte ceiling",
                        data.len()
                    ));
                }
                encode_message(msg)?;
                Ok(())
            }
            AgentMessage::DragDropOffer { guest_to_host, .. } => {
                self.require_cap(caps::DRAG_DROP, "drag-drop")?;
                if *guest_to_host {
                    return Err("guest->host drag-drop is guest-originated, refused inbound".into());
                }
                Ok(())
            }
            AgentMessage::FileOffer {
                transfer_id,
                guest_to_host,
                size,
                ..
            } => {
                self.require_cap(caps::FILE_TRANSFER, "file-offer")?;
                if *guest_to_host {
                    return Err(
                        "guest->host file offer is guest-originated, refused inbound".into(),
                    );
                }
                if *size > MAX_FILE_BYTES {
                    return Err(format!(
                        "file offer size {size} over the {MAX_FILE_BYTES}-byte protocol cap"
                    ));
                }
                if self.outbound_transfers.contains_key(transfer_id)
                    || self.inbound_transfers.contains_key(transfer_id)
                {
                    return Err(format!("file transfer id {transfer_id} already in use"));
                }
                if self.active_transfers() >= MAX_CONCURRENT_TRANSFERS {
                    return Err(format!(
                        "over the {MAX_CONCURRENT_TRANSFERS} concurrent-transfer cap"
                    ));
                }
                self.inbound_transfers.insert(
                    *transfer_id,
                    ClientTransfer {
                        size: *size,
                        moved: 0,
                        accepted: false,
                        completed: false,
                    },
                );
                Ok(())
            }
            AgentMessage::FileAccept { transfer_id } => {
                self.require_cap(caps::FILE_TRANSFER, "file-accept")?;
                match self.outbound_transfers.get_mut(transfer_id) {
                    Some(state) if !state.accepted => {
                        state.accepted = true;
                        Ok(())
                    }
                    Some(_) => Err(format!("file transfer {transfer_id} accepted twice")),
                    None => Err(format!("file-accept for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileResume {
                transfer_id,
                offset,
            } => {
                // Host asking the guest to resume its send
                // from the bytes the host retained. The
                // offset-versus-size check is the driver's:
                // it owns the sender and must answer an
                // over-size offset with a `FileAbort`, which
                // a validator refusal here would pre-empt.
                self.require_cap(caps::FILE_TRANSFER, "file-resume")?;
                self.require_cap(caps::FILE_RESUME, "file-resume")?;
                match self.outbound_transfers.get_mut(transfer_id) {
                    Some(state) if !state.accepted => {
                        if *offset == 0 {
                            return Err(format!("file resume offset 0 for transfer {transfer_id}"));
                        }
                        state.accepted = true;
                        state.moved = *offset;
                        Ok(())
                    }
                    Some(_) => Err(format!("file transfer {transfer_id} accepted twice")),
                    None => Err(format!("file-resume for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileChunk {
                transfer_id,
                offset,
                data,
            } => {
                self.require_cap(caps::FILE_TRANSFER, "file-chunk")?;
                match self.inbound_transfers.get_mut(transfer_id) {
                    Some(state) => {
                        if !state.accepted {
                            return Err(format!(
                                "file chunk for transfer {transfer_id} before guest accept"
                            ));
                        }
                        if *offset != state.moved {
                            return Err(format!(
                                "file chunk offset {offset} does not continue transfer \
                                 {transfer_id} at {}",
                                state.moved
                            ));
                        }
                        state.moved = state
                            .moved
                            .checked_add(data.len() as u64)
                            .filter(|end| *end <= state.size)
                            .ok_or_else(|| {
                                format!(
                                    "file chunk ends past transfer {transfer_id} size {}",
                                    state.size
                                )
                            })?;
                        Ok(())
                    }
                    None => Err(format!("file chunk for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileComplete { transfer_id } => {
                self.require_cap(caps::FILE_TRANSFER, "file-complete")?;
                match self.inbound_transfers.get_mut(transfer_id) {
                    Some(state)
                        if state.accepted && !state.completed && state.moved == state.size =>
                    {
                        state.completed = true;
                        Ok(())
                    }
                    Some(state) => Err(format!(
                        "file complete for transfer {transfer_id} with {} of {} bytes received",
                        state.moved, state.size
                    )),
                    None => Err(format!("file complete for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::FileAbort { transfer_id, .. } => {
                self.require_cap(caps::FILE_TRANSFER, "file-abort")?;
                if self.outbound_transfers.remove(transfer_id).is_none()
                    && self.inbound_transfers.remove(transfer_id).is_none()
                {
                    return Err(format!("file abort for unknown transfer {transfer_id}"));
                }
                Ok(())
            }
            AgentMessage::FileStored { transfer_id } => {
                self.require_cap(caps::FILE_TRANSFER, "file-stored")?;
                match self.outbound_transfers.get(transfer_id) {
                    Some(state) if state.completed => {
                        self.outbound_transfers.remove(transfer_id);
                        Ok(())
                    }
                    Some(_) => Err(format!(
                        "file stored for transfer {transfer_id} before complete"
                    )),
                    None => Err(format!("file stored for unknown transfer {transfer_id}")),
                }
            }
            AgentMessage::Shutdown { .. } | AgentMessage::Error { .. } => {
                self.closed = true;
                self.outbound_transfers.clear();
                self.inbound_transfers.clear();
                Ok(())
            }
            other => Err(format!(
                "{} is guest-originated, refused inbound",
                other.describe()
            )),
        }
    }
}

/// What a completed client run did, for CLI/report printing.
/// File lists carry base names only, never contents.
#[derive(Debug)]
pub struct ClientReport {
    pub negotiated_caps: u32,
    pub clipboard_max_bytes: u32,
    pub sent: Vec<String>,
    pub received: Vec<String>,
    /// Files the host confirmed stored (`FileStored`).
    pub files_sent: Vec<String>,
    /// Files received and stored in the configured inbox.
    pub files_received: Vec<String>,
    /// Receives interrupted before completion whose partial
    /// bytes were retained in the inbox for a later resume
    /// (only when resume was negotiated): `(name, retained
    /// bytes, total size)`. These files were NOT stored
    /// under their offered name.
    pub files_retained_for_resume: Vec<(String, u64, u64)>,
    /// Sent files the host resumed from a retained offset:
    /// `(name, resumed-from offset)`. Only non-zero offsets
    /// are listed; the file still counts in `files_sent`
    /// once the host confirms storage.
    pub files_sent_resumed_from: Vec<(String, u64)>,
    /// Accepted inbound host window-focus requests (counts
    /// only; the requests themselves are in `received`).
    pub window_focus_requests_received: usize,
    /// Accepted inbound host window-close requests.
    pub window_close_requests_received: usize,
}

/// Suspend one interrupted receiver for a later resume when
/// resume was negotiated and it holds bytes worth keeping;
/// otherwise abort it (partial removed), as before resume
/// existed. A retained entry is `(name, retained, size)`.
fn retain_or_abort(
    receiver: crate::file_transfer::FileReceiver,
    resume_negotiated: bool,
    retained: &mut Vec<(String, u64, u64)>,
) -> Option<String> {
    if resume_negotiated && receiver.received() > 0 {
        let entry = (
            receiver.name().to_string(),
            receiver.received(),
            receiver.size(),
        );
        match receiver.suspend() {
            Ok(()) => {
                retained.push(entry);
                None
            }
            // Suspend never deletes the partial, but its
            // sidecar may still read active, which a later
            // begin refuses until an operator clears it.
            // Report that instead of claiming a clean retain.
            Err(reason) => Some(format!(
                "retaining {} ({} of {} bytes) for resume failed: {reason}",
                entry.0, entry.1, entry.2
            )),
        }
    } else {
        receiver.abort();
        None
    }
}

/// Honest suffix for an error that leaves retained partials
/// behind: they are resumable, never stored.
fn retained_note(retained: &[(String, u64, u64)]) -> String {
    if retained.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = retained
        .iter()
        .map(|(name, kept, size)| format!("{name} ({kept} of {size} bytes)"))
        .collect();
    format!("; retained for resume, not stored: {}", parts.join(", "))
}

/// File-transfer options for [`run_client_with_files`]. Both
/// directions are opt-in: no `send_file` = nothing offered, no
/// `inbox` = host offers are aborted with a reason.
#[derive(Clone, Debug)]
pub struct ClientFileOptions {
    pub send_file: Option<std::path::PathBuf>,
    pub inbox: Option<std::path::PathBuf>,
    pub max_file_bytes: u64,
}

impl Default for ClientFileOptions {
    fn default() -> Self {
        Self {
            send_file: None,
            inbox: None,
            max_file_bytes: MAX_FILE_BYTES,
        }
    }
}

/// Why reading a frame failed. A wait timeout is distinguished
/// by `ErrorKind`, never by matching error text (locale/OS
/// fragile), and whether it struck mid-frame: a timeout at a
/// frame boundary is the normal end of a bounded wait, a
/// timeout with a partial header/body already read is a
/// truncated host frame and an error.
#[derive(Debug)]
pub(crate) enum FrameReadError {
    Message(String),
    Timeout { partial: bool },
}

impl FrameReadError {
    pub(crate) fn into_message(self) -> String {
        match self {
            FrameReadError::Message(m) => m,
            FrameReadError::Timeout { partial: true } => {
                "timed out mid-frame (truncated host frame)".into()
            }
            FrameReadError::Timeout { partial: false } => "read timed out".into(),
        }
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Round a socket timeout up to a whole number of
/// milliseconds, clamped to [10ms, 1h], for
/// `SO_RCVTIMEO`/`SO_SNDTIMEO`.
///
/// A raw deadline remainder (e.g. 4.999123456s) must never
/// reach `set_read_timeout` as-is: std converts it to a
/// `timeval` with a fractional `tv_usec`, and macOS rejects
/// such values on Unix sockets with EINVAL even though the
/// whole-second initial timeout was accepted (CI: "cannot
/// set wait timeout: Invalid argument" after a 1ms floor
/// alone proved insufficient, because the remainder above
/// the floor still carried sub-millisecond precision). A
/// zero/sub-microsecond value is worse: it truncates to a
/// zero timeval, which macOS also rejects and Linux reads
/// as "no timeout". Rounding up (never down) keeps the
/// caller's deadline semantics: the read may overshoot the
/// deadline by under a millisecond plus the 10ms floor,
/// and the collection loop rechecks the deadline after
/// every wakeup. The 1h cap keeps `tv_sec` far from any
/// kernel tick-overflow EINVAL; a wait longer than the cap
/// simply wakes at the cap and the loop re-arms.
#[cfg(any(unix, test))]
fn socket_timeout(want: Duration) -> Duration {
    const MIN: u128 = 10;
    const MAX: u128 = 3_600_000; // 1h in milliseconds
    let ceil_millis = want.as_millis() + u128::from(want.subsec_nanos() % 1_000_000 != 0);
    Duration::from_millis(ceil_millis.clamp(MIN, MAX) as u64)
}

/// Whole-second variant of [`socket_timeout`]: ceil to
/// whole seconds, clamped to [1s, 1h]. The fallback when a
/// platform rejects even the millisecond-rounded timeval
/// with EINVAL; whole seconds are the shape every
/// `SO_RCVTIMEO` implementation accepts (the initial
/// handshake timeout is already whole seconds). Overshoot
/// past the deadline is under a second and the loop
/// rechecks the deadline, so this never blocks unbounded
/// and never ends the wait early.
#[cfg(any(unix, test))]
fn socket_timeout_whole_seconds(want: Duration) -> Duration {
    let ceil_secs = want
        .as_secs()
        .saturating_add(u64::from(want.subsec_nanos() != 0));
    Duration::from_secs(ceil_secs.clamp(1, 3600))
}

/// Set a socket read/write timeout through `set`, rounding
/// per [`socket_timeout`] and retrying once with
/// [`socket_timeout_whole_seconds`] if the platform still
/// rejects the value as invalid (EINVAL). Any other error,
/// or a failure of the whole-second retry, is returned.
#[cfg(unix)]
fn set_socket_timeout(
    mut set: impl FnMut(Duration) -> std::io::Result<()>,
    want: Duration,
) -> std::io::Result<()> {
    match set(socket_timeout(want)) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            set(socket_timeout_whole_seconds(want))
        }
        other => other,
    }
}

/// Read one frame, refusing an over-cap declared length from the
/// header before allocating the body. `Ok(None)` is a clean EOF
/// at a frame boundary; a partial header/body is an error.
pub(crate) fn read_frame<R: Read>(stream: &mut R) -> Result<Option<AgentMessage>, FrameReadError> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        match stream.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(FrameReadError::Message(
                    "connection closed mid-frame-header".into(),
                ))
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_timeout(&e) => {
                return Err(FrameReadError::Timeout {
                    partial: filled > 0,
                })
            }
            Err(e) => return Err(FrameReadError::Message(format!("read failed: {e}"))),
        }
    }
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 {
        return Err(FrameReadError::Message("zero-length frame".into()));
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameReadError::Message(format!(
            "declared frame length {len} is over the {MAX_FRAME_BYTES}-byte cap"
        )));
    }
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&header);
    buf.resize(4 + len, 0);
    stream.read_exact(&mut buf[4..]).map_err(|e| {
        if is_timeout(&e) {
            FrameReadError::Timeout { partial: true }
        } else {
            FrameReadError::Message(format!("connection closed mid-frame: {e}"))
        }
    })?;
    let (msg, consumed) = decode_frame(&buf).map_err(FrameReadError::Message)?;
    debug_assert_eq!(consumed, buf.len());
    Ok(Some(msg))
}

/// A frame write failure, split so the daemon can tell
/// "the host is gone" (broken pipe / reset / aborted /
/// not-connected: the session simply ends, like EOF on the
/// read side) from a real transport or encoding fault,
/// which stays a session error. The message text is the
/// same either way; only the classification differs.
#[derive(Debug)]
pub(crate) enum FrameWriteError {
    Closed(String),
    Message(String),
}

impl FrameWriteError {
    pub(crate) fn into_message(self) -> String {
        match self {
            FrameWriteError::Closed(m) | FrameWriteError::Message(m) => m,
        }
    }
}

impl From<FrameWriteError> for String {
    fn from(e: FrameWriteError) -> String {
        e.into_message()
    }
}

pub(crate) fn write_frame<W: Write>(
    stream: &mut W,
    msg: &AgentMessage,
) -> Result<(), FrameWriteError> {
    let bytes = encode_message(msg).map_err(FrameWriteError::Message)?;
    stream.write_all(&bytes).map_err(|e| {
        let message = format!("write failed: {e}");
        match e.kind() {
            std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected => FrameWriteError::Closed(message),
            _ => FrameWriteError::Message(message),
        }
    })
}

/// Connect to an existing guest-agent Unix socket, handshake,
/// send `script` (each message validated outbound first), then
/// collect host messages for up to `wait` (zero = do not wait;
/// a wait timeout or clean EOF ends collection normally, a host
/// shutdown/error ends it as the last received message).
///
/// The socket path must already exist and be a socket — the
/// client never creates it. `timeout` bounds connect-side
/// reads/writes for the handshake and script. `wait` is a
/// total collection deadline, not a per-read timeout: a host
/// drip-feeding frames cannot extend it.
#[cfg(unix)]
pub fn run_client(
    socket: &Path,
    agent_name: &str,
    offered_caps: u32,
    script: &[AgentMessage],
    timeout: Duration,
    wait: Duration,
) -> Result<ClientReport, String> {
    run_client_with_files(
        socket,
        agent_name,
        offered_caps,
        script,
        timeout,
        wait,
        &ClientFileOptions::default(),
    )
}

/// [`run_client`] plus file transfer: after the script, offer
/// `files.send_file` (guest -> host) and drive it to the
/// host's stored/abort verdict, and receive host -> guest
/// offers into `files.inbox` during the collection wait
/// (offers are aborted with a reason when no inbox is
/// configured). The send verdict wait is bounded by
/// `timeout` even when `wait` is zero; a host abort of the
/// sent file is an error, never a silent success. When the
/// host grants file resume, a receive interrupted by EOF, a
/// transport error, or a host abort retains its partial
/// bytes for a later resume (reported in
/// [`ClientReport::files_retained_for_resume`], never as
/// stored), a re-offer of the same file resumes from the
/// retained offset, and a host resume request for the sent
/// file seeks the sender to that offset.
#[cfg(unix)]
pub fn run_client_with_files(
    socket: &Path,
    agent_name: &str,
    offered_caps: u32,
    script: &[AgentMessage],
    timeout: Duration,
    wait: Duration,
    files: &ClientFileOptions,
) -> Result<ClientReport, String> {
    use crate::file_transfer::{FileReceiver, FileSender};
    use std::collections::BTreeMap;

    // symlink_metadata, never metadata: a symlinked socket
    // path would connect the session (and any file transfer)
    // to whatever endpoint the link names, not the host
    // serve socket the operator spelled — same refusal as
    // the QMP and SPICE socket paths.
    let metadata = std::fs::symlink_metadata(socket)
        .map_err(|e| format!("cannot stat {}: {e}", socket.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{} is a symlink; refusing to connect through it",
            socket.display()
        ));
    }
    if !metadata.file_type().is_socket() {
        return Err(format!(
            "{} exists but is not a socket; refusing to connect",
            socket.display()
        ));
    }
    // Open (and hash) the send file before connecting, so a
    // bad path fails without a half-open session.
    let mut sender = match &files.send_file {
        Some(path) => Some(FileSender::open(path, files.max_file_bytes)?),
        None => None,
    };
    let mut session = ClientSession::new(offered_caps);
    let hello = session.hello(agent_name)?;
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to {}: {e}", socket.display()))?;
    set_socket_timeout(|d| stream.set_read_timeout(Some(d)), timeout)
        .map_err(|e| format!("cannot set read timeout: {e}"))?;
    set_socket_timeout(|d| stream.set_write_timeout(Some(d)), timeout)
        .map_err(|e| format!("cannot set write timeout: {e}"))?;

    write_frame(&mut stream, &hello)?;
    let ack = read_frame(&mut stream)
        .map_err(FrameReadError::into_message)?
        .ok_or_else(|| "host closed the connection before hello-ack".to_string())?;
    session.accept_ack(&ack)?;

    let mut sent = Vec::new();
    for msg in script {
        session.check_outbound(msg)?;
        write_frame(&mut stream, msg)?;
        sent.push(msg.describe());
        if session.is_closed() {
            break;
        }
    }

    // Offer the send file under an id the script did not use.
    let mut send_id: Option<u32> = None;
    let mut send_done = sender.is_none();
    if let Some(tx) = &sender {
        if session.is_closed() {
            return Err("session closed before the file could be offered".into());
        }
        let mut id = 1u32;
        while session.outbound_transfers.contains_key(&id)
            || session.inbound_transfers.contains_key(&id)
        {
            id = id.checked_add(1).ok_or("no free transfer id")?;
        }
        let offer = tx.offer(id, true);
        session.check_outbound(&offer)?;
        write_frame(&mut stream, &offer)?;
        sent.push(offer.describe());
        send_id = Some(id);
    }

    let mut received = Vec::new();
    let mut files_sent = Vec::new();
    let mut files_sent_resumed_from: Vec<(String, u64)> = Vec::new();
    let mut send_resumed_from: u64 = 0;
    let mut files_received = Vec::new();
    let mut files_retained_for_resume: Vec<(String, u64, u64)> = Vec::new();
    let resume_negotiated = session.negotiated_caps().unwrap_or(0) & caps::FILE_RESUME != 0;
    let mut receivers: BTreeMap<u32, FileReceiver> = BTreeMap::new();
    let collect_for = if send_done { wait } else { wait.max(timeout) };
    // The collection loop runs as a closure so every exit
    // path — EOF, timeout, transport/protocol error, host
    // abort — passes the receiver cleanup below: an
    // interrupted receive is suspended for resume (when
    // negotiated) instead of being dropped and deleted.
    let collect_result: Result<(), String> = (|| {
        if !collect_for.is_zero() && !session.is_closed() {
            let deadline = Instant::now() + collect_for;
            let mut control_messages = 0usize;
            loop {
                if send_done && Instant::now() >= deadline {
                    return Ok(());
                }
                if control_messages >= MAX_RECEIVED_MESSAGES {
                    return Err(format!(
                        "host sent over the {MAX_RECEIVED_MESSAGES}-message collection cap"
                    ));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    if send_done {
                        return Ok(());
                    }
                    return Err("timed out waiting for the host file verdict".into());
                }
                // Never hand the raw remainder to
                // set_read_timeout: its sub-millisecond
                // precision becomes a fractional timeval
                // tv_usec, which macOS rejects with EINVAL
                // (a 1ms floor alone did not fix that).
                // set_socket_timeout rounds up to whole
                // milliseconds (10ms floor, 1h cap) and
                // retries whole seconds on EINVAL; the loop
                // rechecks the deadline after every wakeup,
                // so rounding overshoot stays bounded.
                set_socket_timeout(|d| stream.set_read_timeout(Some(d)), remaining)
                    .map_err(|e| format!("cannot set wait timeout: {e}"))?;
                let msg = match read_frame(&mut stream) {
                    Ok(Some(msg)) => msg,
                    Ok(None) => {
                        if send_done {
                            return Ok(());
                        }
                        return Err("host closed the connection during file transfer".into());
                    }
                    Err(FrameReadError::Timeout { partial: false }) => {
                        // The armed timeout is capped at 1h,
                        // so a wait longer than the cap wakes
                        // here before its deadline: re-arm and
                        // keep collecting instead of ending
                        // the wait (or the verdict wait) early.
                        if Instant::now() < deadline {
                            continue;
                        }
                        if send_done {
                            return Ok(());
                        }
                        return Err("timed out waiting for the host file verdict".into());
                    }
                    Err(e) => return Err(e.into_message()),
                };
                let is_chunk = matches!(msg, AgentMessage::FileChunk { .. });
                session.accept_inbound(&msg)?;
                if !is_chunk {
                    control_messages += 1;
                    received.push(msg.describe());
                }
                match &msg {
                    AgentMessage::FileAccept { transfer_id }
                    | AgentMessage::FileResume { transfer_id, .. }
                        if Some(*transfer_id) == send_id =>
                    {
                        let tx = sender.as_mut().expect("sender present while send pending");
                        if let AgentMessage::FileResume { offset, .. } = &msg {
                            // The host retained `offset` bytes of
                            // this file from an earlier session:
                            // stream only the suffix. An offset
                            // past the file is a protocol
                            // violation: abort the transfer and
                            // fail, never seek or stream.
                            if *offset > tx.size() {
                                let abort = AgentMessage::FileAbort {
                                    transfer_id: *transfer_id,
                                    reason: format!(
                                        "file resume offset {offset} past file size {}",
                                        tx.size()
                                    ),
                                };
                                let _ = session.check_outbound(&abort);
                                let _ = write_frame(&mut stream, &abort);
                                return Err(format!(
                                "host asked to resume {} at offset {offset},                                  past its {}-byte size; transfer aborted",
                                tx.name(),
                                tx.size()
                            ));
                            }
                            if let Err(reason) = tx.seek_to(*offset) {
                                let abort = AgentMessage::FileAbort {
                                    transfer_id: *transfer_id,
                                    reason: sanitize_wire_reason(&reason),
                                };
                                let _ = session.check_outbound(&abort);
                                let _ = write_frame(&mut stream, &abort);
                                return Err(format!(
                                    "cannot resume {} at offset {offset}: {reason}",
                                    tx.name()
                                ));
                            }
                            send_resumed_from = *offset;
                        }
                        while let Some(chunk) = tx.next_chunk(*transfer_id) {
                            let chunk = chunk?;
                            session.check_outbound(&chunk)?;
                            write_frame(&mut stream, &chunk)?;
                        }
                        let complete = AgentMessage::FileComplete {
                            transfer_id: *transfer_id,
                        };
                        session.check_outbound(&complete)?;
                        write_frame(&mut stream, &complete)?;
                        sent.push(complete.describe());
                    }
                    AgentMessage::FileStored { transfer_id } if Some(*transfer_id) == send_id => {
                        if let Some(tx) = &sender {
                            files_sent.push(tx.name().to_string());
                            if send_resumed_from > 0 {
                                files_sent_resumed_from
                                    .push((tx.name().to_string(), send_resumed_from));
                            }
                        }
                        send_done = true;
                        if wait.is_zero() {
                            return Ok(());
                        }
                    }
                    AgentMessage::FileAbort {
                        transfer_id,
                        reason,
                    } if Some(*transfer_id) == send_id => {
                        return Err(format!("host aborted the file transfer: {reason}"));
                    }
                    AgentMessage::FileOffer {
                        transfer_id,
                        name,
                        size,
                        sha256,
                        ..
                    } => {
                        let reply = match &files.inbox {
                            Some(inbox) => {
                                match FileReceiver::begin_with_resume(
                                    inbox,
                                    *transfer_id,
                                    name,
                                    *size,
                                    *sha256,
                                    files.max_file_bytes,
                                    resume_negotiated,
                                ) {
                                    Ok(receiver) => {
                                        let resumed_from = receiver.resumed_from();
                                        receivers.insert(*transfer_id, receiver);
                                        if resumed_from > 0 {
                                            AgentMessage::FileResume {
                                                transfer_id: *transfer_id,
                                                offset: resumed_from,
                                            }
                                        } else {
                                            AgentMessage::FileAccept {
                                                transfer_id: *transfer_id,
                                            }
                                        }
                                    }
                                    Err(reason) => AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: sanitize_wire_reason(&reason),
                                    },
                                }
                            }
                            None => AgentMessage::FileAbort {
                                transfer_id: *transfer_id,
                                reason: "no file inbox configured".into(),
                            },
                        };
                        session.check_outbound(&reply)?;
                        write_frame(&mut stream, &reply)?;
                        sent.push(reply.describe());
                    }
                    AgentMessage::FileChunk {
                        transfer_id,
                        offset,
                        data,
                    } => {
                        if let Some(receiver) = receivers.get_mut(transfer_id) {
                            if let Err(reason) = receiver.write_chunk(*offset, data) {
                                if let Some(receiver) = receivers.remove(transfer_id) {
                                    let name = receiver.name().to_string();
                                    receiver.abort();
                                    files_retained_for_resume.retain(|(kept, _, _)| kept != &name);
                                }
                                let abort = AgentMessage::FileAbort {
                                    transfer_id: *transfer_id,
                                    reason: sanitize_wire_reason(&reason),
                                };
                                session.check_outbound(&abort)?;
                                write_frame(&mut stream, &abort)?;
                                sent.push(abort.describe());
                            }
                        }
                    }
                    AgentMessage::FileComplete { transfer_id } => {
                        if let Some(receiver) = receivers.remove(transfer_id) {
                            let name = receiver.name().to_string();
                            let reply = match receiver.finish() {
                                Ok(_) => {
                                    // Stored at last: any earlier
                                    // retained entry for this name
                                    // is no longer retained.
                                    files_retained_for_resume.retain(|(kept, _, _)| kept != &name);
                                    files_received.push(name);
                                    AgentMessage::FileStored {
                                        transfer_id: *transfer_id,
                                    }
                                }
                                Err(reason) => {
                                    // A digest/size mismatch
                                    // deletes the retained state
                                    // too; stop reporting it.
                                    files_retained_for_resume.retain(|(kept, _, _)| kept != &name);
                                    AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: sanitize_wire_reason(&reason),
                                    }
                                }
                            };
                            session.check_outbound(&reply)?;
                            write_frame(&mut stream, &reply)?;
                            sent.push(reply.describe());
                        }
                    }
                    AgentMessage::FileAbort { transfer_id, .. } => {
                        // Host interrupted a receive: retain the
                        // partial for a later resume when resume
                        // was negotiated, instead of deleting it.
                        if let Some(receiver) = receivers.remove(transfer_id) {
                            if let Some(error) = retain_or_abort(
                                receiver,
                                resume_negotiated,
                                &mut files_retained_for_resume,
                            ) {
                                return Err(error);
                            }
                        }
                    }
                    _ => {}
                }
                if session.is_closed() {
                    return Ok(());
                }
            }
        }
        Ok(())
    })();
    let mut suspend_errors: Vec<String> = Vec::new();
    for (_, receiver) in std::mem::take(&mut receivers) {
        if let Some(error) =
            retain_or_abort(receiver, resume_negotiated, &mut files_retained_for_resume)
        {
            suspend_errors.push(error);
        }
    }
    if let Err(reason) = collect_result {
        let mut message = format!("{reason}{}", retained_note(&files_retained_for_resume));
        if !suspend_errors.is_empty() {
            message.push_str(&format!("; {}", suspend_errors.join("; ")));
        }
        return Err(message);
    }
    if !suspend_errors.is_empty() {
        return Err(format!(
            "{}{}",
            suspend_errors.join("; "),
            retained_note(&files_retained_for_resume)
        ));
    }
    if !send_done {
        return Err(format!(
            "host never confirmed the file stored{}",
            retained_note(&files_retained_for_resume)
        ));
    }

    Ok(ClientReport {
        negotiated_caps: session.negotiated_caps().unwrap_or(0),
        clipboard_max_bytes: session.clipboard_max_bytes(),
        sent,
        received,
        files_sent,
        files_received,
        files_retained_for_resume,
        files_sent_resumed_from,
        window_focus_requests_received: session.window_focus_requests_received(),
        window_close_requests_received: session.window_close_requests_received(),
    })
}

/// Non-Unix stub: the session validator above is portable,
/// the Unix-socket transport is not (same treatment as
/// `qmp_transport::qmp_exec_unix`).
#[cfg(not(unix))]
pub fn run_client(
    _socket: &Path,
    _agent_name: &str,
    _offered_caps: u32,
    _script: &[AgentMessage],
    _timeout: Duration,
    _wait: Duration,
) -> Result<ClientReport, String> {
    Err("guest-agent client Unix-socket transport is only available on Unix hosts".into())
}

/// Non-Unix stub, same treatment as [`run_client`].
#[cfg(not(unix))]
pub fn run_client_with_files(
    _socket: &Path,
    _agent_name: &str,
    _offered_caps: u32,
    _script: &[AgentMessage],
    _timeout: Duration,
    _wait: Duration,
    _files: &ClientFileOptions,
) -> Result<ClientReport, String> {
    Err("guest-agent client Unix-socket transport is only available on Unix hosts".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_agent::ClipboardFormat;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;

    #[test]
    fn socket_timeout_rounds_up_to_whole_milliseconds() {
        // Zero / sub-millisecond remainders floor at 10ms,
        // never a zero timeval (EINVAL on macOS, unbounded
        // on Linux).
        assert_eq!(socket_timeout(Duration::ZERO), Duration::from_millis(10));
        assert_eq!(
            socket_timeout(Duration::from_nanos(1)),
            Duration::from_millis(10)
        );
        assert_eq!(
            socket_timeout(Duration::from_micros(9_999)),
            Duration::from_millis(10)
        );
        // Fractional remainders round UP to whole
        // milliseconds: no sub-millisecond tv_usec reaches
        // the kernel, and the deadline is never shortened.
        assert_eq!(
            socket_timeout(Duration::from_nanos(10_000_001)),
            Duration::from_millis(11)
        );
        assert_eq!(
            socket_timeout(Duration::new(4, 999_123_456)),
            Duration::from_millis(5000)
        );
        assert_eq!(
            socket_timeout(Duration::new(1, 500)),
            Duration::from_millis(1001)
        );
        // Exact values pass through unchanged.
        assert_eq!(
            socket_timeout(Duration::from_millis(250)),
            Duration::from_millis(250)
        );
        assert_eq!(
            socket_timeout(Duration::from_secs(5)),
            Duration::from_secs(5)
        );
        // Huge waits cap at 1h instead of risking a
        // tv_sec/tick-overflow EINVAL; the loop re-arms.
        assert_eq!(
            socket_timeout(Duration::from_secs(86_400)),
            Duration::from_secs(3600)
        );
        assert_eq!(socket_timeout(Duration::MAX), Duration::from_secs(3600));
        // Whole-second fallback: ceil, 1s floor, 1h cap.
        assert_eq!(
            socket_timeout_whole_seconds(Duration::ZERO),
            Duration::from_secs(1)
        );
        assert_eq!(
            socket_timeout_whole_seconds(Duration::new(4, 1)),
            Duration::from_secs(5)
        );
        assert_eq!(
            socket_timeout_whole_seconds(Duration::from_secs(5)),
            Duration::from_secs(5)
        );
        assert_eq!(
            socket_timeout_whole_seconds(Duration::MAX),
            Duration::from_secs(3600)
        );
    }

    fn ack(caps_granted: u32, ceiling: u32) -> AgentMessage {
        AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps_granted,
            clipboard_max_bytes: ceiling,
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_client_refuses_symlinked_socket() {
        let dir =
            std::env::temp_dir().join(format!("crabby-guest-client-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.sock");
        let listener = UnixListener::bind(&real).unwrap();
        listener.set_nonblocking(true).unwrap();
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = run_client(
            &link,
            "test",
            caps::HEARTBEAT,
            &[],
            Duration::from_secs(1),
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(listener.accept().is_err(), "nothing connected");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ack_is_pinned_to_offered_caps_and_version() {
        let mut s = ClientSession::new(caps::WINDOWS | caps::HEARTBEAT | (1 << 31));
        assert_eq!(s.offered_caps(), caps::WINDOWS | caps::HEARTBEAT);
        // Unoffered cap granted: refused, session not negotiated.
        assert!(s
            .accept_ack(&ack(caps::WINDOWS | caps::CLIPBOARD, 0))
            .is_err());
        assert_eq!(s.negotiated_caps(), None);
        // Wrong version refused.
        let bad = AgentMessage::HelloAck {
            version: PROTOCOL_VERSION + 1,
            caps: caps::WINDOWS,
            clipboard_max_bytes: 0,
        };
        assert!(s.accept_ack(&bad).is_err());
        // Narrowed grant accepted; duplicate ack refused.
        s.accept_ack(&ack(caps::WINDOWS, 0)).unwrap();
        assert_eq!(s.negotiated_caps(), Some(caps::WINDOWS));
        assert!(s.accept_ack(&ack(caps::WINDOWS, 0)).is_err());
        // Non-ack first message refused on a fresh session.
        let mut s2 = ClientSession::new(caps::KNOWN);
        assert!(s2.accept_ack(&AgentMessage::Heartbeat { seq: 1 }).is_err());
        // Host error at handshake closes the session.
        let mut s3 = ClientSession::new(caps::KNOWN);
        assert!(s3
            .accept_ack(&AgentMessage::Error {
                code: 1,
                message: "no".into()
            })
            .is_err());
        assert!(s3.is_closed());
    }

    #[test]
    fn outbound_held_to_negotiated_caps_ceiling_and_lifecycle() {
        let mut s = ClientSession::new(caps::KNOWN);
        // Before handshake everything scripted is refused.
        assert!(s
            .check_outbound(&AgentMessage::Heartbeat { seq: 1 })
            .is_err());
        s.accept_ack(&ack(caps::WINDOWS | caps::HEARTBEAT, 0))
            .unwrap();
        // Unnegotiated clipboard refused; window lifecycle tracked.
        assert!(s
            .check_outbound(&AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"hi".to_vec(),
            })
            .is_err());
        s.check_outbound(&AgentMessage::WindowOpened {
            id: 7,
            title: "Editor".into(),
        })
        .unwrap();
        assert!(s
            .check_outbound(&AgentMessage::WindowOpened {
                id: 7,
                title: "Again".into(),
            })
            .is_err());
        assert!(s
            .check_outbound(&AgentMessage::WindowFocused { id: 9 })
            .is_err());
        // Focus tracking: focus, clear while open, refocus, then
        // closing the focused window clears it.
        s.check_outbound(&AgentMessage::WindowFocused { id: 7 })
            .unwrap();
        assert_eq!(s.focused_window(), Some(7));
        s.check_outbound(&AgentMessage::WindowFocusCleared).unwrap();
        assert_eq!(s.focused_window(), None);
        s.check_outbound(&AgentMessage::WindowFocused { id: 7 })
            .unwrap();
        s.check_outbound(&AgentMessage::WindowClosed { id: 7 })
            .unwrap();
        assert_eq!(s.focused_window(), None);
        // Focus-clear without the WINDOWS cap is refused.
        let mut bare = ClientSession::new(caps::HEARTBEAT);
        bare.accept_ack(&ack(caps::HEARTBEAT, 0)).unwrap();
        assert!(bare
            .check_outbound(&AgentMessage::WindowFocusCleared)
            .is_err());
        // Heartbeat sequence must advance.
        s.check_outbound(&AgentMessage::Heartbeat { seq: 5 })
            .unwrap();
        assert!(s
            .check_outbound(&AgentMessage::Heartbeat { seq: 5 })
            .is_err());
        // Host-originated kinds refused outbound.
        assert!(s.check_outbound(&ack(caps::KNOWN, 1)).is_err());
        // Shutdown closes; nothing after it.
        s.check_outbound(&AgentMessage::Shutdown {
            reason: "done".into(),
        })
        .unwrap();
        assert!(s
            .check_outbound(&AgentMessage::Heartbeat { seq: 6 })
            .is_err());

        // Clipboard ceiling: 0 disables, over-ceiling refused.
        let mut s = ClientSession::new(caps::CLIPBOARD);
        s.accept_ack(&ack(caps::CLIPBOARD, 4)).unwrap();
        assert!(s
            .check_outbound(&AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"12345".to_vec(),
            })
            .is_err());
        s.check_outbound(&AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: b"1234".to_vec(),
        })
        .unwrap();
        let mut s = ClientSession::new(caps::CLIPBOARD);
        s.accept_ack(&ack(caps::CLIPBOARD, 0)).unwrap();
        assert!(s
            .check_outbound(&AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"x".to_vec(),
            })
            .is_err());
    }

    #[test]
    fn inbound_only_host_originated_kinds() {
        let mut s = ClientSession::new(caps::KNOWN);
        s.accept_ack(&ack(caps::KNOWN, 1024)).unwrap();
        s.accept_inbound(&AgentMessage::Clipboard {
            guest_to_host: false,
            format: ClipboardFormat::Text,
            data: b"from host".to_vec(),
        })
        .unwrap();
        assert!(s
            .accept_inbound(&AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"echo".to_vec(),
            })
            .is_err());
        assert!(s
            .accept_inbound(&AgentMessage::Heartbeat { seq: 1 })
            .is_err());
        assert!(s
            .accept_inbound(&AgentMessage::WindowOpened {
                id: 1,
                title: "Fake".into(),
            })
            .is_err());
        s.accept_inbound(&AgentMessage::Shutdown {
            reason: "host stopping".into(),
        })
        .unwrap();
        assert!(s.is_closed());
    }

    #[test]
    fn inbound_window_control_gated_on_cap_and_known_open() {
        // Negotiated + known-open: accepted and counted.
        let mut s = ClientSession::new(caps::WINDOWS | caps::WINDOW_CONTROL);
        s.accept_ack(&ack(caps::WINDOWS | caps::WINDOW_CONTROL, 0))
            .unwrap();
        s.check_outbound(&AgentMessage::WindowOpened {
            id: 7,
            title: "Editor".into(),
        })
        .unwrap();
        s.accept_inbound(&AgentMessage::WindowFocusRequest { id: 7 })
            .unwrap();
        s.accept_inbound(&AgentMessage::WindowCloseRequest { id: 7 })
            .unwrap();
        assert_eq!(s.window_focus_requests_received(), 1);
        assert_eq!(s.window_close_requests_received(), 1);
        // Unknown window: refused, not counted.
        let err = s
            .accept_inbound(&AgentMessage::WindowFocusRequest { id: 9 })
            .unwrap_err();
        assert!(err.contains("unknown window"), "{err}");
        assert_eq!(s.window_focus_requests_received(), 1);
        // After the guest reports the window closed, a
        // request for it is refused too.
        s.check_outbound(&AgentMessage::WindowClosed { id: 7 })
            .unwrap();
        assert!(s
            .accept_inbound(&AgentMessage::WindowCloseRequest { id: 7 })
            .is_err());
        assert_eq!(s.window_close_requests_received(), 1);
        // Host-originated: refused outbound even when the
        // cap was negotiated.
        for msg in [
            AgentMessage::WindowFocusRequest { id: 7 },
            AgentMessage::WindowCloseRequest { id: 7 },
        ] {
            let err = s.check_outbound(&msg).unwrap_err();
            assert!(err.contains("host-originated"), "{err}");
        }

        // Cap not negotiated: refused inbound even for a
        // known-open window.
        let mut bare = ClientSession::new(caps::WINDOWS | caps::WINDOW_CONTROL);
        bare.accept_ack(&ack(caps::WINDOWS, 0)).unwrap();
        bare.check_outbound(&AgentMessage::WindowOpened {
            id: 3,
            title: "Editor".into(),
        })
        .unwrap();
        for msg in [
            AgentMessage::WindowFocusRequest { id: 3 },
            AgentMessage::WindowCloseRequest { id: 3 },
        ] {
            let err = bare.accept_inbound(&msg).unwrap_err();
            assert!(err.contains("not negotiated"), "{err}");
        }
        assert_eq!(bare.window_focus_requests_received(), 0);
        assert_eq!(bare.window_close_requests_received(), 0);
    }

    #[cfg(unix)]
    fn temp_socket(name: &str) -> std::path::PathBuf {
        // Short prefix: macOS SUN_LEN is 104 and its temp
        // prefix is ~49 bytes, so long names fail to bind.
        let dir = std::env::temp_dir().join(format!("cb-gac-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("agent.sock")
    }

    #[test]
    #[cfg(unix)]
    fn client_handshakes_sends_script_and_collects_host_messages() {
        let path = temp_socket("roundtrip");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let hello = read_frame(&mut stream).unwrap().unwrap();
            match &hello {
                AgentMessage::Hello { caps: offered, .. } => {
                    assert_eq!(*offered, caps::KNOWN);
                }
                other => panic!("expected hello, got {}", other.describe()),
            }
            // Grant a narrowed set: windows + heartbeat + clipboard.
            write_frame(
                &mut stream,
                &ack(caps::WINDOWS | caps::HEARTBEAT | caps::CLIPBOARD, 4096),
            )
            .unwrap();
            let mut got = Vec::new();
            for _ in 0..3 {
                got.push(read_frame(&mut stream).unwrap().unwrap().describe());
            }
            write_frame(
                &mut stream,
                &AgentMessage::Clipboard {
                    guest_to_host: false,
                    format: ClipboardFormat::Text,
                    data: b"host text".to_vec(),
                },
            )
            .unwrap();
            write_frame(
                &mut stream,
                &AgentMessage::Shutdown {
                    reason: "host done".into(),
                },
            )
            .unwrap();
            got
        });
        let script = vec![
            AgentMessage::WindowOpened {
                id: 1,
                title: "Editor".into(),
            },
            AgentMessage::Heartbeat { seq: 1 },
            AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"guest text".to_vec(),
            },
        ];
        let report = run_client(
            &path,
            "crabby-guest-agent",
            caps::KNOWN,
            &script,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            report.negotiated_caps,
            caps::WINDOWS | caps::HEARTBEAT | caps::CLIPBOARD
        );
        assert_eq!(report.clipboard_max_bytes, 4096);
        assert_eq!(report.sent.len(), 3);
        assert_eq!(report.received.len(), 2);
        let got = server.join().unwrap();
        assert_eq!(got.len(), 3);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn client_refuses_missing_non_socket_and_hostile_ack() {
        let missing = temp_socket("missing");
        assert!(run_client(
            &missing,
            "agent",
            caps::KNOWN,
            &[],
            Duration::from_secs(1),
            Duration::ZERO,
        )
        .is_err());
        assert!(!missing.exists(), "client must not create the socket");

        let regular = temp_socket("regular");
        std::fs::write(&regular, b"not a socket").unwrap();
        assert!(run_client(
            &regular,
            "agent",
            caps::KNOWN,
            &[],
            Duration::from_secs(1),
            Duration::ZERO,
        )
        .is_err());
        let _ = std::fs::remove_dir_all(regular.parent().unwrap());

        // Hostile ack granting unoffered caps is refused.
        let path = temp_socket("hostile");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_frame(&mut stream).unwrap();
            write_frame(&mut stream, &ack(caps::KNOWN, 1)).unwrap();
        });
        let err = run_client(
            &path,
            "agent",
            caps::HEARTBEAT,
            &[],
            Duration::from_secs(5),
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(err.contains("never offered"), "{err}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Oversized declared frame refused from the header.
        let path = temp_socket("oversized");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_frame(&mut stream).unwrap();
            stream
                .write_all(&((MAX_FRAME_BYTES as u32 + 1).to_le_bytes()))
                .unwrap();
        });
        let err = run_client(
            &path,
            "agent",
            caps::KNOWN,
            &[],
            Duration::from_secs(5),
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(err.contains("over the"), "{err}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inbound_clipboard_held_to_guest_ceiling() {
        let mut s = ClientSession::new(caps::CLIPBOARD);
        s.accept_ack(&ack(caps::CLIPBOARD, 0)).unwrap();
        let over = AgentMessage::Clipboard {
            guest_to_host: false,
            format: ClipboardFormat::Text,
            data: vec![b'x'; MAX_INBOUND_CLIPBOARD_BYTES + 1],
        };
        let err = s.accept_inbound(&over).unwrap_err();
        assert!(err.contains("ceiling"), "{err}");
        let at = AgentMessage::Clipboard {
            guest_to_host: false,
            format: ClipboardFormat::Text,
            data: vec![b'x'; MAX_INBOUND_CLIPBOARD_BYTES],
        };
        s.accept_inbound(&at).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn wait_timeout_mid_frame_is_an_error_not_clean_end() {
        let path = temp_socket("midframe");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_frame(&mut stream).unwrap();
            write_frame(&mut stream, &ack(caps::KNOWN, 0)).unwrap();
            // Partial header, then stall past the client's wait.
            stream.write_all(&[0x40, 0x00]).unwrap();
            std::thread::sleep(Duration::from_millis(900));
        });
        let err = run_client(
            &path,
            "agent",
            caps::KNOWN,
            &[],
            Duration::from_secs(5),
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(err.contains("mid-frame"), "{err}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn wait_is_a_total_deadline_not_per_read() {
        let path = temp_socket("dripfeed");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_frame(&mut stream).unwrap();
            write_frame(&mut stream, &ack(caps::CLIPBOARD, 0)).unwrap();
            // Drip-feed well inside any per-read wait; only a
            // total deadline ends collection promptly.
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(100));
                if write_frame(
                    &mut stream,
                    &AgentMessage::Clipboard {
                        guest_to_host: false,
                        format: ClipboardFormat::Text,
                        data: b"drip".to_vec(),
                    },
                )
                .is_err()
                {
                    break;
                }
            }
        });
        let started = Instant::now();
        let report = run_client(
            &path,
            "agent",
            caps::KNOWN,
            &[],
            Duration::from_secs(5),
            Duration::from_millis(450),
        )
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "collection ran {:?}, past the total wait deadline",
            started.elapsed()
        );
        assert!(!report.received.is_empty());
        assert!(report.received.len() < 40);
        drop(server);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn client_sends_file_to_host_verdict_and_receives_into_inbox() {
        let path = temp_socket("filexfer");
        let dir = path.parent().unwrap().to_path_buf();
        let send_path = dir.join("guest.bin");
        let guest_data: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
        std::fs::write(&send_path, &guest_data).unwrap();
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        let host_data = b"from the host".to_vec();
        let listener = UnixListener::bind(&path).unwrap();
        let host_data_thread = host_data.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _hello = read_frame(&mut stream).unwrap().unwrap();
            write_frame(&mut stream, &ack(caps::FILE_TRANSFER, 0)).unwrap();
            // Guest offer -> accept, collect chunks to complete,
            // confirm stored.
            let offer = read_frame(&mut stream).unwrap().unwrap();
            let (id, size, digest) = match offer {
                AgentMessage::FileOffer {
                    transfer_id,
                    guest_to_host,
                    name,
                    size,
                    sha256,
                } => {
                    assert!(guest_to_host);
                    assert_eq!(name, "guest.bin");
                    (transfer_id, size, sha256)
                }
                other => panic!("expected offer, got {}", other.describe()),
            };
            write_frame(&mut stream, &AgentMessage::FileAccept { transfer_id: id }).unwrap();
            let mut received = Vec::new();
            loop {
                match read_frame(&mut stream).unwrap().unwrap() {
                    AgentMessage::FileChunk { offset, data, .. } => {
                        assert_eq!(offset, received.len() as u64);
                        received.extend_from_slice(&data);
                    }
                    AgentMessage::FileComplete { .. } => break,
                    other => panic!("expected chunk/complete, got {}", other.describe()),
                }
            }
            assert_eq!(received.len() as u64, size);
            assert_eq!(crate::file_transfer::sha256(&received), digest);
            write_frame(&mut stream, &AgentMessage::FileStored { transfer_id: id }).unwrap();
            // Now offer a host file; client must accept, store,
            // and confirm.
            write_frame(
                &mut stream,
                &AgentMessage::FileOffer {
                    transfer_id: 77,
                    guest_to_host: false,
                    name: "host.txt".into(),
                    size: host_data_thread.len() as u64,
                    sha256: crate::file_transfer::sha256(&host_data_thread),
                },
            )
            .unwrap();
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileAccept { transfer_id: 77 } => {}
                other => panic!("expected accept, got {}", other.describe()),
            }
            write_frame(
                &mut stream,
                &AgentMessage::FileChunk {
                    transfer_id: 77,
                    offset: 0,
                    data: host_data_thread.clone(),
                },
            )
            .unwrap();
            write_frame(&mut stream, &AgentMessage::FileComplete { transfer_id: 77 }).unwrap();
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileStored { transfer_id: 77 } => {}
                other => panic!("expected stored, got {}", other.describe()),
            }
            write_frame(
                &mut stream,
                &AgentMessage::Shutdown {
                    reason: "host done".into(),
                },
            )
            .unwrap();
            received
        });
        let report = run_client_with_files(
            &path,
            "crabby-guest-agent",
            caps::FILE_TRANSFER,
            &[],
            Duration::from_secs(5),
            Duration::from_secs(5),
            &ClientFileOptions {
                send_file: Some(send_path),
                inbox: Some(inbox.clone()),
                max_file_bytes: MAX_FILE_BYTES,
            },
        )
        .unwrap();
        assert_eq!(report.files_sent, vec!["guest.bin".to_string()]);
        assert_eq!(report.files_received, vec!["host.txt".to_string()]);
        assert_eq!(std::fs::read(inbox.join("host.txt")).unwrap(), host_data);
        let received = server.join().unwrap();
        assert_eq!(received, guest_data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn client_host_abort_of_sent_file_is_an_error() {
        let path = temp_socket("fileabort");
        let dir = path.parent().unwrap().to_path_buf();
        let send_path = dir.join("guest.bin");
        std::fs::write(&send_path, b"data").unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _hello = read_frame(&mut stream).unwrap().unwrap();
            write_frame(&mut stream, &ack(caps::FILE_TRANSFER, 0)).unwrap();
            let offer = read_frame(&mut stream).unwrap().unwrap();
            let id = match offer {
                AgentMessage::FileOffer { transfer_id, .. } => transfer_id,
                other => panic!("expected offer, got {}", other.describe()),
            };
            write_frame(
                &mut stream,
                &AgentMessage::FileAbort {
                    transfer_id: id,
                    reason: "inbox full".into(),
                },
            )
            .unwrap();
        });
        let err = run_client_with_files(
            &path,
            "crabby-guest-agent",
            caps::FILE_TRANSFER,
            &[],
            Duration::from_secs(5),
            Duration::ZERO,
            &ClientFileOptions {
                send_file: Some(send_path),
                inbox: None,
                max_file_bytes: MAX_FILE_BYTES,
            },
        )
        .unwrap_err();
        assert!(err.contains("host aborted"), "{err}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn offering_file_transfer_also_offers_resume() {
        assert_eq!(
            ClientSession::new(caps::FILE_TRANSFER).offered_caps(),
            caps::FILE_TRANSFER | caps::FILE_RESUME
        );
        assert_eq!(ClientSession::new(caps::KNOWN).offered_caps(), caps::KNOWN);
        // Resume alone is meaningless and is not offered.
        assert_eq!(ClientSession::new(caps::FILE_RESUME).offered_caps(), 0);
        assert_eq!(
            ClientSession::new(caps::HEARTBEAT).offered_caps(),
            caps::HEARTBEAT
        );
    }

    #[test]
    fn file_resume_validator_both_directions() {
        let data = b"0123456789".to_vec();
        let mut s = ClientSession::new(caps::FILE_TRANSFER);
        s.accept_ack(&ack(caps::FILE_TRANSFER | caps::FILE_RESUME, 0))
            .unwrap();
        // Inbound offer resumed outbound: chunks then
        // continue at the resume offset, not 0.
        s.accept_inbound(&AgentMessage::FileOffer {
            transfer_id: 9,
            guest_to_host: false,
            name: "host.bin".into(),
            size: 10,
            sha256: crate::file_transfer::sha256(&data),
        })
        .unwrap();
        s.check_outbound(&AgentMessage::FileResume {
            transfer_id: 9,
            offset: 4,
        })
        .unwrap();
        assert!(s
            .accept_inbound(&AgentMessage::FileChunk {
                transfer_id: 9,
                offset: 0,
                data: data[..4].to_vec(),
            })
            .is_err());
        s.accept_inbound(&AgentMessage::FileChunk {
            transfer_id: 9,
            offset: 4,
            data: data[4..].to_vec(),
        })
        .unwrap();
        s.accept_inbound(&AgentMessage::FileComplete { transfer_id: 9 })
            .unwrap();
        // Outbound offer resumed inbound: our chunks then
        // continue at the resume offset.
        s.check_outbound(&AgentMessage::FileOffer {
            transfer_id: 3,
            guest_to_host: true,
            name: "guest.bin".into(),
            size: 10,
            sha256: crate::file_transfer::sha256(&data),
        })
        .unwrap();
        s.accept_inbound(&AgentMessage::FileResume {
            transfer_id: 3,
            offset: 7,
        })
        .unwrap();
        assert!(s
            .check_outbound(&AgentMessage::FileChunk {
                transfer_id: 3,
                offset: 0,
                data: data[..7].to_vec(),
            })
            .is_err());
        s.check_outbound(&AgentMessage::FileChunk {
            transfer_id: 3,
            offset: 7,
            data: data[7..].to_vec(),
        })
        .unwrap();
        s.check_outbound(&AgentMessage::FileComplete { transfer_id: 3 })
            .unwrap();
        // Resume offsets are bounded outbound; a second
        // accept/resume is refused either way.
        let mut s2 = ClientSession::new(caps::FILE_TRANSFER);
        s2.accept_ack(&ack(caps::FILE_TRANSFER | caps::FILE_RESUME, 0))
            .unwrap();
        s2.accept_inbound(&AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: false,
            name: "host.bin".into(),
            size: 10,
            sha256: crate::file_transfer::sha256(&data),
        })
        .unwrap();
        assert!(s2
            .check_outbound(&AgentMessage::FileResume {
                transfer_id: 1,
                offset: 11,
            })
            .is_err());
        assert!(s2
            .check_outbound(&AgentMessage::FileResume {
                transfer_id: 1,
                offset: 0,
            })
            .is_err());
        // Without the granted cap, resume is refused both
        // ways even though it was offered.
        let mut bare = ClientSession::new(caps::FILE_TRANSFER);
        bare.accept_ack(&ack(caps::FILE_TRANSFER, 0)).unwrap();
        bare.accept_inbound(&AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: false,
            name: "host.bin".into(),
            size: 10,
            sha256: crate::file_transfer::sha256(&data),
        })
        .unwrap();
        assert!(bare
            .check_outbound(&AgentMessage::FileResume {
                transfer_id: 1,
                offset: 4,
            })
            .is_err());
        bare.check_outbound(&AgentMessage::FileOffer {
            transfer_id: 2,
            guest_to_host: true,
            name: "guest.bin".into(),
            size: 10,
            sha256: crate::file_transfer::sha256(&data),
        })
        .unwrap();
        assert!(bare
            .accept_inbound(&AgentMessage::FileResume {
                transfer_id: 2,
                offset: 4,
            })
            .is_err());
    }

    #[test]
    #[cfg(unix)]
    fn client_receive_interrupted_then_resumed_over_socket() {
        let path = temp_socket("fileresume");
        let dir = path.parent().unwrap().to_path_buf();
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        let data: Vec<u8> = (0..90_000).map(|i| (i % 239) as u8).collect();
        let partial = 40_000usize;
        let listener = UnixListener::bind(&path).unwrap();
        let server_data = data.clone();
        let server = std::thread::spawn(move || {
            // Session 1: offer, accept, partial chunk, then
            // drop the connection mid-transfer.
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::Hello { caps: offered, .. } => {
                    assert_eq!(offered, caps::FILE_TRANSFER | caps::FILE_RESUME)
                }
                other => panic!("expected hello, got {}", other.describe()),
            }
            write_frame(
                &mut stream,
                &ack(caps::FILE_TRANSFER | caps::FILE_RESUME, 0),
            )
            .unwrap();
            let offer = AgentMessage::FileOffer {
                transfer_id: 9,
                guest_to_host: false,
                name: "host.bin".into(),
                size: server_data.len() as u64,
                sha256: crate::file_transfer::sha256(&server_data),
            };
            write_frame(&mut stream, &offer).unwrap();
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileAccept { transfer_id: 9 } => {}
                other => panic!("expected accept, got {}", other.describe()),
            }
            write_frame(
                &mut stream,
                &AgentMessage::FileChunk {
                    transfer_id: 9,
                    offset: 0,
                    data: server_data[..partial].to_vec(),
                },
            )
            .unwrap();
            drop(stream);

            // Session 2: same offer; the client must answer
            // FileResume with the exact retained offset.
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _hello = read_frame(&mut stream).unwrap().unwrap();
            write_frame(
                &mut stream,
                &ack(caps::FILE_TRANSFER | caps::FILE_RESUME, 0),
            )
            .unwrap();
            write_frame(&mut stream, &offer).unwrap();
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileResume {
                    transfer_id: 9,
                    offset,
                } => assert_eq!(offset, partial as u64),
                other => panic!("expected file-resume, got {}", other.describe()),
            }
            write_frame(
                &mut stream,
                &AgentMessage::FileChunk {
                    transfer_id: 9,
                    offset: partial as u64,
                    data: server_data[partial..].to_vec(),
                },
            )
            .unwrap();
            write_frame(&mut stream, &AgentMessage::FileComplete { transfer_id: 9 }).unwrap();
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileStored { transfer_id: 9 } => {}
                other => panic!("expected stored, got {}", other.describe()),
            }
            write_frame(
                &mut stream,
                &AgentMessage::Shutdown {
                    reason: "host done".into(),
                },
            )
            .unwrap();
        });
        let options = ClientFileOptions {
            send_file: None,
            inbox: Some(inbox.clone()),
            max_file_bytes: MAX_FILE_BYTES,
        };
        let report = run_client_with_files(
            &path,
            "crabby-guest-agent",
            caps::FILE_TRANSFER,
            &[],
            Duration::from_secs(5),
            Duration::from_secs(5),
            &options,
        )
        .unwrap();
        assert!(report.files_received.is_empty(), "not stored yet");
        assert_eq!(
            report.files_retained_for_resume,
            vec![("host.bin".to_string(), partial as u64, data.len() as u64)]
        );
        assert!(!inbox.join("host.bin").exists());

        let report = run_client_with_files(
            &path,
            "crabby-guest-agent",
            caps::FILE_TRANSFER,
            &[],
            Duration::from_secs(5),
            Duration::from_secs(5),
            &options,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(report.files_received, vec!["host.bin".to_string()]);
        assert!(report.files_retained_for_resume.is_empty());
        assert_eq!(std::fs::read(inbox.join("host.bin")).unwrap(), data);
        let entries: Vec<String> = std::fs::read_dir(&inbox)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["host.bin".to_string()], "sidecar gone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn client_sender_refuses_resume_offset_past_size() {
        let path = temp_socket("fileresume-oversize");
        let dir = path.parent().unwrap().to_path_buf();
        let send_path = dir.join("guest.bin");
        std::fs::write(&send_path, b"data").unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _hello = read_frame(&mut stream).unwrap().unwrap();
            write_frame(
                &mut stream,
                &ack(caps::FILE_TRANSFER | caps::FILE_RESUME, 0),
            )
            .unwrap();
            let id = match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileOffer {
                    transfer_id,
                    size: 4,
                    ..
                } => transfer_id,
                other => panic!("expected offer, got {}", other.describe()),
            };
            write_frame(
                &mut stream,
                &AgentMessage::FileResume {
                    transfer_id: id,
                    offset: 5,
                },
            )
            .unwrap();
            // The client must abort the transfer, not seek
            // or stream.
            match read_frame(&mut stream).unwrap().unwrap() {
                AgentMessage::FileAbort {
                    transfer_id,
                    reason,
                } => {
                    assert_eq!(transfer_id, id);
                    assert!(reason.contains("offset"), "{reason}");
                }
                other => panic!("expected file-abort, got {}", other.describe()),
            }
        });
        let err = run_client_with_files(
            &path,
            "crabby-guest-agent",
            caps::FILE_TRANSFER,
            &[],
            Duration::from_secs(5),
            Duration::ZERO,
            &ClientFileOptions {
                send_file: Some(send_path),
                inbox: None,
                max_file_bytes: MAX_FILE_BYTES,
            },
        )
        .unwrap_err();
        assert!(err.contains("past its 4-byte size"), "{err}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof_kc_tests {
    use super::*;

    fn session() -> ClientSession {
        let mut s = ClientSession::new(caps::FILE_TRANSFER);
        s.accept_ack(&AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::FILE_TRANSFER | caps::FILE_RESUME,
            clipboard_max_bytes: 1024,
        })
        .unwrap();
        s
    }

    #[test]
    fn duplicate_file_complete_refused_both_directions() {
        // Outbound: complete once, never twice.
        let mut s = session();
        let offer = AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: true,
            name: "a.bin".into(),
            size: 0,
            sha256: crate::file_transfer::sha256(b""),
        };
        s.check_outbound(&offer).unwrap();
        s.accept_inbound(&AgentMessage::FileAccept { transfer_id: 1 })
            .unwrap();
        s.check_outbound(&AgentMessage::FileComplete { transfer_id: 1 })
            .unwrap();
        assert!(
            s.check_outbound(&AgentMessage::FileComplete { transfer_id: 1 })
                .is_err(),
            "second outbound complete"
        );
        // Inbound: same for a host -> guest transfer.
        let mut s = session();
        s.accept_inbound(&AgentMessage::FileOffer {
            transfer_id: 2,
            guest_to_host: false,
            name: "b.bin".into(),
            size: 0,
            sha256: crate::file_transfer::sha256(b""),
        })
        .unwrap();
        s.check_outbound(&AgentMessage::FileAccept { transfer_id: 2 })
            .unwrap();
        s.accept_inbound(&AgentMessage::FileComplete { transfer_id: 2 })
            .unwrap();
        assert!(
            s.accept_inbound(&AgentMessage::FileComplete { transfer_id: 2 })
                .is_err(),
            "second inbound complete"
        );
    }

    #[test]
    fn ack_clipboard_ceiling_past_frame_refused() {
        let mut s = ClientSession::new(caps::CLIPBOARD);
        assert!(s
            .accept_ack(&AgentMessage::HelloAck {
                version: PROTOCOL_VERSION,
                caps: caps::CLIPBOARD,
                clipboard_max_bytes: (MAX_FRAME_BYTES + 1) as u32,
            })
            .is_err());
    }
}
