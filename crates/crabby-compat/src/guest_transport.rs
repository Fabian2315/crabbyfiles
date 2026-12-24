//! Host-side guest-agent transport (Leap 8).
//!
//! `guest_agent.rs` is the wire contract; this module is the
//! live channel the contract runs over. The shape is the one a
//! virtio-serial / SPICE vdagent-style channel presents to the
//! host: a byte stream the guest writes frames to and reads
//! host frames from. Here that stream is a Unix socket the
//! host binds (mode 0600, existing path refused); wiring the
//! same session loop to a real virtio-serial chardev and
//! shipping a guest-side agent remain owed, and nothing here
//! spawns QEMU or a guest binary.
//!
//! File transfer (opt-in, see [`ServeFileOptions`]) receives
//! guest files into a configured inbox and offers host files
//! one at a time; storage/digest failures abort that transfer
//! with a reason, never the session, and nothing is stored
//! under an offered name until size and SHA-256 verify.
//! When the guest also negotiates `caps::FILE_RESUME`, a
//! receive interrupted by EOF, a transport error, or a guest
//! abort retains its partial bytes in the inbox (reported as
//! retained, never as stored) and a re-offer of the same
//! file is answered `FileResume` from the retained offset;
//! a guest resume request for a host file likewise seeks
//! the sender so only the suffix crosses. Without the cap,
//! partials are cleaned up and transfers start at 0, as
//! before.
//!
//! Window control (opt-in, see [`ServeWindowControlOptions`])
//! queues host -> guest focus/close requests that are sent
//! once each, only after the handshake, only when
//! `caps::WINDOW_CONTROL` was negotiated, and only for a
//! window the guest has reported open and not yet closed in
//! this session; a request whose window never opens stays
//! unsent (counted in the report), and a sent close drops
//! any later queued requests for the same window.
//!
//! Safety rules, enforced before any allocation is trusted:
//! the 4-byte length header is checked against
//! [`MAX_FRAME_BYTES`] before the payload buffer exists, every
//! decoded message passes [`AgentSession::accept`] (hello
//! first, negotiated caps, clipboard policy), a protocol
//! violation gets one best-effort `Error` frame and ends the
//! session, and the session is bounded by a message cap so a
//! flooding guest cannot keep the host loop busy forever.
//! EOF exactly at a frame boundary after the hello is a clean
//! disconnect; EOF mid-frame or before the hello is an error.

use crate::file_transfer::{FileReceiver, FileSender};
use crate::guest_agent::{
    caps, decode_frame, encode_message, AgentMessage, AgentSession, FileTransferPolicy,
    SessionState, MAX_FRAME_BYTES, MAX_TITLE_BYTES,
};
use crate::vm::ClipboardPolicy;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;

/// An abort/error reason safe to put on the wire, shared by
/// the host transport, the guest client, and the guest
/// daemon: control/bidi/format characters (which the
/// protocol refuses in text fields, and which a configured
/// path could contain) are replaced with spaces, and the
/// result is truncated by *bytes* on a char boundary to the
/// protocol text cap ([`MAX_TITLE_BYTES`]) — truncating by
/// char count would let multibyte text exceed the byte cap
/// and fail encoding, so reporting a failure could itself
/// fail. Reporting a failure must never itself fail.
pub(crate) fn sanitize_wire_reason(reason: &str) -> String {
    let mut out = String::new();
    for c in reason.chars() {
        let c = if c.is_control()
            || matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            ) {
            ' '
        } else {
            c
        };
        if out.len() + c.len_utf8() > MAX_TITLE_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

/// Default per-session inbound message cap. At the 1 MiB
/// frame cap this still bounds total inbound bytes; callers
/// running a real channel pass their own limit. File chunks
/// count toward it, so a caller receiving large files raises
/// it (a 512 MiB file at 256 KiB chunks is 2048 frames).
pub const DEFAULT_MAX_MESSAGES: usize = 100_000;

/// What one served session did, for the caller's report.
/// Counts and base names only — message contents are never
/// retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportReport {
    pub messages: usize,
    pub negotiated_caps: u32,
    pub peak_windows: usize,
    /// True when the guest sent `Shutdown` or disconnected
    /// cleanly at a frame boundary after the hello.
    pub clean_close: bool,
    pub final_state: SessionState,
    /// Guest -> host files verified and stored in the inbox.
    pub files_received: Vec<String>,
    /// Host -> guest files the guest confirmed stored.
    pub files_sent: Vec<String>,
    /// Transfers aborted by either side (policy, storage,
    /// digest, or guest refusal), counted once each. A
    /// receive suspended for resume is not counted here; it
    /// is listed in `files_retained_for_resume` instead.
    pub files_aborted: usize,
    /// Receives interrupted before completion whose partial
    /// bytes were retained in the inbox for a later resume
    /// (only when resume was negotiated): `(name, retained
    /// bytes, total size)`. These files were NOT stored
    /// under their offered name.
    pub files_retained_for_resume: Vec<(String, u64, u64)>,
    /// Host -> guest files the guest resumed from a retained
    /// offset: `(name, resumed-from offset)`. Only non-zero
    /// offsets are listed; the file still counts in
    /// `files_sent` once the guest confirms storage.
    pub files_sent_resumed_from: Vec<(String, u64)>,
    /// Queued window-control requests sent to the guest in
    /// this session (see [`ServeWindowControlOptions`]).
    pub window_control_sent: usize,
    /// Queued window-control requests offered to this
    /// session but not sent: the cap was not negotiated,
    /// the window was never known open, the session ended
    /// first, or an earlier sent close for the same window
    /// dropped them. `sent + unsent` is the number of
    /// requests offered to this session.
    pub window_control_unsent: usize,
}

/// Suspend one interrupted receiver for a later resume when
/// resume was negotiated and it holds bytes worth keeping;
/// otherwise abort it (partial removed), as before resume
/// existed. Returns a suspend failure to report: the
/// partial is still retained then, but its sidecar may read
/// active and refuse a later begin until an operator
/// clears it, so it is not listed as cleanly retained.
fn retain_or_abort(
    receiver: FileReceiver,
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

/// File-transfer configuration for [`serve_session_with_files`].
/// Both directions opt-in: no `inbox` = guest offers aborted
/// with a reason; empty `send_files` = nothing offered.
#[derive(Clone, Debug)]
pub struct ServeFileOptions {
    pub policy: FileTransferPolicy,
    pub inbox: Option<PathBuf>,
    pub send_files: Vec<PathBuf>,
}

impl Default for ServeFileOptions {
    fn default() -> Self {
        Self {
            policy: FileTransferPolicy::disabled(),
            inbox: None,
            send_files: Vec::new(),
        }
    }
}

/// Ceiling on queued window-control requests per serve call,
/// so a caller cannot queue an unbounded control burst at a
/// guest. The CLI enforces the same bound as a usage error.
pub const MAX_WINDOW_CONTROL_REQUESTS: usize = 64;

/// One queued host -> guest window-control request: ask the
/// guest to focus or close the window with this id. Ids are
/// the guest's own window ids (as reported in
/// `WindowOpened`); 0 is never a valid id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowControlRequest {
    Focus(u32),
    Close(u32),
}

impl WindowControlRequest {
    pub fn id(self) -> u32 {
        match self {
            WindowControlRequest::Focus(id) | WindowControlRequest::Close(id) => id,
        }
    }

    fn message(self) -> AgentMessage {
        match self {
            WindowControlRequest::Focus(id) => AgentMessage::WindowFocusRequest { id },
            WindowControlRequest::Close(id) => AgentMessage::WindowCloseRequest { id },
        }
    }
}

/// Window-control configuration for
/// [`serve_session_with_files_and_window_control`] and
/// [`serve_session_sequence_with_window_control`]. Empty
/// `requests` (the default) sends nothing, exactly as
/// before window control existed.
///
/// Each request is sent at most once: after the handshake,
/// only when `caps::WINDOW_CONTROL` was negotiated, and
/// only while its window is known open in the current
/// session (a `WindowOpened` seen, no `WindowClosed` since).
/// A request queued before its window opens is flushed when
/// the open arrives; one whose window never opens, or whose
/// cap was not negotiated, is never sent and is counted in
/// [`TransportReport::window_control_unsent`]. Sending a
/// close drops any later queued requests for the same
/// window. In a session sequence, requests that were never
/// sent are re-offered to later sessions; a sent request
/// (close especially) is never re-sent, and requests dropped
/// by a sent close are not re-offered either.
#[derive(Clone, Debug, Default)]
pub struct ServeWindowControlOptions {
    pub requests: Vec<WindowControlRequest>,
}

/// Fail fast on a queue that can never be sent as asked:
/// over the request ceiling, a zero window id, or the same
/// action queued twice for one window (focus-then-close for
/// one window is fine; close-then-focus is accepted here
/// and the focus is dropped when the close is sent).
fn validate_window_control(requests: &[WindowControlRequest]) -> Result<(), String> {
    if requests.len() > MAX_WINDOW_CONTROL_REQUESTS {
        return Err(format!(
            "{} window-control requests queued, over the {MAX_WINDOW_CONTROL_REQUESTS} cap",
            requests.len()
        ));
    }
    for (index, request) in requests.iter().enumerate() {
        if request.id() == 0 {
            return Err("window-control request for window id 0".into());
        }
        if requests[..index].contains(request) {
            return Err(format!("window-control request {request:?} queued twice"));
        }
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return if filled == 0 {
                    Ok(false)
                } else {
                    Err(format!(
                        "connection closed mid-frame ({filled} of {} bytes read)",
                        buf.len()
                    ))
                };
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read failed: {e}")),
        }
    }
    Ok(true)
}

fn send<W: Write>(writer: &mut W, msg: &AgentMessage) -> Result<(), String> {
    let frame = encode_message(msg)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write failed: {e}"))
}

/// Serve one guest-agent session over an already-connected
/// stream. `on_message` is called with each accepted message
/// (for logging/reporting); it cannot influence validation.
/// Returns the report on clean close, or the refusal reason
/// after sending one best-effort `Error` frame. File transfer
/// is disabled; see [`serve_session_with_files`].
pub fn serve_session<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    policy: &ClipboardPolicy,
    max_messages: usize,
    on_message: &mut dyn FnMut(&AgentMessage),
) -> Result<TransportReport, String> {
    serve_session_with_files(
        reader,
        writer,
        policy,
        &ServeFileOptions::default(),
        max_messages,
        on_message,
    )
}

/// [`serve_session`] plus file transfer: guest offers are
/// received into `files.inbox` (accepted only when the inbox
/// is configured and the receiver can begin; otherwise
/// aborted with a reason the guest can log), and each path in
/// `files.send_files` is offered host -> guest one at a time
/// after the hello, streaming on the guest's accept and
/// counting as sent only on its `FileStored`. A guest abort
/// of a sent file is recorded and the next file is offered;
/// it does not kill the session. Receiver storage/digest
/// failures abort that transfer, not the session; protocol
/// violations still end it.
pub fn serve_session_with_files<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    max_messages: usize,
    on_message: &mut dyn FnMut(&AgentMessage),
) -> Result<TransportReport, String> {
    serve_session_with_files_and_window_control(
        reader,
        writer,
        policy,
        files,
        &ServeWindowControlOptions::default(),
        max_messages,
        on_message,
    )
}

/// [`serve_session_with_files`] plus queued window control:
/// each request in `window_control.requests` is sent once,
/// after the handshake, only when `caps::WINDOW_CONTROL`
/// was negotiated and its window is known open in this
/// session (flushed when the `WindowOpened` arrives if it
/// was not open yet). Requests never sent are counted in
/// [`TransportReport::window_control_unsent`]; see
/// [`ServeWindowControlOptions`] for the full contract. An
/// invalid queue (over [`MAX_WINDOW_CONTROL_REQUESTS`], a
/// zero id, the same action twice for one window) is
/// refused before the session starts.
pub fn serve_session_with_files_and_window_control<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    window_control: &ServeWindowControlOptions,
    max_messages: usize,
    on_message: &mut dyn FnMut(&AgentMessage),
) -> Result<TransportReport, String> {
    serve_session_impl(
        reader,
        writer,
        policy,
        files,
        window_control,
        max_messages,
        on_message,
    )
    .0
}

/// One session, also returning the window-control requests
/// still pending at the end (never sent and not dropped by
/// a sent close), so a session sequence can re-offer
/// exactly those — even when the session ended in error
/// after some requests were already sent.
#[allow(clippy::too_many_arguments)]
fn serve_session_impl<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    window_control: &ServeWindowControlOptions,
    max_messages: usize,
    on_message: &mut dyn FnMut(&AgentMessage),
) -> (Result<TransportReport, String>, Vec<WindowControlRequest>) {
    if let Err(reason) = validate_window_control(&window_control.requests) {
        return (Err(reason), window_control.requests.clone());
    }
    // Open (and hash) send files before the session starts so
    // a bad path fails fast, not mid-handshake.
    let mut senders = Vec::new();
    for path in &files.send_files {
        match FileSender::open(path, files.policy.max_file_bytes) {
            Ok(sender) => senders.push(sender),
            Err(reason) => return (Err(reason), window_control.requests.clone()),
        }
    }
    let mut session = AgentSession::new();
    let mut state = ServeState {
        messages: 0,
        peak_windows: 0,
        files_received: Vec::new(),
        files_sent: Vec::new(),
        files_aborted: 0,
        files_retained_for_resume: Vec::new(),
        files_sent_resumed_from: Vec::new(),
        suspend_errors: Vec::new(),
        window_control: WindowControlQueue::new(&window_control.requests),
    };
    let result = serve_loop(
        reader,
        writer,
        policy,
        files,
        senders,
        max_messages,
        on_message,
        &mut session,
        &mut state,
    );
    let pending_window_control: Vec<WindowControlRequest> =
        state.window_control.pending.iter().copied().collect();
    let result = match result {
        Ok(clean_close) => Ok(TransportReport {
            messages: state.messages,
            negotiated_caps: session.negotiated_caps(),
            peak_windows: state.peak_windows,
            clean_close,
            final_state: session.state(),
            files_received: state.files_received,
            files_sent: state.files_sent,
            files_aborted: state.files_aborted,
            files_retained_for_resume: state.files_retained_for_resume,
            files_sent_resumed_from: state.files_sent_resumed_from,
            window_control_sent: state.window_control.sent,
            window_control_unsent: state.window_control.offered - state.window_control.sent,
        }),
        Err(reason) => {
            let mut reason = format!(
                "{reason}{}",
                retained_note(&state.files_retained_for_resume)
            );
            if !state.suspend_errors.is_empty() {
                reason.push_str(&format!("; {}", state.suspend_errors.join("; ")));
            }
            // One best-effort error frame; the guest may
            // already be gone, so a failed write changes
            // nothing about the refusal.
            let _ = send(
                writer,
                &AgentMessage::Error {
                    code: 1,
                    message: sanitize_wire_reason(&reason),
                },
            );
            Err(reason)
        }
    };
    (result, pending_window_control)
}

/// Why [`serve_session_sequence`] stopped accepting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceStop {
    /// `max_sessions` sessions were served; no further
    /// connection was accepted.
    MaxSessions,
    /// The accept closure reported no more connections
    /// (for example an accept-wait timeout elapsed).
    NoMoreConnections,
}

/// Outcome of [`serve_session_sequence`]: one entry per
/// served session, in order, plus why accepting stopped.
#[derive(Debug)]
pub struct SessionSequenceReport {
    pub sessions: Vec<Result<TransportReport, String>>,
    pub stopped: SequenceStop,
}

/// Drop send files the guest confirmed stored from the
/// remaining queue, matching by base name and removing
/// only the first remaining path per stored name, so a
/// second queued file that happens to share the name is
/// still offered. Files not in `files_sent` (aborted, or
/// retained by the guest for a later resume) stay queued.
fn drop_stored_send_files(remaining: &mut Vec<PathBuf>, files_sent: &[String]) {
    for name in files_sent {
        if let Some(pos) = remaining
            .iter()
            .position(|path| path.file_name().is_some_and(|base| base == name.as_str()))
        {
            remaining.remove(pos);
        }
    }
}

/// Serve a sequence of guest-agent sessions back to back,
/// accepting one connection per session from `accept`
/// (`Ok(None)` means no more connections, for example an
/// accept-wait timeout; an `Err` is a host-side failure and
/// propagates immediately). Each connection is a fresh
/// [`serve_session_with_files`] session — fresh validator
/// and negotiated caps — so a guest reboot simply starts
/// over with a new hello. A session that ends in error
/// (guest dropped mid-frame, protocol refusal, message
/// cap) is recorded and the sequence continues with the
/// next connection; only the accept closure can end the
/// sequence early. Stops after `max_sessions` sessions
/// without accepting again; `max_sessions == 0` is refused
/// before any accept call.
///
/// `policy`, the file inbox/policy in `files`, and
/// `max_messages` are passed through unchanged to every
/// session. Send files are re-offered each session so a
/// transfer interrupted by a drop can resume, except files
/// the guest already confirmed stored (`files_sent` in a
/// session report): those are removed from the queue and
/// never re-offered. `on_session_message` receives the
/// 0-based session index with each accepted message.
pub fn serve_session_sequence<R: Read, W: Write, A>(
    accept: A,
    max_sessions: usize,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    max_messages: usize,
    on_session_message: &mut dyn FnMut(usize, &AgentMessage),
) -> Result<SessionSequenceReport, String>
where
    A: FnMut() -> Result<Option<(R, W)>, String>,
{
    serve_session_sequence_with_window_control(
        accept,
        max_sessions,
        policy,
        files,
        &ServeWindowControlOptions::default(),
        max_messages,
        on_session_message,
    )
}

/// [`serve_session_sequence`] plus queued window control.
/// Requests are re-offered to a later session only if they
/// were never sent: once a request has been sent (close
/// especially) it is never re-sent, even if that session
/// then ended in error, and requests dropped by a sent
/// close are not re-offered either. An invalid queue is
/// refused before any accept call, like `max_sessions == 0`.
/// Lifecycle event from a session sequence, for status
/// seams that must reflect a run while it is still going.
/// Counts only by construction: the ended event borrows the
/// session result, and consumers that publish it must not
/// publish titles, file names, or error strings from it.
pub enum ServeSequenceEvent<'a> {
    SessionStarted {
        index: usize,
    },
    SessionEnded {
        index: usize,
        result: &'a Result<TransportReport, String>,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn serve_session_sequence_with_window_control<R: Read, W: Write, A>(
    accept: A,
    max_sessions: usize,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    window_control: &ServeWindowControlOptions,
    max_messages: usize,
    on_session_message: &mut dyn FnMut(usize, &AgentMessage),
) -> Result<SessionSequenceReport, String>
where
    A: FnMut() -> Result<Option<(R, W)>, String>,
{
    serve_session_sequence_with_events(
        accept,
        max_sessions,
        policy,
        files,
        window_control,
        max_messages,
        on_session_message,
        &mut |_| {},
    )
}

/// [`serve_session_sequence_with_window_control`] plus a
/// lifecycle callback: `on_event` fires when a session
/// starts (after accept, before the handshake) and when it
/// ends (clean or failed), so a status seam can track the
/// run live instead of only at the final report.
#[allow(clippy::too_many_arguments)]
pub fn serve_session_sequence_with_events<R: Read, W: Write, A>(
    mut accept: A,
    max_sessions: usize,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    window_control: &ServeWindowControlOptions,
    max_messages: usize,
    on_session_message: &mut dyn FnMut(usize, &AgentMessage),
    on_event: &mut dyn FnMut(ServeSequenceEvent<'_>),
) -> Result<SessionSequenceReport, String>
where
    A: FnMut() -> Result<Option<(R, W)>, String>,
{
    if max_sessions == 0 {
        return Err("max_sessions must be at least 1".into());
    }
    validate_window_control(&window_control.requests)?;
    let mut remaining_send_files = files.send_files.clone();
    let mut remaining_window_control = window_control.requests.clone();
    let mut sessions = Vec::new();
    while sessions.len() < max_sessions {
        let Some((mut reader, mut writer)) = accept()? else {
            return Ok(SessionSequenceReport {
                sessions,
                stopped: SequenceStop::NoMoreConnections,
            });
        };
        let index = sessions.len();
        on_event(ServeSequenceEvent::SessionStarted { index });
        let mut session_files = files.clone();
        session_files.send_files = remaining_send_files.clone();
        let session_window_control = ServeWindowControlOptions {
            requests: remaining_window_control.clone(),
        };
        let (result, pending_window_control) = serve_session_impl(
            &mut reader,
            &mut writer,
            policy,
            &session_files,
            &session_window_control,
            max_messages,
            &mut |msg| on_session_message(index, msg),
        );
        // Sent and close-dropped requests are absent from
        // the pending list, so they are never re-offered;
        // this holds even when the session ended in error.
        remaining_window_control = pending_window_control;
        if let Ok(report) = &result {
            drop_stored_send_files(&mut remaining_send_files, &report.files_sent);
        }
        on_event(ServeSequenceEvent::SessionEnded {
            index,
            result: &result,
        });
        sessions.push(result);
    }
    Ok(SessionSequenceReport {
        sessions,
        stopped: SequenceStop::MaxSessions,
    })
}

#[derive(Default)]
struct ServeState {
    messages: usize,
    peak_windows: usize,
    files_received: Vec<String>,
    files_sent: Vec<String>,
    files_aborted: usize,
    files_retained_for_resume: Vec<(String, u64, u64)>,
    files_sent_resumed_from: Vec<(String, u64)>,
    suspend_errors: Vec<String>,
    window_control: WindowControlQueue,
}

/// Pending window-control requests for one session, plus
/// the known-open windows observed in it. Known-open is
/// tracked here from accepted `WindowOpened`/`WindowClosed`
/// messages, so a request is only ever sent for a window
/// the guest currently reports open.
#[derive(Default)]
struct WindowControlQueue {
    pending: VecDeque<WindowControlRequest>,
    known_open: BTreeSet<u32>,
    /// Windows a close request was already sent for; later
    /// queued requests for them are dropped, never sent.
    close_sent: BTreeSet<u32>,
    offered: usize,
    sent: usize,
}

impl WindowControlQueue {
    fn new(requests: &[WindowControlRequest]) -> Self {
        Self {
            pending: requests.iter().copied().collect(),
            offered: requests.len(),
            ..Self::default()
        }
    }

    fn observe(&mut self, msg: &AgentMessage) {
        match msg {
            AgentMessage::WindowOpened { id, .. } => {
                self.known_open.insert(*id);
            }
            AgentMessage::WindowClosed { id } => {
                self.known_open.remove(id);
            }
            _ => {}
        }
    }

    /// Send every pending request that is currently
    /// eligible, in queue order: the session is ready (the
    /// handshake completed and the guest has not shut
    /// down), `caps::WINDOW_CONTROL` was negotiated, and
    /// the window is known open. Ineligible requests stay
    /// queued — one request waiting on an unknown window
    /// does not block later requests for known windows.
    /// A sent close drops later queued requests for the
    /// same window. A request whose write fails is removed
    /// before the error propagates, so it is never
    /// re-offered to a later session. Eligibility is
    /// decided here for queueing, then re-checked with the
    /// session validator
    /// ([`AgentSession::check_window_control_request`])
    /// before the frame goes out; a request the validator
    /// refuses stays queued rather than being sent.
    fn flush<W: Write>(&mut self, writer: &mut W, session: &AgentSession) -> Result<(), String> {
        if session.state() != SessionState::Ready
            || session.negotiated_caps() & caps::WINDOW_CONTROL == 0
            || self.pending.is_empty()
        {
            return Ok(());
        }
        let mut index = 0;
        while index < self.pending.len() {
            let request = self.pending[index];
            if self.close_sent.contains(&request.id()) {
                self.pending.remove(index);
                continue;
            }
            if !self.known_open.contains(&request.id()) {
                index += 1;
                continue;
            }
            let message = request.message();
            if session.check_window_control_request(&message).is_err() {
                index += 1;
                continue;
            }
            self.pending.remove(index);
            if matches!(request, WindowControlRequest::Close(_)) {
                self.close_sent.insert(request.id());
            }
            send(writer, &message)?;
            self.sent += 1;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_loop<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    senders: Vec<FileSender>,
    max_messages: usize,
    on_message: &mut dyn FnMut(&AgentMessage),
    session: &mut AgentSession,
    state: &mut ServeState,
) -> Result<bool, String> {
    // Receivers live in the wrapper so every inner exit —
    // clean EOF, shutdown, transport/protocol error, message
    // cap — passes the same cleanup: an interrupted receive
    // is suspended for resume when the cap was negotiated,
    // instead of being dropped and deleted.
    let mut receivers: BTreeMap<u32, FileReceiver> = BTreeMap::new();
    let result = serve_loop_inner(
        reader,
        writer,
        policy,
        files,
        senders,
        max_messages,
        on_message,
        session,
        state,
        &mut receivers,
    );
    let resume_negotiated = session.negotiated_caps() & caps::FILE_RESUME != 0;
    for (_, receiver) in std::mem::take(&mut receivers) {
        if let Some(error) = retain_or_abort(
            receiver,
            resume_negotiated,
            &mut state.files_retained_for_resume,
        ) {
            state.suspend_errors.push(error);
        }
    }
    match result {
        Ok(_) if !state.suspend_errors.is_empty() => Err(state.suspend_errors.join("; ")),
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_loop_inner<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    policy: &ClipboardPolicy,
    files: &ServeFileOptions,
    mut senders: Vec<FileSender>,
    max_messages: usize,
    on_message: &mut dyn FnMut(&AgentMessage),
    session: &mut AgentSession,
    state: &mut ServeState,
    receivers: &mut BTreeMap<u32, FileReceiver>,
) -> Result<bool, String> {
    // Host -> guest send queue: one active transfer at a time,
    // offered after the hello-ack. Ids start high so they do
    // not collide with a guest that counts from 1 (collision
    // is still validated, never assumed away).
    let mut next_send_id: u32 = 0x8000_0000;
    let mut active_send: Option<(u32, FileSender, u64)> = None;
    let mut send_queue: std::collections::VecDeque<FileSender> = senders.drain(..).collect();

    loop {
        if state.messages >= max_messages {
            return Err(format!(
                "session message cap of {max_messages} reached; closing"
            ));
        }
        let mut header = [0u8; 4];
        if !read_exact_or_eof(reader, &mut header)? {
            // EOF at a frame boundary.
            return match session.state() {
                SessionState::AwaitingHello => Err("guest disconnected before hello".into()),
                SessionState::Ready | SessionState::Closed => Ok(true),
            };
        }
        let len = u32::from_le_bytes(header) as usize;
        if len == 0 {
            return Err("zero-length frame".into());
        }
        if len > MAX_FRAME_BYTES {
            // Refused from the header: the payload buffer is
            // never allocated at the guest's say-so.
            return Err(format!(
                "declared frame length {len} is over the {MAX_FRAME_BYTES}-byte cap"
            ));
        }
        let mut frame = Vec::with_capacity(4 + len);
        frame.extend_from_slice(&header);
        frame.resize(4 + len, 0);
        if !read_exact_or_eof(reader, &mut frame[4..])? {
            return Err("connection closed before frame payload".into());
        }
        let (msg, consumed) = decode_frame(&frame)?;
        debug_assert_eq!(consumed, frame.len());
        let ack = session.accept(&msg, policy, &files.policy)?;
        state.messages += 1;
        state.peak_windows = state.peak_windows.max(session.open_windows());
        on_message(&msg);
        if let Some(ack) = ack {
            send(writer, &ack)?;
        }
        state.window_control.observe(&msg);

        match &msg {
            AgentMessage::FileOffer {
                transfer_id,
                name,
                size,
                sha256,
                ..
            } => {
                let reply = match &files.inbox {
                    Some(inbox) => match FileReceiver::begin_with_resume(
                        inbox,
                        *transfer_id,
                        name,
                        *size,
                        *sha256,
                        files.policy.max_file_bytes,
                        session.negotiated_caps() & caps::FILE_RESUME != 0,
                    ) {
                        Ok(receiver) => {
                            let resumed_from = receiver.resumed_from();
                            receivers.insert(*transfer_id, receiver);
                            if resumed_from > 0 {
                                session.resume_file_transfer(*transfer_id, resumed_from)?;
                                AgentMessage::FileResume {
                                    transfer_id: *transfer_id,
                                    offset: resumed_from,
                                }
                            } else {
                                session.accept_file_transfer(*transfer_id)?;
                                AgentMessage::FileAccept {
                                    transfer_id: *transfer_id,
                                }
                            }
                        }
                        Err(reason) => {
                            session.abort_file_transfer(*transfer_id);
                            state.files_aborted += 1;
                            AgentMessage::FileAbort {
                                transfer_id: *transfer_id,
                                reason: sanitize_wire_reason(&reason),
                            }
                        }
                    },
                    None => {
                        session.abort_file_transfer(*transfer_id);
                        state.files_aborted += 1;
                        AgentMessage::FileAbort {
                            transfer_id: *transfer_id,
                            reason: "no file inbox configured".into(),
                        }
                    }
                };
                send(writer, &reply)?;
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
                            state
                                .files_retained_for_resume
                                .retain(|(kept, _, _)| kept != &name);
                        }
                        session.abort_file_transfer(*transfer_id);
                        state.files_aborted += 1;
                        send(
                            writer,
                            &AgentMessage::FileAbort {
                                transfer_id: *transfer_id,
                                reason: sanitize_wire_reason(&reason),
                            },
                        )?;
                    }
                }
            }
            AgentMessage::FileComplete { transfer_id } => {
                if let Some(receiver) = receivers.remove(transfer_id) {
                    let name = receiver.name().to_string();
                    let reply = match receiver.finish() {
                        Ok(_) => {
                            state
                                .files_retained_for_resume
                                .retain(|(kept, _, _)| kept != &name);
                            state.files_received.push(name);
                            AgentMessage::FileStored {
                                transfer_id: *transfer_id,
                            }
                        }
                        Err(reason) => {
                            // Digest/size mismatch deletes the
                            // retained state too.
                            state
                                .files_retained_for_resume
                                .retain(|(kept, _, _)| kept != &name);
                            state.files_aborted += 1;
                            AgentMessage::FileAbort {
                                transfer_id: *transfer_id,
                                reason: sanitize_wire_reason(&reason),
                            }
                        }
                    };
                    send(writer, &reply)?;
                }
            }
            AgentMessage::FileAccept { transfer_id }
            | AgentMessage::FileResume { transfer_id, .. } => {
                if let Some((active_id, sender, resumed_from)) = &mut active_send {
                    if *active_id == *transfer_id {
                        if let AgentMessage::FileResume { offset, .. } = &msg {
                            // Guest retained `offset` bytes
                            // from an earlier session: stream
                            // only the suffix. The session
                            // validator already bounds the
                            // offset by the offered size; this
                            // check is the driver's own, and
                            // an over-size offset aborts the
                            // transfer and ends the session
                            // like other protocol violations.
                            if *offset > sender.size() {
                                let reason = format!(
                                    "file resume offset {offset} past file size {}",
                                    sender.size()
                                );
                                let _ = send(
                                    writer,
                                    &AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: reason.clone(),
                                    },
                                );
                                return Err(reason);
                            }
                            if let Err(reason) = sender.seek_to(*offset) {
                                let _ = send(
                                    writer,
                                    &AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: sanitize_wire_reason(&reason),
                                    },
                                );
                                return Err(format!(
                                    "cannot resume {} at offset {offset}: {reason}",
                                    sender.name()
                                ));
                            }
                            *resumed_from = *offset;
                        }
                        while let Some(chunk) = sender.next_chunk(*transfer_id) {
                            let chunk = chunk?;
                            if let AgentMessage::FileChunk { data, .. } = &chunk {
                                session.note_file_chunk_sent(*transfer_id, data.len() as u64)?;
                            }
                            send(writer, &chunk)?;
                        }
                        session.note_file_complete_sent(*transfer_id)?;
                        send(
                            writer,
                            &AgentMessage::FileComplete {
                                transfer_id: *transfer_id,
                            },
                        )?;
                    }
                }
            }
            AgentMessage::FileStored { transfer_id } => {
                if let Some((active_id, sender, resumed_from)) = &active_send {
                    if *active_id == *transfer_id {
                        state.files_sent.push(sender.name().to_string());
                        if *resumed_from > 0 {
                            state
                                .files_sent_resumed_from
                                .push((sender.name().to_string(), *resumed_from));
                        }
                        active_send = None;
                    }
                }
            }
            AgentMessage::FileAbort { transfer_id, .. } => {
                // Guest interrupted a receive: retain the
                // partial for a later resume when resume was
                // negotiated, instead of deleting it. That
                // is a suspension, not an abort, in the
                // report.
                let mut suspended = false;
                if let Some(receiver) = receivers.remove(transfer_id) {
                    let before = state.files_retained_for_resume.len();
                    if let Some(error) = retain_or_abort(
                        receiver,
                        session.negotiated_caps() & caps::FILE_RESUME != 0,
                        &mut state.files_retained_for_resume,
                    ) {
                        return Err(error);
                    }
                    suspended = state.files_retained_for_resume.len() > before;
                }
                if let Some((active_id, _, _)) = &active_send {
                    if *active_id == *transfer_id {
                        active_send = None;
                    }
                }
                if !suspended {
                    state.files_aborted += 1;
                }
            }
            _ => {}
        }

        // Flush queued window-control requests that became
        // eligible with this message (handshake done, cap
        // negotiated, window known open). After a shutdown
        // the session is closed and nothing is flushed.
        state.window_control.flush(writer, session)?;

        // Offer the next queued host -> guest file once the
        // session is ready and no send is active.
        if session.state() == SessionState::Ready && active_send.is_none() {
            if let Some(sender) = send_queue.pop_front() {
                let id = next_send_id;
                next_send_id = next_send_id.wrapping_add(1);
                session.note_file_offer_sent(id, sender.size(), &files.policy)?;
                let offer = sender.offer(id, false);
                send(writer, &offer)?;
                active_send = Some((id, sender, 0));
            }
        }

        if session.state() == SessionState::Closed {
            return Ok(true);
        }
    }
}

/// Serializes the umask window in [`bind_guest_socket`]:
/// umask is process-global, so two binds in this process must
/// not interleave save/set/restore.
#[cfg(unix)]
static BIND_UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Bind the host-side Unix socket a guest channel connects
/// to. An existing path (socket, file, or symlink) is
/// refused rather than unlinked — a stale socket is the
/// operator's to remove, and silently replacing a path is
/// how a channel gets hijacked. A symlinked parent component
/// is refused too: the socket would otherwise land in the
/// link target. The socket is mode 0600 from creation: only
/// the host user may talk to the session loop.
///
/// The 0600 is established by scoping the process umask to
/// 0177 around `bind` itself, never by chmod-by-path after
/// the fact: a post-bind chmod leaves a window where the
/// socket exists at the ambient-umask mode (typically 0755,
/// connectable by any local user), and chmod by path also
/// acts on whatever the path names by then, not provably on
/// the socket just bound. With umask 0177 the socket inode
/// is created 0600 atomically with the bind, so no such
/// window exists. Pure std has no umask API and this crate
/// takes no dependencies, so the libc `umask` is declared
/// directly (the same FFI pattern other Crabby crates use).
///
/// Honest limits: umask is process-global. The window is
/// held under a process-wide lock so binds in this crate
/// cannot interleave, and it spans only the `bind` call, but
/// unrelated threads creating files inside that window get
/// the stricter 0177 mask (the fail-safe direction: files
/// land more private, never more open), and foreign code
/// changing umask concurrently is not coordinated. After
/// binding, the socket's mode is verified by stat; a
/// filesystem that did not honour the mask fails the bind
/// closed (listener dropped, socket removed) rather than
/// serving on a wider mode.
#[cfg(unix)]
pub fn bind_guest_socket(
    path: &std::path::Path,
) -> Result<std::os::unix::net::UnixListener, String> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{} already exists; refusing to replace it",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            crate::detection::refuse_symlinked_dir_components(parent, "socket parent directory")?;
        }
    }
    extern "C" {
        fn umask(mask: u32) -> u32;
    }
    // A poisoned lock only means an earlier bind panicked
    // mid-window; the umask may then be left at 0177, which
    // the save below records and the restore returns to —
    // still fail-safe, so proceed rather than refusing binds
    // forever.
    let _guard = BIND_UMASK_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // SAFETY: `umask` is a plain libc call taking and
    // returning a mode value; no pointers are involved. The
    // previous mask is restored immediately after bind,
    // on success and on failure alike.
    let previous = unsafe { umask(0o177) };
    let bound = std::os::unix::net::UnixListener::bind(path);
    unsafe { umask(previous) };
    let listener = bound.map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.permissions().mode() & 0o777 == 0o600 => Ok(listener),
        Ok(md) => {
            let mode = md.permissions().mode() & 0o777;
            drop(listener);
            remove_guest_socket(path);
            Err(format!(
                "{} bound at mode {mode:04o}, not 0600; refusing to serve on it",
                path.display()
            ))
        }
        Err(e) => {
            drop(listener);
            remove_guest_socket(path);
            Err(format!(
                "cannot verify {} is mode 0600: {e}; refusing to serve on it",
                path.display()
            ))
        }
    }
}

/// Identity of the plain socket at `path`, for pinning at
/// bind time and proving at removal time that the path still
/// names the socket this process bound:
/// `(dev, ino, ctime, ctime_nsec, mtime, mtime_nsec, len,
/// mode)`. `(dev, ino)` alone is not enough: filesystems
/// such as ext4 promptly reuse a freed inode for the next
/// file created in the same directory, so a foreign socket
/// swapped onto the path can carry the very inode we pinned.
/// The timestamps (nanosecond ctime/mtime of the original
/// bind) distinguish that incarnation; any later chmod/touch
/// of our own socket also changes them and simply leaves the
/// socket in place, which is the safe direction.
#[cfg(unix)]
pub type GuestSocketIdentity = (u64, u64, i64, i64, i64, i64, u64, u32);

#[cfg(unix)]
pub fn guest_socket_identity(path: &std::path::Path) -> Option<GuestSocketIdentity> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.file_type().is_socket())
        .map(|m| {
            (
                m.dev(),
                m.ino(),
                m.ctime(),
                m.ctime_nsec(),
                m.mtime(),
                m.mtime_nsec(),
                m.len(),
                m.mode(),
            )
        })
}

/// Remove a socket this process bound, only while it still
/// names the inode pinned at bind time: a foreign socket (or
/// anything else) swapped onto the path during a long serve
/// is left exactly as found.
#[cfg(unix)]
pub fn remove_guest_socket_if_unchanged(
    path: &std::path::Path,
    identity: Option<GuestSocketIdentity>,
) {
    if identity.is_some() && guest_socket_identity(path) == identity {
        remove_guest_socket(path);
    }
}

/// Remove a socket this process bound, only if it is still
/// a socket (never a regular file someone swapped in).
/// Prefer [`remove_guest_socket_if_unchanged`] with the
/// identity pinned at bind time where the caller can.
#[cfg(unix)]
pub fn remove_guest_socket(path: &std::path::Path) {
    use std::os::unix::fs::FileTypeExt;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty()
            && crate::detection::refuse_symlinked_dir_components(parent, "socket parent directory")
                .is_err()
        {
            return;
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_agent::{caps, ClipboardFormat, PROTOCOL_VERSION};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::Cursor;
    use std::rc::Rc;

    fn policy() -> ClipboardPolicy {
        ClipboardPolicy {
            enabled: true,
            host_to_guest: true,
            guest_to_host: true,
            max_bytes: 1024,
        }
    }

    fn stream(msgs: &[AgentMessage]) -> Vec<u8> {
        msgs.iter()
            .flat_map(|m| encode_message(m).unwrap())
            .collect()
    }

    fn hello() -> AgentMessage {
        AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "fixture-agent".into(),
            caps: caps::KNOWN,
        }
    }

    #[test]
    fn full_session_over_stream() {
        let inbound = stream(&[
            hello(),
            AgentMessage::WindowOpened {
                id: 1,
                title: "Notepad".into(),
            },
            AgentMessage::Heartbeat { seq: 1 },
            AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"hello".to_vec(),
            },
            AgentMessage::WindowClosed { id: 1 },
            AgentMessage::Shutdown {
                reason: "guest exiting".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let mut seen = Vec::new();
        let report = serve_session(
            &mut reader,
            &mut writer,
            &policy(),
            DEFAULT_MAX_MESSAGES,
            &mut |m| seen.push(m.describe()),
        )
        .unwrap();
        assert_eq!(report.messages, 6);
        assert_eq!(report.negotiated_caps, caps::KNOWN);
        assert_eq!(report.peak_windows, 1);
        assert!(report.clean_close);
        assert_eq!(report.final_state, SessionState::Closed);
        assert_eq!(seen.len(), 6);
        // Exactly one host frame went back: the hello ack.
        let (ack, consumed) = decode_frame(&writer).unwrap();
        assert_eq!(consumed, writer.len());
        assert!(matches!(ack, AgentMessage::HelloAck { .. }));
    }

    #[test]
    fn clean_eof_after_hello_and_errors_before() {
        let mut reader = Cursor::new(stream(&[hello()]));
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session(&mut reader, &mut writer, &policy(), 10, &mut |_| {}).unwrap();
        assert!(report.clean_close);
        assert_eq!(report.final_state, SessionState::Ready);

        let mut reader = Cursor::new(Vec::new());
        let mut writer: Vec<u8> = Vec::new();
        let err = serve_session(&mut reader, &mut writer, &policy(), 10, &mut |_| {}).unwrap_err();
        assert!(err.contains("before hello"), "{err}");
    }

    #[test]
    fn hostile_frames_refused_with_error_frame() {
        // Oversized declared length: refused from the header,
        // payload never read or allocated.
        let mut inbound = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes().to_vec();
        inbound.extend_from_slice(&[0u8; 8]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let err = serve_session(&mut reader, &mut writer, &policy(), 10, &mut |_| {}).unwrap_err();
        assert!(err.contains("over the"), "{err}");
        let (frame, _) = decode_frame(&writer).unwrap();
        assert!(matches!(frame, AgentMessage::Error { code: 1, .. }));

        // Heartbeat before hello: session validator refusal.
        let mut reader = Cursor::new(stream(&[AgentMessage::Heartbeat { seq: 1 }]));
        let mut writer: Vec<u8> = Vec::new();
        let err = serve_session(&mut reader, &mut writer, &policy(), 10, &mut |_| {}).unwrap_err();
        assert!(err.contains("must be hello"), "{err}");

        // Truncated payload.
        let mut inbound = stream(&[hello()]);
        inbound.truncate(inbound.len() - 2);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let err = serve_session(&mut reader, &mut writer, &policy(), 10, &mut |_| {}).unwrap_err();
        assert!(err.contains("mid-frame"), "{err}");

        // Message cap closes a flooding guest.
        let mut msgs = vec![hello()];
        for seq in 1..=5 {
            msgs.push(AgentMessage::Heartbeat { seq });
        }
        let mut reader = Cursor::new(stream(&msgs));
        let mut writer: Vec<u8> = Vec::new();
        let err = serve_session(&mut reader, &mut writer, &policy(), 3, &mut |_| {}).unwrap_err();
        assert!(err.contains("message cap"), "{err}");
    }

    /// The socket is 0600 from creation even under a fully
    /// permissive ambient umask (where a bind-then-chmod
    /// would leave it briefly connectable by anyone), and
    /// the ambient umask is restored afterwards. Runs the
    /// umask manipulation in a child copy of this test
    /// binary: umask is process-global and must not leak
    /// into parallel tests.
    #[cfg(unix)]
    #[test]
    fn bind_socket_is_0600_under_permissive_umask_and_restores_it() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD_ENV: &str = "CRABBY_GUEST_BIND_UMASK_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            extern "C" {
                fn umask(mask: u32) -> u32;
            }
            // SAFETY: plain libc call, no pointers; this
            // process exists only for this check.
            unsafe { umask(0) };
            let dir = std::env::temp_dir()
                .join(format!("crabby-guest-bind-umask-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("agent.sock");
            let listener = bind_guest_socket(&path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "socket must be 0600 from creation");
            // Reading the mask back: set-and-return, then
            // put back what it reported.
            let restored = unsafe { umask(0) };
            assert_eq!(restored, 0, "bind must restore the ambient umask");
            drop(listener);
            remove_guest_socket(&path);
            let _ = std::fs::remove_dir_all(&dir);
            println!("bind-umask-child-ok");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "guest_transport::tests::bind_socket_is_0600_under_permissive_umask_and_restores_it",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("bind-umask-child-ok"),
            "child failed: status={} stdout={stdout} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_round_trip_and_bind_refusals() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;
        let dir = std::env::temp_dir().join(format!(
            "crabby-guest-transport-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.sock");
        let listener = bind_guest_socket(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Second bind on the same path is refused, not replaced.
        assert!(bind_guest_socket(&path).is_err());
        // Missing parent is refused.
        assert!(bind_guest_socket(&dir.join("nope/agent.sock")).is_err());
        // Symlinked parent is refused: the socket must not land
        // in the link target.
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("linked")).unwrap();
        let err = bind_guest_socket(&dir.join("linked/agent.sock")).unwrap_err();
        assert!(err.contains("symlinked component"), "{err}");
        assert!(!target.join("agent.sock").exists());

        let client_path = path.clone();
        let guest = std::thread::spawn(move || {
            let mut sock = UnixStream::connect(&client_path).unwrap();
            sock.write_all(&stream(&[hello()])).unwrap();
            // Read the ack frame.
            let mut header = [0u8; 4];
            sock.read_exact(&mut header).unwrap();
            let len = u32::from_le_bytes(header) as usize;
            let mut payload = vec![0u8; len];
            sock.read_exact(&mut payload).unwrap();
            let mut frame = header.to_vec();
            frame.extend_from_slice(&payload);
            let (ack, _) = decode_frame(&frame).unwrap();
            assert!(matches!(ack, AgentMessage::HelloAck { .. }));
            sock.write_all(&stream(&[AgentMessage::Shutdown {
                reason: "done".into(),
            }]))
            .unwrap();
        });
        let (mut sock, _) = listener.accept().unwrap();
        let mut reader = sock.try_clone().unwrap();
        let report = serve_session(
            &mut reader,
            &mut sock,
            &policy(),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        guest.join().unwrap();
        assert_eq!(report.messages, 2);
        assert!(report.clean_close);
        remove_guest_socket(&path);
        assert!(!path.exists());
        // A regular file at the path is never removed.
        std::fs::write(&path, b"not a socket").unwrap();
        remove_guest_socket(&path);
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();
        // Identity-pinned removal: a foreign socket swapped
        // onto the path after bind survives; the bound socket
        // itself is removed.
        let listener = bind_guest_socket(&path).unwrap();
        let identity = guest_socket_identity(&path);
        assert!(identity.is_some());
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        let foreign = std::os::unix::net::UnixListener::bind(&path).unwrap();
        remove_guest_socket_if_unchanged(&path, identity);
        assert!(path.exists(), "foreign socket left in place");
        drop(foreign);
        std::fs::remove_file(&path).unwrap();
        let listener = bind_guest_socket(&path).unwrap();
        let identity = guest_socket_identity(&path);
        drop(listener);
        remove_guest_socket_if_unchanged(&path, identity);
        assert!(!path.exists(), "bound socket removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-guest-transport-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn file_options(inbox: Option<PathBuf>, send_files: Vec<PathBuf>) -> ServeFileOptions {
        ServeFileOptions {
            policy: FileTransferPolicy::permissive(),
            inbox,
            send_files,
        }
    }

    #[test]
    fn guest_file_received_into_inbox_and_confirmed() {
        let inbox = temp_dir("inbox");
        let data = b"guest bytes over the wire".to_vec();
        let inbound = stream(&[
            hello(),
            AgentMessage::FileOffer {
                transfer_id: 1,
                guest_to_host: true,
                name: "note.txt".into(),
                size: data.len() as u64,
                sha256: crate::file_transfer::sha256(&data),
            },
            AgentMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                data: data.clone(),
            },
            AgentMessage::FileComplete { transfer_id: 1 },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(Some(inbox.clone()), Vec::new()),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.files_received, vec!["note.txt".to_string()]);
        assert_eq!(report.files_aborted, 0);
        assert_eq!(std::fs::read(inbox.join("note.txt")).unwrap(), data);
        let replies = crate::guest_agent::decode_stream(&writer).unwrap();
        assert!(matches!(replies[0], AgentMessage::HelloAck { .. }));
        assert!(matches!(
            replies[1],
            AgentMessage::FileAccept { transfer_id: 1 }
        ));
        assert!(matches!(
            replies[2],
            AgentMessage::FileStored { transfer_id: 1 }
        ));
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn guest_file_aborted_without_inbox_or_on_digest_mismatch() {
        let data = b"abc".to_vec();
        let offer = AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: true,
            name: "a.bin".into(),
            size: 3,
            sha256: crate::file_transfer::sha256(b"xyz"),
        };
        // No inbox: offer aborted, session continues to shutdown.
        let inbound = stream(&[
            hello(),
            offer.clone(),
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(None, Vec::new()),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.files_aborted, 1);
        assert!(report.files_received.is_empty());
        let replies = crate::guest_agent::decode_stream(&writer).unwrap();
        assert!(matches!(
            &replies[1],
            AgentMessage::FileAbort { reason, .. } if reason.contains("no file inbox")
        ));
        // Digest mismatch: chunks accepted, complete rejected,
        // nothing stored, session still clean.
        let inbox = temp_dir("mismatch");
        let inbound = stream(&[
            hello(),
            offer,
            AgentMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                data,
            },
            AgentMessage::FileComplete { transfer_id: 1 },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(Some(inbox.clone()), Vec::new()),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.files_aborted, 1);
        assert!(report.clean_close);
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn host_file_offered_and_counted_sent_on_stored() {
        let dir = temp_dir("send");
        let path = dir.join("host.bin");
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        // Guest script: hello, accept the host offer (id starts
        // at 0x8000_0000), confirm stored, shutdown. The host
        // streams chunks between accept and stored; the stream
        // fixture pre-scripts the replies in order.
        let inbound = stream(&[
            hello(),
            AgentMessage::FileAccept {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::FileStored {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(None, vec![path]),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.files_sent, vec!["host.bin".to_string()]);
        let frames = crate::guest_agent::decode_stream(&writer).unwrap();
        // ack, offer, chunk(s), complete.
        assert!(matches!(frames[0], AgentMessage::HelloAck { .. }));
        match &frames[1] {
            AgentMessage::FileOffer {
                transfer_id,
                guest_to_host,
                name,
                size,
                sha256,
            } => {
                assert_eq!(*transfer_id, 0x8000_0000);
                assert!(!guest_to_host);
                assert_eq!(name, "host.bin");
                assert_eq!(*size, data.len() as u64);
                assert_eq!(*sha256, crate::file_transfer::sha256(&data));
            }
            other => panic!("expected offer, got {}", other.describe()),
        }
        let mut reassembled = Vec::new();
        for frame in &frames[2..] {
            if let AgentMessage::FileChunk { data, .. } = frame {
                reassembled.extend_from_slice(data);
            }
        }
        assert_eq!(reassembled, data);
        assert!(matches!(
            frames.last().unwrap(),
            AgentMessage::FileComplete { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn hello_with_caps(caps_offered: u32) -> AgentMessage {
        AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "fixture-agent".into(),
            caps: caps_offered,
        }
    }

    #[cfg(unix)]
    fn read_msg(stream: &mut std::os::unix::net::UnixStream) -> AgentMessage {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).unwrap();
        let len = u32::from_le_bytes(header) as usize;
        let mut frame = header.to_vec();
        frame.resize(4 + len, 0);
        stream.read_exact(&mut frame[4..]).unwrap();
        decode_frame(&frame).unwrap().0
    }

    #[cfg(unix)]
    fn write_msg(stream: &mut std::os::unix::net::UnixStream, msg: &AgentMessage) {
        stream.write_all(&encode_message(msg).unwrap()).unwrap();
    }

    /// Serve one session on a fresh socket in `dir`, logging
    /// every inbound chunk's `(offset, len)`.
    #[cfg(unix)]
    fn serve_once(
        dir: &std::path::Path,
        inbox: Option<PathBuf>,
        chunk_log: std::sync::Arc<std::sync::Mutex<Vec<(u64, usize)>>>,
    ) -> (
        PathBuf,
        std::thread::JoinHandle<Result<TransportReport, String>>,
    ) {
        let path = dir.join("agent.sock");
        remove_guest_socket(&path);
        let listener = bind_guest_socket(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut reader = sock.try_clone().unwrap();
            serve_session_with_files(
                &mut reader,
                &mut sock,
                &policy(),
                &file_options(inbox, Vec::new()),
                DEFAULT_MAX_MESSAGES,
                &mut |msg| {
                    if let AgentMessage::FileChunk { offset, data, .. } = msg {
                        chunk_log.lock().unwrap().push((*offset, data.len()));
                    }
                },
            )
        });
        (path, handle)
    }

    /// Raw guest: offer `payload.bin`, send `partial` bytes,
    /// then drop the connection mid-transfer.
    #[cfg(unix)]
    fn interrupted_guest_send(
        dir: &std::path::Path,
        inbox: &std::path::Path,
        data: &[u8],
        partial: usize,
        caps_offered: u32,
    ) -> TransportReport {
        let (path, server) = serve_once(
            dir,
            Some(inbox.to_path_buf()),
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let mut guest = std::os::unix::net::UnixStream::connect(&path).unwrap();
        guest
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        write_msg(&mut guest, &hello_with_caps(caps_offered));
        match read_msg(&mut guest) {
            AgentMessage::HelloAck { caps: granted, .. } => {
                assert_eq!(granted, caps_offered & caps::KNOWN)
            }
            other => panic!("expected hello-ack, got {}", other.describe()),
        }
        write_msg(
            &mut guest,
            &AgentMessage::FileOffer {
                transfer_id: 1,
                guest_to_host: true,
                name: "payload.bin".into(),
                size: data.len() as u64,
                sha256: crate::file_transfer::sha256(data),
            },
        );
        match read_msg(&mut guest) {
            AgentMessage::FileAccept { transfer_id: 1 } => {}
            other => panic!("expected file-accept, got {}", other.describe()),
        }
        write_msg(
            &mut guest,
            &AgentMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                data: data[..partial].to_vec(),
            },
        );
        drop(guest);
        server.join().unwrap().unwrap()
    }

    #[cfg(unix)]
    fn inbox_entry_names(inbox: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(inbox)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_receive_resumes_over_socket_with_only_suffix() {
        let dir = temp_dir("resume-e2e");
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
        let partial = 100_000usize;

        // Session 1: guest drops mid-transfer. The partial
        // is retained as dotfiles, never under the final
        // name, and reported retained — not received.
        let report = interrupted_guest_send(
            &dir,
            &inbox,
            &data,
            partial,
            caps::FILE_TRANSFER | caps::FILE_RESUME,
        );
        assert!(report.files_received.is_empty());
        assert_eq!(report.files_aborted, 0);
        assert_eq!(
            report.files_retained_for_resume,
            vec![("payload.bin".to_string(), partial as u64, data.len() as u64)]
        );
        assert!(!inbox.join("payload.bin").exists());
        let retained = inbox_entry_names(&inbox);
        assert_eq!(retained.len(), 2, "partial + sidecar: {retained:?}");
        assert!(retained.iter().all(|n| n.starts_with('.')), "{retained:?}");

        // Session 2: the real client re-offers the same file;
        // the host answers FileResume and only the suffix
        // crosses the socket.
        let send_path = dir.join("payload.bin");
        std::fs::write(&send_path, &data).unwrap();
        let chunk_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (path, server) = serve_once(&dir, Some(inbox.clone()), chunk_log.clone());
        let client = crate::guest_agent_client::run_client_with_files(
            &path,
            "fixture-agent",
            caps::FILE_TRANSFER,
            &[],
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(10),
            &crate::guest_agent_client::ClientFileOptions {
                send_file: Some(send_path),
                inbox: None,
                max_file_bytes: crate::guest_agent::MAX_FILE_BYTES,
            },
        )
        .unwrap();
        let report = server.join().unwrap().unwrap();
        assert_eq!(client.files_sent, vec!["payload.bin".to_string()]);
        assert_eq!(
            client.files_sent_resumed_from,
            vec![("payload.bin".to_string(), partial as u64)]
        );
        assert_eq!(report.files_received, vec!["payload.bin".to_string()]);
        assert!(report.files_retained_for_resume.is_empty());
        assert_eq!(
            report.negotiated_caps & caps::FILE_RESUME,
            caps::FILE_RESUME
        );
        let chunks = chunk_log.lock().unwrap();
        assert_eq!(
            chunks.first().map(|(offset, _)| *offset),
            Some(partial as u64)
        );
        assert_eq!(
            chunks.iter().map(|(_, len)| len).sum::<usize>(),
            data.len() - partial,
            "only suffix bytes crossed: {chunks:?}"
        );
        drop(chunks);
        assert_eq!(std::fs::read(inbox.join("payload.bin")).unwrap(), data);
        assert_eq!(
            inbox_entry_names(&inbox),
            vec!["payload.bin".to_string()],
            "sidecar and partial are gone after the stored resume"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn no_resume_cap_peer_gets_fresh_accept_and_full_resend() {
        let dir = temp_dir("resume-nocap");
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 241) as u8).collect();
        let partial = 100_000usize;
        let report = interrupted_guest_send(
            &dir,
            &inbox,
            &data,
            partial,
            caps::FILE_TRANSFER | caps::FILE_RESUME,
        );
        assert_eq!(report.files_retained_for_resume.len(), 1);

        // Same offer from a peer that does not negotiate
        // resume: fresh FileAccept from 0, full resend, the
        // retained state is discarded.
        let (path, server) = serve_once(
            &dir,
            Some(inbox.clone()),
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let mut guest = std::os::unix::net::UnixStream::connect(&path).unwrap();
        guest
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        write_msg(&mut guest, &hello_with_caps(caps::FILE_TRANSFER));
        match read_msg(&mut guest) {
            AgentMessage::HelloAck { caps: granted, .. } => {
                assert_eq!(granted, caps::FILE_TRANSFER)
            }
            other => panic!("expected hello-ack, got {}", other.describe()),
        }
        write_msg(
            &mut guest,
            &AgentMessage::FileOffer {
                transfer_id: 1,
                guest_to_host: true,
                name: "payload.bin".into(),
                size: data.len() as u64,
                sha256: crate::file_transfer::sha256(&data),
            },
        );
        match read_msg(&mut guest) {
            AgentMessage::FileAccept { transfer_id: 1 } => {}
            other => panic!("expected fresh file-accept, got {}", other.describe()),
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + 100_000).min(data.len());
            write_msg(
                &mut guest,
                &AgentMessage::FileChunk {
                    transfer_id: 1,
                    offset: offset as u64,
                    data: data[offset..end].to_vec(),
                },
            );
            offset = end;
        }
        write_msg(&mut guest, &AgentMessage::FileComplete { transfer_id: 1 });
        match read_msg(&mut guest) {
            AgentMessage::FileStored { transfer_id: 1 } => {}
            other => panic!("expected file-stored, got {}", other.describe()),
        }
        write_msg(
            &mut guest,
            &AgentMessage::Shutdown {
                reason: "done".into(),
            },
        );
        drop(guest);
        let report = server.join().unwrap().unwrap();
        assert_eq!(report.files_received, vec!["payload.bin".to_string()]);
        assert!(report.files_retained_for_resume.is_empty());
        assert_eq!(std::fs::read(inbox.join("payload.bin")).unwrap(), data);
        assert_eq!(inbox_entry_names(&inbox), vec!["payload.bin".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_receive_without_resume_cap_cleans_up() {
        let inbox = temp_dir("resume-cleanup");
        let data = b"0123456789".to_vec();
        // EOF mid-transfer, resume not negotiated: partial
        // removed, nothing retained, nothing stored.
        let inbound = stream(&[
            hello_with_caps(caps::FILE_TRANSFER),
            AgentMessage::FileOffer {
                transfer_id: 1,
                guest_to_host: true,
                name: "a.bin".into(),
                size: data.len() as u64,
                sha256: crate::file_transfer::sha256(&data),
            },
            AgentMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                data: data[..4].to_vec(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(Some(inbox.clone()), Vec::new()),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert!(report.files_received.is_empty());
        assert!(report.files_retained_for_resume.is_empty());
        assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn peer_abort_mid_receive_suspends_for_resume() {
        let inbox = temp_dir("resume-abort");
        let data = b"0123456789".to_vec();
        let inbound = stream(&[
            hello_with_caps(caps::FILE_TRANSFER | caps::FILE_RESUME),
            AgentMessage::FileOffer {
                transfer_id: 1,
                guest_to_host: true,
                name: "a.bin".into(),
                size: data.len() as u64,
                sha256: crate::file_transfer::sha256(&data),
            },
            AgentMessage::FileChunk {
                transfer_id: 1,
                offset: 0,
                data: data[..4].to_vec(),
            },
            AgentMessage::FileAbort {
                transfer_id: 1,
                reason: "guest going away".into(),
            },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(Some(inbox.clone()), Vec::new()),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert!(report.files_received.is_empty());
        assert_eq!(report.files_aborted, 0, "suspension is not an abort");
        assert_eq!(
            report.files_retained_for_resume,
            vec![("a.bin".to_string(), 4, 10)]
        );
        assert!(!inbox.join("a.bin").exists());
        let _ = std::fs::remove_dir_all(&inbox);
    }

    #[test]
    fn host_send_resumes_from_guest_offset() {
        let dir = temp_dir("resume-send");
        let path = dir.join("host.bin");
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let inbound = stream(&[
            hello_with_caps(caps::FILE_TRANSFER | caps::FILE_RESUME),
            AgentMessage::FileResume {
                transfer_id: 0x8000_0000,
                offset: 400,
            },
            AgentMessage::FileStored {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(None, vec![path]),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.files_sent, vec!["host.bin".to_string()]);
        assert_eq!(
            report.files_sent_resumed_from,
            vec![("host.bin".to_string(), 400)]
        );
        let frames = crate::guest_agent::decode_stream(&writer).unwrap();
        let mut reassembled = Vec::new();
        let mut first_offset = None;
        for frame in &frames {
            if let AgentMessage::FileChunk { offset, data, .. } = frame {
                first_offset.get_or_insert(*offset);
                reassembled.extend_from_slice(data);
            }
        }
        assert_eq!(first_offset, Some(400));
        assert_eq!(reassembled, data[400..]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_send_refuses_resume_offset_past_size() {
        let dir = temp_dir("resume-oversize");
        let path = dir.join("host.bin");
        std::fs::write(&path, vec![7u8; 1000]).unwrap();
        let inbound = stream(&[
            hello_with_caps(caps::FILE_TRANSFER | caps::FILE_RESUME),
            AgentMessage::FileResume {
                transfer_id: 0x8000_0000,
                offset: 1001,
            },
        ]);
        let mut reader = Cursor::new(inbound);
        let mut writer: Vec<u8> = Vec::new();
        let err = serve_session_with_files(
            &mut reader,
            &mut writer,
            &policy(),
            &file_options(None, vec![path]),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(err.contains("offset"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writer whose bytes stay inspectable after the
    /// session that owned it ends.
    #[derive(Clone, Default)]
    struct SharedWriter(Rc<RefCell<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Accept closure serving one scripted inbound stream
    /// per entry (`None` = no more connections), plus the
    /// writers it handed out and its call count.
    #[allow(clippy::type_complexity)]
    fn scripted_accept(
        scripts: Vec<Option<Vec<u8>>>,
    ) -> (
        impl FnMut() -> Result<Option<(Cursor<Vec<u8>>, SharedWriter)>, String>,
        Rc<RefCell<Vec<SharedWriter>>>,
        Rc<RefCell<usize>>,
    ) {
        let mut queue: VecDeque<Option<Vec<u8>>> = scripts.into_iter().collect();
        let writers = Rc::new(RefCell::new(Vec::new()));
        let calls = Rc::new(RefCell::new(0usize));
        let writers_seen = writers.clone();
        let calls_seen = calls.clone();
        let accept = move || {
            *calls.borrow_mut() += 1;
            Ok(queue.pop_front().unwrap_or(None).map(|inbound| {
                let writer = SharedWriter::default();
                writers.borrow_mut().push(writer.clone());
                (Cursor::new(inbound), writer)
            }))
        };
        (accept, writers_seen, calls_seen)
    }

    fn clean_script() -> Vec<u8> {
        stream(&[
            hello(),
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ])
    }

    fn window_control_options(requests: Vec<WindowControlRequest>) -> ServeWindowControlOptions {
        ServeWindowControlOptions { requests }
    }

    /// Serve one scripted session with queued window
    /// control; returns the report and the host frames sent.
    fn serve_window_control(
        inbound: &[AgentMessage],
        requests: Vec<WindowControlRequest>,
    ) -> (TransportReport, Vec<AgentMessage>) {
        let mut reader = Cursor::new(stream(inbound));
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session_with_files_and_window_control(
            &mut reader,
            &mut writer,
            &policy(),
            &ServeFileOptions::default(),
            &window_control_options(requests),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        let frames = crate::guest_agent::decode_stream(&writer).unwrap();
        (report, frames)
    }

    fn opened(id: u32) -> AgentMessage {
        AgentMessage::WindowOpened {
            id,
            title: format!("window {id}"),
        }
    }

    fn shutdown() -> AgentMessage {
        AgentMessage::Shutdown {
            reason: "done".into(),
        }
    }

    #[test]
    fn window_control_flushes_when_window_opens() {
        // Queued before the window is known: nothing is sent
        // at the handshake, the request flushes on the open.
        let (report, frames) = serve_window_control(
            &[hello(), opened(1), shutdown()],
            vec![WindowControlRequest::Focus(1)],
        );
        assert_eq!(report.window_control_sent, 1);
        assert_eq!(report.window_control_unsent, 0);
        assert_eq!(frames.len(), 2);
        assert!(matches!(frames[0], AgentMessage::HelloAck { .. }));
        assert!(matches!(
            frames[1],
            AgentMessage::WindowFocusRequest { id: 1 }
        ));
    }

    #[test]
    fn window_control_already_open_flushes_in_queue_order() {
        // Both requests for window 1 flush together, in
        // queue order, when it opens; window 2's request
        // waits for its own open and does not block them.
        let (report, frames) = serve_window_control(
            &[hello(), opened(1), opened(2), shutdown()],
            vec![
                WindowControlRequest::Focus(2),
                WindowControlRequest::Focus(1),
                WindowControlRequest::Close(1),
            ],
        );
        assert_eq!(report.window_control_sent, 3);
        assert_eq!(report.window_control_unsent, 0);
        assert!(matches!(
            frames[1],
            AgentMessage::WindowFocusRequest { id: 1 }
        ));
        assert!(matches!(
            frames[2],
            AgentMessage::WindowCloseRequest { id: 1 }
        ));
        assert!(matches!(
            frames[3],
            AgentMessage::WindowFocusRequest { id: 2 }
        ));
    }

    #[test]
    fn window_control_unknown_or_closed_window_never_sent() {
        // Window 9 never opens; window 1 opens and closes
        // with no request queued for it. Nothing is sent.
        let (report, frames) = serve_window_control(
            &[
                hello(),
                opened(1),
                AgentMessage::WindowClosed { id: 1 },
                shutdown(),
            ],
            vec![
                WindowControlRequest::Focus(9),
                WindowControlRequest::Close(9),
            ],
        );
        assert_eq!(report.window_control_sent, 0);
        assert_eq!(report.window_control_unsent, 2);
        assert_eq!(frames.len(), 1, "hello-ack only: {frames:?}");
    }

    #[test]
    fn window_control_not_negotiated_stays_unsent() {
        // The guest offers windows but not window control:
        // the known-open window gets no request.
        let (report, frames) = serve_window_control(
            &[hello_with_caps(caps::WINDOWS), opened(1), shutdown()],
            vec![WindowControlRequest::Close(1)],
        );
        assert_eq!(report.negotiated_caps & caps::WINDOW_CONTROL, 0);
        assert_eq!(report.window_control_sent, 0);
        assert_eq!(report.window_control_unsent, 1);
        assert_eq!(frames.len(), 1, "hello-ack only: {frames:?}");
    }

    #[test]
    fn window_control_close_drops_later_same_window_requests() {
        let (report, frames) = serve_window_control(
            &[hello(), opened(1), opened(2), shutdown()],
            vec![
                WindowControlRequest::Close(1),
                WindowControlRequest::Focus(1),
                WindowControlRequest::Focus(2),
            ],
        );
        assert_eq!(report.window_control_sent, 2);
        assert_eq!(report.window_control_unsent, 1);
        assert!(matches!(
            frames[1],
            AgentMessage::WindowCloseRequest { id: 1 }
        ));
        assert!(matches!(
            frames[2],
            AgentMessage::WindowFocusRequest { id: 2 }
        ));
        assert_eq!(frames.len(), 3);
    }

    #[test]
    fn window_control_invalid_queue_refused_before_session() {
        for requests in [
            vec![WindowControlRequest::Focus(0)],
            vec![
                WindowControlRequest::Focus(1),
                WindowControlRequest::Focus(1),
            ],
            (1..=MAX_WINDOW_CONTROL_REQUESTS as u32 + 1)
                .map(WindowControlRequest::Focus)
                .collect(),
        ] {
            let mut reader = Cursor::new(stream(&[hello(), shutdown()]));
            let mut writer: Vec<u8> = Vec::new();
            let err = serve_session_with_files_and_window_control(
                &mut reader,
                &mut writer,
                &policy(),
                &ServeFileOptions::default(),
                &window_control_options(requests),
                DEFAULT_MAX_MESSAGES,
                &mut |_| {},
            )
            .unwrap_err();
            assert!(err.contains("window-control"), "{err}");
            assert!(writer.is_empty(), "nothing sent for an invalid queue");
        }
        // No requests queued: counts are zero, as before.
        let mut reader = Cursor::new(clean_script());
        let mut writer: Vec<u8> = Vec::new();
        let report = serve_session(
            &mut reader,
            &mut writer,
            &policy(),
            DEFAULT_MAX_MESSAGES,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(report.window_control_sent, 0);
        assert_eq!(report.window_control_unsent, 0);
    }

    #[test]
    fn sequence_window_control_sent_never_resent_unsent_reoffered() {
        // Session 1: window 1 opens (close sent, later focus
        // for it dropped), window 2 never opens (focus stays
        // pending). Session 2: both windows open; only the
        // never-sent focus(2) goes out — the close is not
        // re-sent and the dropped focus(1) is not re-offered.
        let first = stream(&[hello(), opened(1), shutdown()]);
        let second = stream(&[hello(), opened(1), opened(2), shutdown()]);
        let (accept, writers, _calls) = scripted_accept(vec![Some(first), Some(second)]);
        let report = serve_session_sequence_with_window_control(
            accept,
            2,
            &policy(),
            &ServeFileOptions::default(),
            &window_control_options(vec![
                WindowControlRequest::Close(1),
                WindowControlRequest::Focus(1),
                WindowControlRequest::Focus(2),
            ]),
            DEFAULT_MAX_MESSAGES,
            &mut |_, _| {},
        )
        .unwrap();
        let first = report.sessions[0].as_ref().unwrap();
        assert_eq!(first.window_control_sent, 1);
        assert_eq!(first.window_control_unsent, 2);
        let second = report.sessions[1].as_ref().unwrap();
        assert_eq!(second.window_control_sent, 1);
        assert_eq!(second.window_control_unsent, 0);
        let writers = writers.borrow();
        let first_frames = crate::guest_agent::decode_stream(&writers[0].0.borrow()).unwrap();
        assert!(matches!(
            first_frames[1],
            AgentMessage::WindowCloseRequest { id: 1 }
        ));
        let second_frames = crate::guest_agent::decode_stream(&writers[1].0.borrow()).unwrap();
        assert_eq!(second_frames.len(), 2, "ack + focus(2): {second_frames:?}");
        assert!(matches!(
            second_frames[1],
            AgentMessage::WindowFocusRequest { id: 2 }
        ));
    }

    #[test]
    fn sequence_two_clean_sessions_stop_at_max() {
        let first = stream(&[
            hello(),
            AgentMessage::Heartbeat { seq: 1 },
            AgentMessage::Shutdown {
                reason: "rebooting".into(),
            },
        ]);
        // A third script is queued but must never be
        // accepted once max_sessions is reached.
        let (accept, _writers, calls) = scripted_accept(vec![
            Some(first),
            Some(clean_script()),
            Some(clean_script()),
        ]);
        let mut indices = Vec::new();
        let report = serve_session_sequence(
            accept,
            2,
            &policy(),
            &ServeFileOptions::default(),
            DEFAULT_MAX_MESSAGES,
            &mut |index, _msg| indices.push(index),
        )
        .unwrap();
        assert_eq!(report.stopped, SequenceStop::MaxSessions);
        assert_eq!(report.sessions.len(), 2);
        for session in &report.sessions {
            let session = session.as_ref().unwrap();
            assert!(session.clean_close);
            // Fresh validator per session: the second hello
            // is accepted, not refused as a duplicate.
            assert_eq!(session.negotiated_caps, caps::KNOWN);
        }
        assert_eq!(report.sessions[0].as_ref().unwrap().messages, 3);
        assert_eq!(report.sessions[1].as_ref().unwrap().messages, 2);
        assert_eq!(indices, vec![0, 0, 0, 1, 1]);
        assert_eq!(*calls.borrow(), 2, "no accept past max_sessions");
    }

    #[test]
    fn sequence_continues_after_session_error() {
        // Guest drops mid-frame (reboot), then reconnects
        // and serves cleanly: the error is recorded, the
        // host sequence is not killed by it.
        let mut truncated = stream(&[hello()]);
        truncated.truncate(truncated.len() - 2);
        let (accept, _writers, _calls) =
            scripted_accept(vec![Some(truncated), Some(clean_script())]);
        let mut indices = Vec::new();
        let report = serve_session_sequence(
            accept,
            2,
            &policy(),
            &ServeFileOptions::default(),
            DEFAULT_MAX_MESSAGES,
            &mut |index, _msg| indices.push(index),
        )
        .unwrap();
        assert_eq!(report.stopped, SequenceStop::MaxSessions);
        assert_eq!(report.sessions.len(), 2);
        let err = report.sessions[0].as_ref().unwrap_err();
        assert!(err.contains("mid-frame"), "{err}");
        assert!(report.sessions[1].as_ref().unwrap().clean_close);
        assert_eq!(indices, vec![1, 1]);
    }

    #[test]
    fn sequence_accept_none_stops_keeping_prior_sessions() {
        let (accept, _writers, calls) =
            scripted_accept(vec![Some(clean_script()), None, Some(clean_script())]);
        let report = serve_session_sequence(
            accept,
            5,
            &policy(),
            &ServeFileOptions::default(),
            DEFAULT_MAX_MESSAGES,
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(report.stopped, SequenceStop::NoMoreConnections);
        assert_eq!(report.sessions.len(), 1);
        assert!(report.sessions[0].as_ref().unwrap().clean_close);
        assert_eq!(*calls.borrow(), 2);
    }

    #[test]
    fn sequence_zero_max_sessions_refused_without_accept() {
        let (accept, _writers, calls) = scripted_accept(vec![Some(clean_script())]);
        let err = serve_session_sequence(
            accept,
            0,
            &policy(),
            &ServeFileOptions::default(),
            DEFAULT_MAX_MESSAGES,
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(err.contains("max_sessions"), "{err}");
        assert_eq!(*calls.borrow(), 0);
    }

    #[test]
    fn sequence_accept_error_propagates() {
        let mut accepted = 0usize;
        let inbound = clean_script();
        let accept = move || {
            accepted += 1;
            if accepted == 1 {
                Ok(Some((
                    Cursor::new(inbound.clone()),
                    SharedWriter::default(),
                )))
            } else {
                Err("listener gone".to_string())
            }
        };
        let err = serve_session_sequence(
            accept,
            5,
            &policy(),
            &ServeFileOptions::default(),
            DEFAULT_MAX_MESSAGES,
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(err.contains("listener gone"), "{err}");
    }

    #[test]
    fn drop_stored_send_files_removes_first_name_match_only() {
        let mut remaining = vec![
            PathBuf::from("/a/host.bin"),
            PathBuf::from("/b/host.bin"),
            PathBuf::from("/c/other.bin"),
        ];
        drop_stored_send_files(&mut remaining, &["host.bin".to_string()]);
        // The second host.bin and the unstored other.bin
        // stay queued for the next session.
        assert_eq!(
            remaining,
            vec![PathBuf::from("/b/host.bin"), PathBuf::from("/c/other.bin")]
        );
        drop_stored_send_files(&mut remaining, &["missing.bin".to_string()]);
        assert_eq!(remaining.len(), 2);
    }

    #[test]
    fn sequence_stored_send_file_not_reoffered_next_session() {
        let dir = temp_dir("sequence-send");
        let path = dir.join("host.bin");
        std::fs::write(&path, b"host bytes").unwrap();
        let stored = stream(&[
            hello_with_caps(caps::FILE_TRANSFER),
            AgentMessage::FileAccept {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::FileStored {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let idle = stream(&[
            hello_with_caps(caps::FILE_TRANSFER),
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let (accept, writers, _calls) = scripted_accept(vec![Some(stored), Some(idle)]);
        let report = serve_session_sequence(
            accept,
            2,
            &policy(),
            &file_options(None, vec![path]),
            DEFAULT_MAX_MESSAGES,
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(report.stopped, SequenceStop::MaxSessions);
        assert_eq!(
            report.sessions[0].as_ref().unwrap().files_sent,
            vec!["host.bin".to_string()]
        );
        assert!(report.sessions[1].as_ref().unwrap().files_sent.is_empty());
        let writers = writers.borrow();
        let first = crate::guest_agent::decode_stream(&writers[0].0.borrow()).unwrap();
        assert!(first.iter().any(|frame| matches!(
            frame,
            AgentMessage::FileOffer { name, .. } if name == "host.bin"
        )));
        // Session 2 got only the hello ack: the stored file
        // was not offered again.
        let second = crate::guest_agent::decode_stream(&writers[1].0.borrow()).unwrap();
        assert_eq!(second.len(), 1);
        assert!(matches!(second[0], AgentMessage::HelloAck { .. }));
        drop(writers);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sequence_aborted_send_file_reoffered_next_session() {
        let dir = temp_dir("sequence-reoffer");
        let path = dir.join("host.bin");
        std::fs::write(&path, b"host bytes").unwrap();
        let aborted = stream(&[
            hello_with_caps(caps::FILE_TRANSFER),
            AgentMessage::FileAbort {
                transfer_id: 0x8000_0000,
                reason: "not now".into(),
            },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let stored = stream(&[
            hello_with_caps(caps::FILE_TRANSFER),
            AgentMessage::FileAccept {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::FileStored {
                transfer_id: 0x8000_0000,
            },
            AgentMessage::Shutdown {
                reason: "done".into(),
            },
        ]);
        let (accept, writers, _calls) = scripted_accept(vec![Some(aborted), Some(stored)]);
        let report = serve_session_sequence(
            accept,
            2,
            &policy(),
            &file_options(None, vec![path]),
            DEFAULT_MAX_MESSAGES,
            &mut |_, _| {},
        )
        .unwrap();
        let first = report.sessions[0].as_ref().unwrap();
        assert!(first.files_sent.is_empty());
        assert_eq!(first.files_aborted, 1);
        assert_eq!(
            report.sessions[1].as_ref().unwrap().files_sent,
            vec!["host.bin".to_string()],
            "aborted file stays queued and is stored next session"
        );
        let writers = writers.borrow();
        for writer in writers.iter() {
            let frames = crate::guest_agent::decode_stream(&writer.0.borrow()).unwrap();
            assert!(frames.iter().any(|frame| matches!(
                frame,
                AgentMessage::FileOffer { name, .. } if name == "host.bin"
            )));
        }
        drop(writers);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 512 MiB ceiling soak over a real Unix socket between
    /// the host serve path and the guest client path.
    /// Ignored in normal suites (half a gigabyte of disk IO
    /// and several streaming SHA-256 passes); run explicitly
    /// with `-- --ignored soak_512mib --nocapture`.
    #[cfg(unix)]
    #[test]
    #[ignore = "512 MiB soak; run explicitly with --ignored soak_512mib"]
    fn soak_512mib_full_transfer_over_unix_socket() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        struct TempGuard(PathBuf);
        impl Drop for TempGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let started = std::time::Instant::now();
        // Not temp_dir(): /tmp is often a small tmpfs that
        // cannot hold the send file plus the stored file
        // (1 GiB together). Scratch under the cargo target
        // directory instead, on the real disk, and clean up
        // via the guard even on panic.
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
        let dir = base.join(format!("crabby-soak-512mib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TempGuard(dir.clone());
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        // A pre-existing inbox file must survive untouched:
        // the soak file publishes beside it, never over it.
        std::fs::write(inbox.join("sentinel.txt"), b"keep me").unwrap();

        // Generate exactly MAX_FILE_BYTES of deterministic
        // content streaming in 256 KiB blocks (the pattern
        // varies per 4 KiB segment), hashing as we go so
        // neither side ever holds the file in RAM.
        let size = crate::guest_agent::MAX_FILE_BYTES;
        assert_eq!(size % (256 * 1024), 0);
        let send_path = dir.join("soak.bin");
        let mut hasher = crate::file_transfer::Sha256::new();
        {
            let mut file = std::fs::File::create(&send_path).unwrap();
            let mut block = vec![0u8; 256 * 1024];
            let mut offset: u64 = 0;
            while offset < size {
                for (i, segment) in block.chunks_mut(4096).enumerate() {
                    let segment_index = (offset / 4096) + i as u64;
                    segment.fill((segment_index % 251) as u8);
                }
                file.write_all(&block).unwrap();
                hasher.update(&block);
                offset += block.len() as u64;
            }
            file.sync_all().unwrap();
        }
        let expected_digest = hasher.finalize();
        assert_eq!(std::fs::metadata(&send_path).unwrap().len(), size);

        let chunk_count = std::sync::Arc::new(AtomicUsize::new(0));
        let chunk_bytes = std::sync::Arc::new(AtomicU64::new(0));
        let path = dir.join("agent.sock");
        let listener = bind_guest_socket(&path).unwrap();
        let server_inbox = inbox.clone();
        let server_chunks = chunk_count.clone();
        let server_bytes = chunk_bytes.clone();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut reader = sock.try_clone().unwrap();
            serve_session_with_files(
                &mut reader,
                &mut sock,
                &policy(),
                &file_options(Some(server_inbox), Vec::new()),
                DEFAULT_MAX_MESSAGES,
                &mut |msg| {
                    if let AgentMessage::FileChunk { data, .. } = msg {
                        server_chunks.fetch_add(1, Ordering::SeqCst);
                        server_bytes.fetch_add(data.len() as u64, Ordering::SeqCst);
                    }
                },
            )
        });
        let client = crate::guest_agent_client::run_client_with_files(
            &path,
            "fixture-agent",
            caps::FILE_TRANSFER,
            &[],
            std::time::Duration::from_secs(900),
            // Zero collect wait: the send-verdict wait is
            // still bounded by the timeout above, and the
            // client returns as soon as storage is confirmed
            // instead of idling out a collection deadline
            // against a host that has nothing more to say.
            std::time::Duration::ZERO,
            &crate::guest_agent_client::ClientFileOptions {
                send_file: Some(send_path),
                inbox: None,
                max_file_bytes: size,
            },
        )
        .unwrap();
        let report = server.join().unwrap().unwrap();
        assert_eq!(client.files_sent, vec!["soak.bin".to_string()]);
        assert_eq!(report.files_received, vec!["soak.bin".to_string()]);
        assert_eq!(report.files_aborted, 0);
        assert!(report.files_retained_for_resume.is_empty());
        assert_eq!(chunk_count.load(Ordering::SeqCst), 2048);
        assert_eq!(chunk_bytes.load(Ordering::SeqCst), size);

        // Verify the stored file streaming: exact size and
        // digest, sentinel untouched, no partial/sidecar.
        let stored_path = inbox.join("soak.bin");
        assert_eq!(std::fs::metadata(&stored_path).unwrap().len(), size);
        let mut verify = crate::file_transfer::Sha256::new();
        {
            let mut file = std::fs::File::open(&stored_path).unwrap();
            let mut block = vec![0u8; 256 * 1024];
            loop {
                let n = file.read(&mut block).unwrap();
                if n == 0 {
                    break;
                }
                verify.update(&block[..n]);
            }
        }
        assert_eq!(verify.finalize(), expected_digest);
        assert_eq!(
            std::fs::read(inbox.join("sentinel.txt")).unwrap(),
            b"keep me"
        );
        assert_eq!(
            inbox_entry_names(&inbox),
            vec!["sentinel.txt".to_string(), "soak.bin".to_string()]
        );
        eprintln!(
            "soak_512mib: {} bytes in 2048 chunks over a Unix socket in {:?}",
            size,
            started.elapsed()
        );
    }
}
