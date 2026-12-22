//! Guest-side agent daemon (Leap 8): the long-running half of
//! the guest-agent protocol that `docs/COMPATIBILITY.md` listed
//! as owed. `guest_agent_client.rs` speaks the protocol as a
//! one-shot scripted client; this module is the session loop a
//! real guest runs: handshake, heartbeat, window/clipboard
//! change announcements, inbound host clipboard/shutdown
//! handling, over any byte stream — a Unix socket (host-side
//! `guest-agent serve` during development) or the virtio-serial
//! device (`/dev/virtio-ports/org.crabbyfiles.guest-agent.0`)
//! inside a guest.
//!
//! Honest capability model: the agent only offers caps it can
//! actually serve in this build. Heartbeat is always real.
//! Window enumeration and clipboard access need a display
//! protocol implementation this pure-std build does not have,
//! so they are served through explicit operator seams — a
//! windows feed file an external enumerator maintains, and a
//! clipboard file a guest clipboard bridge syncs — and the
//! corresponding cap is offered only when its seam is
//! configured. With no seams the agent honestly offers
//! heartbeat only; it never invents windows or clipboard
//! contents. Drag-and-drop follows the same model: with a
//! seam directory configured (`outbox`/`inbox` name lists,
//! see [`crate::drag_drop`]) the daemon announces outbox
//! offers and records inbound host offers to the inbox —
//! names only, never materialized as files. File transfer
//! follows the same model, with contents: with a file inbox
//! directory configured the daemon stores host->guest files
//! there under their offered base name (size- and
//! digest-verified, never overwriting an existing name);
//! with a file outbox directory it offers regular files
//! appearing there guest->host and renames each to
//! `<name>.sent` only after the host confirms storage —
//! never deleting a file and never overwriting a `.sent`
//! name. Dotfiles and `.part`/`.sent` names are skipped, so
//! writers should stage under such a name and rename into
//! place. The file-transfer cap is offered only when at
//! least one of the two directories is configured, and
//! file resume is offered with it: when the host also
//! grants resume, a receive interrupted by EOF, a transport
//! error, or a host abort retains its partial bytes in the
//! inbox (reported as retained, never as stored) and a
//! re-offer of the same file is answered `FileResume` from
//! the retained offset; a host resume request for an
//! outbox file seeks the sender so only the suffix crosses.
//! Without the granted cap, partials are cleaned up and
//! transfers start at 0, as before. Window control follows
//! the same seam model in the other direction: with both a
//! windows feed and a window-control file configured, the
//! daemon offers `WINDOW_CONTROL`; validated host focus /
//! close requests for windows in the current feed set are
//! recorded to that file (a `#session <nonce>` header, then
//! `seq<TAB>focus|close<TAB>id` lines, at most
//! [`MAX_WINDOW_CONTROL_REQUESTS`] retained) for an operator
//! bridge to act on — the daemon itself never focuses or
//! closes anything. Requests for unknown ids are counted
//! and refused without ending the session. Evidence is fixture
//! hosts over real sockets; no live guest channel has been
//! verified.

use crate::file_transfer::{FileReceiver, FileSender};
use crate::guest_agent::{
    caps, check_clipboard_payload, check_drag_name, AgentMessage, ClipboardFormat, MAX_FILE_BYTES,
    MAX_TITLE_BYTES, MAX_WINDOWS,
};
use crate::guest_agent_client::{
    read_frame, write_frame, ClientSession, FrameReadError, FrameWriteError,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

/// Default virtio-serial port name planned by
/// `virtio_serial.rs`; inside a Linux guest udev exposes it
/// under `/dev/virtio-ports/`.
pub const VIRTIO_PORT_NAME: &str = "org.crabbyfiles.guest-agent.0";
pub const DEFAULT_DEVICE_PATH: &str = "/dev/virtio-ports/org.crabbyfiles.guest-agent.0";

/// Windows feed / clipboard seam file caps. The feed is one
/// line per window, so 256 KiB is far past `MAX_WINDOWS`
/// titles; clipboard matches the protocol ceiling.
pub const MAX_FEED_BYTES: u64 = 256 * 1024;
pub const MAX_CLIPBOARD_FILE_BYTES: u64 = 1024 * 1024;

/// Cap on host messages queued between the reader thread and
/// the session loop. A host that floods past this does not
/// queue unboundedly (each frame can carry ~1 MiB of
/// clipboard): the reader stops and the session ends with a
/// flood error instead of blocking forever or dropping
/// messages silently.
pub const MAX_QUEUED_INBOUND_MESSAGES: usize = 64;

/// Default wait for the host hello-ack before the session
/// gives up. Configurable per run
/// ([`GuestAgentConfig::handshake_timeout`], CLI
/// `--handshake-secs`) and always capped by `max_runtime`.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Cap on outbox directory entries examined per poll, so a
/// planted tree with millions of entries cannot make the
/// session loop collect (and stat) them all.
pub const MAX_OUTBOX_ENTRIES: usize = 256;

/// File chunks streamed per session-loop iteration after the
/// host accepts an outbox offer. Bounded so inbound host
/// messages stay responsive during a large send.
pub const FILE_CHUNK_BURST: usize = 16;

/// Cap on host window-control requests retained in the seam
/// file (and in memory). Older requests are dropped, never
/// the newest: a bridge that falls behind acts on recent
/// intent, and the sequence numbers make the gap visible.
pub const MAX_WINDOW_CONTROL_REQUESTS: usize = 256;

#[derive(Clone, Debug)]
pub struct GuestAgentConfig {
    pub agent_name: String,
    /// Operator-maintained windows feed (see
    /// [`parse_windows_feed`]). `None` = windows cap not
    /// offered.
    pub windows_feed: Option<PathBuf>,
    /// Window-control seam file: validated host focus/close
    /// requests are recorded here for an operator bridge.
    /// The `WINDOW_CONTROL` cap is offered only when this
    /// and `windows_feed` are both set (requests are checked
    /// against the feed set). `None` = cap not offered.
    pub window_control_file: Option<PathBuf>,
    /// Clipboard bridge file. `None` = clipboard cap not
    /// offered.
    pub clipboard_file: Option<PathBuf>,
    /// Drag-and-drop seam directory holding `outbox` /
    /// `inbox` name lists (see [`crate::drag_drop`]).
    /// `None` = drag-drop cap not offered.
    pub drag_drop_dir: Option<PathBuf>,
    /// File-transfer inbox directory: host->guest files are
    /// stored here under their offered base name, never
    /// overwriting. `None` = host file offers are aborted
    /// (the cap is still offered when the outbox is set).
    pub file_inbox_dir: Option<PathBuf>,
    /// File-transfer outbox directory: regular files
    /// appearing here are offered guest->host, then renamed
    /// `<name>.sent` once the host confirms storage.
    /// `None` = nothing is offered.
    pub file_outbox_dir: Option<PathBuf>,
    /// Per-file size ceiling in both directions (the
    /// protocol hard cap still applies on top).
    pub file_max_bytes: u64,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
    /// Wait for the host hello-ack. Capped by `max_runtime`
    /// when that is set, so a short bounded run cannot hang
    /// in the handshake past its deadline.
    pub handshake_timeout: Duration,
    /// Stop cleanly after this long (`None` = run until host
    /// shutdown, EOF, or error). Bounds test/operator runs.
    pub max_runtime: Option<Duration>,
}

impl Default for GuestAgentConfig {
    fn default() -> Self {
        Self {
            agent_name: "crabby-guest-agent".into(),
            windows_feed: None,
            window_control_file: None,
            clipboard_file: None,
            drag_drop_dir: None,
            file_inbox_dir: None,
            file_outbox_dir: None,
            file_max_bytes: MAX_FILE_BYTES,
            heartbeat_interval: Duration::from_secs(5),
            poll_interval: Duration::from_millis(250),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_runtime: None,
        }
    }
}

/// Caps this configuration can honestly serve.
pub fn offered_caps(config: &GuestAgentConfig) -> u32 {
    let mut offered = caps::HEARTBEAT;
    if config.windows_feed.is_some() {
        offered |= caps::WINDOWS;
        if config.window_control_file.is_some() {
            offered |= caps::WINDOW_CONTROL;
        }
    }
    if config.clipboard_file.is_some() {
        offered |= caps::CLIPBOARD;
    }
    if config.drag_drop_dir.is_some() {
        offered |= caps::DRAG_DROP;
    }
    if config.file_inbox_dir.is_some() || config.file_outbox_dir.is_some() {
        offered |= caps::FILE_TRANSFER | caps::FILE_RESUME;
    }
    offered
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayKind {
    Wayland,
    X11,
    None,
}

impl DisplayKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Wayland => "wayland",
            Self::X11 => "x11",
            Self::None => "none",
        }
    }
}

/// What the guest environment actually offers, probed without
/// connecting anything. Display presence is reported for
/// operator visibility; it does not by itself enable the
/// windows/clipboard caps (no display protocol in this
/// build — see module docs).
#[derive(Clone, Debug)]
pub struct GuestEnvironment {
    pub display: DisplayKind,
    pub virtio_port: Option<PathBuf>,
}

pub fn probe_environment() -> GuestEnvironment {
    let display = if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
        DisplayKind::Wayland
    } else if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
        DisplayKind::X11
    } else {
        DisplayKind::None
    };
    let device = PathBuf::from(DEFAULT_DEVICE_PATH);
    let virtio_port = device.exists().then_some(device);
    GuestEnvironment {
        display,
        virtio_port,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestWindow {
    pub id: u32,
    pub title: String,
    pub focused: bool,
}

/// Parse the windows feed: one window per line,
/// `id<TAB>title` or `id<TAB>title<TAB>focused`. Blank lines
/// and `#` comments are skipped. Duplicate ids, more than
/// `MAX_WINDOWS` windows, more than one focused window, and
/// titles the wire protocol would refuse are errors — the
/// daemon keeps its last good state on a feed error instead
/// of announcing garbage.
pub fn parse_windows_feed(text: &str) -> Result<Vec<GuestWindow>, String> {
    let mut windows: Vec<GuestWindow> = Vec::new();
    let mut focused_seen = false;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let id_part = parts.next().unwrap_or("");
        let title = parts
            .next()
            .ok_or_else(|| format!("feed line {}: missing title", index + 1))?;
        let focused = match parts.next() {
            None => false,
            Some("focused") => true,
            Some(other) => {
                return Err(format!(
                    "feed line {}: unknown third field {other:?} (want \"focused\")",
                    index + 1
                ))
            }
        };
        if parts.next().is_some() {
            return Err(format!("feed line {}: too many fields", index + 1));
        }
        // Canonical decimal only: `+1`/`001` spellings are not
        // what any producer emits and alias the same window.
        if id_part.is_empty()
            || !id_part.bytes().all(|b| b.is_ascii_digit())
            || (id_part.len() > 1 && id_part.starts_with('0'))
        {
            return Err(format!(
                "feed line {}: bad window id {id_part:?}",
                index + 1
            ));
        }
        let id: u32 = id_part
            .parse()
            .map_err(|_| format!("feed line {}: bad window id {id_part:?}", index + 1))?;
        if id == 0 {
            return Err(format!(
                "feed line {}: window id 0 is not a real window",
                index + 1
            ));
        }
        if title.trim().is_empty() {
            return Err(format!("feed line {}: empty window title", index + 1));
        }
        // Titles the wire protocol would refuse (control,
        // bidi/format) are feed errors here, as documented —
        // announcing one would fail at encode or spoof the
        // host's window list.
        if title
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
        {
            return Err(format!(
                "feed line {}: title contains control or bidi/format characters",
                index + 1
            ));
        }
        if title.len() > MAX_TITLE_BYTES {
            return Err(format!(
                "feed line {}: title is {} bytes, over the {MAX_TITLE_BYTES}-byte cap",
                index + 1,
                title.len()
            ));
        }
        if windows.iter().any(|w| w.id == id) {
            return Err(format!("feed line {}: duplicate window id {id}", index + 1));
        }
        if focused {
            if focused_seen {
                return Err(format!(
                    "feed line {}: more than one focused window",
                    index + 1
                ));
            }
            focused_seen = true;
        }
        windows.push(GuestWindow {
            id,
            title: title.to_string(),
            focused,
        });
        if windows.len() > MAX_WINDOWS {
            return Err(format!("feed lists over the {MAX_WINDOWS} window cap"));
        }
    }
    Ok(windows)
}

/// Window lifecycle messages turning `old` into `new`: closes
/// first (gone or retitled — the protocol has no retitle, so
/// a title change is close+open), then opens, then focus.
/// Focus clearing while the window stays open announces
/// `WindowFocusCleared`; closing the focused window needs no
/// extra message (the host clears focus on close).
pub fn diff_windows(old: &[GuestWindow], new: &[GuestWindow]) -> Vec<AgentMessage> {
    let old_by_id: BTreeMap<u32, &GuestWindow> = old.iter().map(|w| (w.id, w)).collect();
    let new_by_id: BTreeMap<u32, &GuestWindow> = new.iter().map(|w| (w.id, w)).collect();
    let mut msgs = Vec::new();
    for w in old {
        match new_by_id.get(&w.id) {
            None => msgs.push(AgentMessage::WindowClosed { id: w.id }),
            Some(n) if n.title != w.title => msgs.push(AgentMessage::WindowClosed { id: w.id }),
            Some(_) => {}
        }
    }
    for w in new {
        match old_by_id.get(&w.id) {
            None => msgs.push(AgentMessage::WindowOpened {
                id: w.id,
                title: w.title.clone(),
            }),
            Some(o) if o.title != w.title => msgs.push(AgentMessage::WindowOpened {
                id: w.id,
                title: w.title.clone(),
            }),
            Some(_) => {}
        }
    }
    let old_focus = old.iter().find(|w| w.focused).map(|w| w.id);
    let new_focus = new.iter().find(|w| w.focused).map(|w| w.id);
    match new_focus {
        Some(id) => {
            if old_focus != Some(id) {
                msgs.push(AgentMessage::WindowFocused { id });
            }
        }
        None => {
            // Focus cleared. Announce it only when the previously
            // focused window is still open; if it closed, the
            // close already cleared host-side focus.
            if let Some(id) = old_focus {
                if new_by_id.contains_key(&id) {
                    msgs.push(AgentMessage::WindowFocusCleared);
                }
            }
        }
    }
    msgs
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    HostShutdown,
    HostError,
    HostClosed,
    MaxRuntime,
}

impl EndReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::HostShutdown => "host-shutdown",
            Self::HostError => "host-error",
            Self::HostClosed => "host-closed",
            Self::MaxRuntime => "max-runtime",
        }
    }
}

#[derive(Debug)]
pub struct GuestAgentReport {
    pub offered_caps: u32,
    pub negotiated_caps: u32,
    pub clipboard_max_bytes: u32,
    pub heartbeats_sent: u64,
    pub window_messages_sent: u64,
    pub clipboard_sent: u64,
    pub clipboard_received: u64,
    pub drag_offers_sent: u64,
    pub drag_offers_received: u64,
    /// Validated host window-control requests (focus/close
    /// for a window in the feed set) recorded to the seam
    /// queue. A request whose seam rewrite failed still
    /// counts here and in `window_control_errors`; it stays
    /// queued for the next successful rewrite.
    pub window_control_requests: u64,
    /// Host window-control requests refused because the id
    /// was not in the current feed set. Refusal never ends
    /// the session and writes nothing to the seam.
    pub window_control_refused: u64,
    /// Window-control seam rewrite failures (subset of
    /// `feed_errors`, like `drag_drop_errors`). The session
    /// continues; the queue is retained in memory.
    pub window_control_errors: u64,
    /// Outbox files the host confirmed stored (`FileStored`).
    pub files_sent: usize,
    /// Host->guest files verified and stored in the inbox.
    pub files_received: usize,
    /// Failed or refused file transfers in either direction
    /// (refused offers, chunk/digest failures, host aborts,
    /// unreadable outbox files), including a `.sent` rename
    /// that could not be done after a confirmed send. A
    /// receive suspended for resume is not counted here; it
    /// is listed in `files_retained_for_resume` instead.
    pub file_errors: usize,
    /// Receives interrupted before completion whose partial
    /// bytes were retained in the inbox for a later resume
    /// (only when resume was negotiated): `(name, retained
    /// bytes, total size)`. These files were NOT stored
    /// under their offered name.
    pub files_retained_for_resume: Vec<(String, u64, u64)>,
    /// Outbox files the host resumed from a retained offset:
    /// `(name, resumed-from offset)`. Only non-zero offsets
    /// are listed; the file still counts in `files_sent`
    /// once the host confirms storage.
    pub files_sent_resumed_from: Vec<(String, u64)>,
    /// Drag-drop seam error transitions (subset of
    /// `feed_errors`): unreadable/invalid outbox list, or
    /// an inbox record that could not be written.
    pub drag_drop_errors: u64,
    /// Total seam error transitions (windows feed +
    /// clipboard). Counts entries into a broken state, not
    /// every poll while broken; recovery re-arms the count.
    pub feed_errors: u64,
    /// Windows-feed error transitions (subset of
    /// `feed_errors`).
    pub windows_feed_errors: u64,
    /// Clipboard seam error transitions: unreadable file,
    /// payload that is neither valid text nor valid PNG, or
    /// payload over the negotiated ceiling (subset of
    /// `feed_errors`).
    pub clipboard_errors: u64,
    pub end_reason: EndReason,
}

fn read_seam_file(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let file = crate::textfmt::open_regular_file(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > cap {
        return Err(format!(
            "{} is over the {cap}-byte seam cap; refusing whole",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_windows_feed(path: &Path) -> Result<Vec<GuestWindow>, String> {
    let bytes = read_seam_file(path, MAX_FEED_BYTES)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    parse_windows_feed(&text)
}

/// Counts transitions into a broken seam state: the first
/// error after a success (or at start) counts, repeated
/// polls while still broken do not, and a success re-arms.
#[derive(Default)]
struct SeamErrorTracker {
    broken: bool,
}

impl SeamErrorTracker {
    /// Record an error; returns true only on the transition
    /// into the broken state.
    fn record_error(&mut self) -> bool {
        let transition = !self.broken;
        self.broken = true;
        transition
    }

    fn record_ok(&mut self) {
        self.broken = false;
    }
}

/// Cheap change stamp for a seam file, so an unchanged file
/// is not re-read (and re-validated) every poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SeamStamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn seam_stamp(path: &Path) -> Option<SeamStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    Some(SeamStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

/// True when the seam file provably did not change since
/// `last`: same stamp, and the mtime is old enough that a
/// same-size rewrite cannot hide inside filesystem timestamp
/// granularity. A recently modified file is always re-read
/// (content comparison then suppresses duplicate
/// announcements), so a fast same-size edit is never missed.
fn seam_unchanged(last: Option<SeamStamp>, current: Option<SeamStamp>, now: SystemTime) -> bool {
    if last != current {
        return false;
    }
    match current {
        None => true,
        Some(stamp) => match stamp.modified {
            Some(modified) => modified
                .checked_add(Duration::from_secs(2))
                .is_some_and(|settled| settled <= now),
            None => false,
        },
    }
}

/// What a clipboard seam payload may honestly be announced
/// as. PNG-magic payloads must pass the protocol PNG check;
/// anything else must pass text validation. Binary garbage
/// is an error (skipped and counted by the caller), never
/// announced as text. A file list is never inferred from
/// seam bytes — it is indistinguishable from text.
pub(crate) fn classify_clipboard_payload(data: &[u8]) -> Result<ClipboardFormat, String> {
    const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
    if data.starts_with(PNG_SIGNATURE) {
        check_clipboard_payload(ClipboardFormat::Png, data)?;
        Ok(ClipboardFormat::Png)
    } else {
        check_clipboard_payload(ClipboardFormat::Text, data)?;
        Ok(ClipboardFormat::Text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnqueueError {
    /// Queue at cap: the host is flooding.
    Full,
    /// Session loop is gone.
    Disconnected,
}

/// Non-blocking enqueue onto the bounded inbound queue.
/// `Full` is returned to the reader thread, which stops and
/// flags the flood so the session ends with an error —
/// never an unbounded queue, a forever-blocked reader, or a
/// silently dropped message.
fn try_enqueue<T>(tx: &mpsc::SyncSender<T>, item: T) -> Result<(), EnqueueError> {
    tx.try_send(item).map_err(|e| match e {
        mpsc::TrySendError::Full(_) => EnqueueError::Full,
        mpsc::TrySendError::Disconnected(_) => EnqueueError::Disconnected,
    })
}

fn inbound_flood_error() -> String {
    format!(
        "host flooded the guest agent: over {MAX_QUEUED_INBOUND_MESSAGES} queued inbound \
         messages; stopping the session"
    )
}

/// Atomically replace a seam file: temp file in the same
/// directory, 0600 on Unix, rename over. A symlinked parent
/// component is refused so a planted link cannot redirect
/// the write. When `refuse_symlinked_target` is set, a
/// symlinked (or non-regular) seam file itself is refused
/// too, matching the drag-drop seam writer; the clipboard
/// writer historically replaces the link by rename and
/// keeps that behavior.
fn write_seam_file_atomic(
    path: &Path,
    data: &[u8],
    what: &str,
    refuse_symlinked_target: bool,
) -> Result<(), String> {
    if refuse_symlinked_target {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write {what} through symlink {}",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!("{} exists and is not a file", path.display()));
            }
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::detection::refuse_symlinked_dir_components(parent, &format!("{what} parent directory"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    // Unique temp name per attempt (pid + time + counter), so
    // a stale or planted temp file from an earlier run cannot
    // block the write — and is never deleted by us: only a
    // temp file this call created is cleaned up on failure.
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_collision = String::new();
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.crabby-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = format!("cannot create {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        let written = file
            .write_all(data)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()));
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot replace {}: {e}", path.display())
        });
    }
    Err(format!(
        "cannot create a unique {what} temp file next to {}: {last_collision}",
        path.display()
    ))
}

fn write_clipboard_file(path: &Path, data: &[u8]) -> Result<(), String> {
    write_seam_file_atomic(path, data, "clipboard file", false)
}

/// The window-control seam: validated host focus/close
/// requests queued for an operator bridge, mirrored to the
/// seam file on every change. The file is a
/// `#session <nonce>` header (pid + start time, so a bridge
/// can tell a restarted daemon's queue from the previous
/// session's) followed by one `seq<TAB>focus|close<TAB>id`
/// line per retained request, seq starting at 1. At most
/// [`MAX_WINDOW_CONTROL_REQUESTS`] are retained, oldest
/// dropped first.
struct WindowControlSeam {
    path: PathBuf,
    nonce: String,
    queue: VecDeque<(u64, &'static str, u32)>,
    next_seq: u64,
}

impl WindowControlSeam {
    /// Create the seam and atomically write the header-only
    /// file, replacing whatever a previous session left:
    /// stale requests must never be acted on as current.
    fn start(path: &Path) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seam = Self {
            path: path.to_path_buf(),
            nonce: format!("{}-{nanos}", std::process::id()),
            queue: VecDeque::new(),
            next_seq: 1,
        };
        seam.rewrite()?;
        Ok(seam)
    }

    fn render(&self) -> String {
        let mut text = format!("#session {}\n", self.nonce);
        for (seq, action, id) in &self.queue {
            text.push_str(&format!("{seq}\t{action}\t{id}\n"));
        }
        text
    }

    fn rewrite(&self) -> Result<(), String> {
        write_seam_file_atomic(
            &self.path,
            self.render().as_bytes(),
            "window-control file",
            true,
        )
    }

    /// Queue one validated request and rewrite the seam. On
    /// a rewrite failure the request stays queued (the next
    /// successful rewrite publishes it) and the error is
    /// returned for the caller to count.
    fn record(&mut self, action: &'static str, id: u32) -> Result<(), String> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.queue.push_back((seq, action, id));
        while self.queue.len() > MAX_WINDOW_CONTROL_REQUESTS {
            self.queue.pop_front();
        }
        self.rewrite()
    }
}

enum Inbound {
    Message(AgentMessage),
    Closed,
    Failed(String),
}

/// How the session loop ended early. `HostClosed` is a
/// write to a host that has already gone (broken pipe /
/// reset): the same clean end as EOF on the read side,
/// never a session error — the host dropping the
/// connection mid-transfer is exactly the resume case.
/// Anything else is a real fault and stays an error.
enum SessionEnd {
    HostClosed,
    Error(String),
}

impl From<String> for SessionEnd {
    fn from(e: String) -> SessionEnd {
        SessionEnd::Error(e)
    }
}

impl From<FrameWriteError> for SessionEnd {
    fn from(e: FrameWriteError) -> SessionEnd {
        match e {
            FrameWriteError::Closed(_) => SessionEnd::HostClosed,
            FrameWriteError::Message(m) => SessionEnd::Error(m),
        }
    }
}

/// An abort reason safe to put on the wire: the shared
/// [`crate::guest_transport::sanitize_wire_reason`] (control/
/// bidi replaced, truncated by bytes on a char boundary to
/// the protocol cap), so reporting a failure can never
/// itself fail the send.
fn abort_reason(reason: &str) -> String {
    crate::guest_transport::sanitize_wire_reason(reason)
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

/// One outbound (guest->host) send in flight. At most one
/// exists at a time; `offered` is false while the offer is
/// still pending (e.g. waiting out the concurrent-transfer
/// cap), so the file is hashed once, not on every poll.
struct OutboundSend {
    transfer_id: u32,
    path: PathBuf,
    name: String,
    sender: FileSender,
    offered: bool,
    accepted: bool,
    complete_sent: bool,
    /// Offset the host resumed this send from (0 = fresh).
    resumed_from: u64,
}

/// First transfer id at or after `start` not held by an
/// inbound receiver (ids are unique across both directions;
/// the session validator still has the final say).
fn next_free_transfer_id(start: u32, receivers: &BTreeMap<u32, FileReceiver>) -> u32 {
    let mut id = if start == 0 { 1 } else { start };
    while receivers.contains_key(&id) {
        id = id.wrapping_add(1);
        if id == 0 {
            id = 1;
        }
    }
    id
}

/// The next outbox file to offer: the first (by name, for
/// determinism) regular file that is not a dotfile, not a
/// `.part`/`.sent` staging or done name, not already sent
/// or failed this session, and whose name passes the
/// protocol base-name rule. Symlinks and non-regular files
/// are skipped, never followed. The listing is capped at
/// [`MAX_OUTBOX_ENTRIES`] entries examined.
fn scan_file_outbox(
    dir: &Path,
    sent: &BTreeSet<String>,
    failed: &BTreeSet<String>,
) -> Result<Option<PathBuf>, String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot list file outbox {}: {e}", dir.display()))?;
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.take(MAX_OUTBOX_ENTRIES) {
        let Ok(entry) = entry else { continue };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.')
            || name.ends_with(".sent")
            || name.ends_with(".part")
            || sent.contains(&name)
            || failed.contains(&name)
            || check_drag_name(&name).is_err()
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        candidates.push((name, path));
    }
    candidates.sort();
    Ok(candidates.into_iter().next().map(|(_, path)| path))
}

/// Rename a confirmed-sent outbox file to `<name>.sent`
/// (or `<name>.<transfer_id>.sent` when that name is taken).
/// Never overwrites and never deletes the payload: the
/// publish is a hard link that fails if the target exists,
/// with an existence-check + rename fallback for
/// filesystems without hard links. If both names are taken
/// the file is left in place and an error returned; the
/// caller still records it sent for this session.
fn rename_sent_file(path: &Path, transfer_id: u32) -> Result<(), String> {
    // The outbox scan proved a regular file, but the send
    // took time: re-prove it before linking. hard_link on a
    // swapped-in symlink would link the victim's inode as
    // `<name>.sent` (and rename would move the link), so a
    // symlinked/non-regular source refuses, untouched.
    let source = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat sent file {}: {e}", path.display()))?;
    if source.file_type().is_symlink() || !source.is_file() {
        return Err(format!(
            "sent file {} is no longer a regular file; leaving it in place",
            path.display()
        ));
    }
    #[cfg(unix)]
    let source_identity = {
        use std::os::unix::fs::MetadataExt;
        Some((source.dev(), source.ino()))
    };
    #[cfg(not(unix))]
    let source_identity: Option<(u64, u64)> = None;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no usable file name", path.display()))?;
    for candidate in [format!("{name}.sent"), format!("{name}.{transfer_id}.sent")] {
        let target = path.with_file_name(&candidate);
        match std::fs::hard_link(path, &target) {
            Ok(()) => {
                // Prove the linked name is the source inode
                // just stat'ed, not a foreign inode swapped
                // in between; a mismatch unlinks only the
                // new name and leaves everything else found.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let linked = std::fs::symlink_metadata(&target)
                        .map(|m| {
                            !m.file_type().is_symlink()
                                && source_identity == Some((m.dev(), m.ino()))
                        })
                        .unwrap_or(false);
                    if !linked {
                        let _ = std::fs::remove_file(&target);
                        return Err(format!(
                            "sent file {} changed during rename; leaving it in place",
                            path.display()
                        ));
                    }
                }
                #[cfg(not(unix))]
                let _ = source_identity;
                return std::fs::remove_file(path).map_err(|e| {
                    format!(
                        "sent file is linked as {} but the outbox name {} \
                         could not be removed: {e}",
                        target.display(),
                        path.display()
                    )
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                if std::fs::symlink_metadata(&target).is_ok() {
                    continue;
                }
                return std::fs::rename(path, &target).map_err(|e| {
                    format!(
                        "cannot rename sent file {} to {}: {e}",
                        path.display(),
                        target.display()
                    )
                });
            }
        }
    }
    Err(format!(
        "both .sent names for {} already exist; leaving the file in place",
        path.display()
    ))
}

/// A configured file inbox/outbox must already exist as a
/// plain directory with no symlinked component, checked
/// before the handshake so a bad seam fails fast (same rule
/// as the drag-drop seam).
fn validate_file_dir(dir: &Path, what: &str) -> Result<(), String> {
    crate::detection::refuse_symlinked_dir_components(dir, what)?;
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat {what} {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{what} {} is not a plain directory", dir.display()));
    }
    Ok(())
}

/// Run one guest-agent session over an already-connected
/// stream split into reader/writer halves (Unix socket
/// `try_clone`, virtio-serial device `try_clone`, or a test
/// pipe). Handshakes, announces the initial window/clipboard
/// state for negotiated caps, then loops: heartbeat on
/// interval, seam polling for changes, inbound host messages
/// validated by [`ClientSession`] before anything is acted
/// on. Ends on host shutdown/error, clean EOF, or
/// `max_runtime`; protocol violations by the host are
/// errors, never silently absorbed.
pub fn run_guest_agent<R, W>(
    mut reader: R,
    mut writer: W,
    config: &GuestAgentConfig,
) -> Result<GuestAgentReport, String>
where
    R: Read + Send + 'static,
    W: Write,
{
    if config.heartbeat_interval.is_zero()
        || config.poll_interval.is_zero()
        || config.handshake_timeout.is_zero()
    {
        return Err("heartbeat, poll, and handshake intervals must be non-zero".into());
    }
    // Validate seams before connecting the session so a bad
    // feed/clipboard path fails fast, not mid-handshake.
    let mut windows: Vec<GuestWindow> = Vec::new();
    let mut windows_stamp: Option<SeamStamp> = None;
    if let Some(feed) = &config.windows_feed {
        windows_stamp = seam_stamp(feed);
        windows = read_windows_feed(feed)?;
    }
    let mut clipboard_state: Option<Vec<u8>> = None;
    let mut clipboard_stamp: Option<SeamStamp> = None;
    if let Some(file) = &config.clipboard_file {
        clipboard_stamp = seam_stamp(file);
        // A missing clipboard file is an empty clipboard, not
        // an error: the bridge may create it later. Present
        // but non-regular/oversize is an error.
        match read_seam_file(file, MAX_CLIPBOARD_FILE_BYTES) {
            Ok(bytes) => clipboard_state = Some(bytes),
            Err(_) if !file.exists() => clipboard_state = None,
            Err(e) => return Err(e),
        }
    }

    let mut drag_state: Vec<String> = Vec::new();
    let mut drag_stamp: Option<SeamStamp> = None;
    if let Some(dir) = &config.drag_drop_dir {
        // The seam directory must already exist as a plain
        // directory; a symlinked component would let a
        // planted link redirect inbox records.
        crate::detection::refuse_symlinked_dir_components(dir, "drag-drop directory")?;
        let outbox = crate::drag_drop::drag_outbox_path(dir);
        drag_stamp = seam_stamp(&outbox);
        // A missing outbox is "no current offer", not an
        // error: the bridge may create it later. Present
        // but invalid refuses fast, before the handshake.
        match crate::drag_drop::read_drag_names(&outbox) {
            Ok(names) => drag_state = names,
            Err(_) if !outbox.exists() => drag_state = Vec::new(),
            Err(e) => return Err(e),
        }
    }

    // File seams fail fast too: both directories must
    // already exist as plain directories, so a planted
    // symlink cannot redirect stored files or offered
    // contents.
    if let Some(dir) = &config.file_inbox_dir {
        validate_file_dir(dir, "file inbox directory")?;
    }
    if let Some(dir) = &config.file_outbox_dir {
        validate_file_dir(dir, "file outbox directory")?;
    }

    // Window-control seam fails fast too: write the
    // session header (replacing any previous session's
    // queue) before the handshake, so a symlinked or
    // unwritable target is an operator error up front, not
    // a surprise on the first host request.
    let mut window_control_seam: Option<WindowControlSeam> = match &config.window_control_file {
        Some(path) => Some(WindowControlSeam::start(path)?),
        None => None,
    };

    let offered = offered_caps(config);
    let mut session = ClientSession::new(offered);
    let hello = session.hello(&config.agent_name)?;

    // Bounded inbound queue: a flooding host fills it, the
    // reader flags the flood and stops, and the session loop
    // ends with an error (checked below) rather than queuing
    // unboundedly, blocking the reader forever, or silently
    // dropping frames.
    let (tx, rx) = mpsc::sync_channel::<Inbound>(MAX_QUEUED_INBOUND_MESSAGES);
    let inbound_flooded = Arc::new(AtomicBool::new(false));
    let reader_flooded = Arc::clone(&inbound_flooded);
    std::thread::spawn(move || {
        let enqueue = |item: Inbound| -> bool {
            match try_enqueue(&tx, item) {
                Ok(()) => true,
                Err(EnqueueError::Full) => {
                    reader_flooded.store(true, Ordering::SeqCst);
                    false
                }
                Err(EnqueueError::Disconnected) => false,
            }
        };
        loop {
            match read_frame(&mut reader) {
                Ok(Some(msg)) => {
                    if !enqueue(Inbound::Message(msg)) {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = enqueue(Inbound::Closed);
                    break;
                }
                Err(FrameReadError::Timeout { partial: false }) => continue,
                Err(e) => {
                    let _ = enqueue(Inbound::Failed(e.into_message()));
                    break;
                }
            }
        }
    });

    write_frame(&mut writer, &hello)?;
    let started = Instant::now();
    let handshake_wait = match config.max_runtime {
        Some(max) => config.handshake_timeout.min(max),
        None => config.handshake_timeout,
    };
    let handshake_deadline = started + handshake_wait;
    let ack = loop {
        let remaining = handshake_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for host hello-ack".into());
        }
        match rx.recv_timeout(remaining) {
            Ok(Inbound::Message(msg)) => break msg,
            Ok(Inbound::Closed) => return Err("host closed the connection before hello-ack".into()),
            Ok(Inbound::Failed(e)) => return Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("timed out waiting for host hello-ack".into())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if inbound_flooded.load(Ordering::SeqCst) {
                    return Err(inbound_flood_error());
                }
                return Err("host closed the connection before hello-ack".into());
            }
        }
    };
    if inbound_flooded.load(Ordering::SeqCst) {
        return Err(inbound_flood_error());
    }
    session.accept_ack(&ack)?;
    let negotiated = session.negotiated_caps().unwrap_or(0);

    let mut report = GuestAgentReport {
        offered_caps: offered,
        negotiated_caps: negotiated,
        clipboard_max_bytes: session.clipboard_max_bytes(),
        heartbeats_sent: 0,
        window_messages_sent: 0,
        clipboard_sent: 0,
        clipboard_received: 0,
        drag_offers_sent: 0,
        drag_offers_received: 0,
        window_control_requests: 0,
        window_control_refused: 0,
        window_control_errors: 0,
        files_sent: 0,
        files_received: 0,
        file_errors: 0,
        files_retained_for_resume: Vec::new(),
        files_sent_resumed_from: Vec::new(),
        drag_drop_errors: 0,
        feed_errors: 0,
        windows_feed_errors: 0,
        clipboard_errors: 0,
        end_reason: EndReason::HostClosed,
    };

    let send = |writer: &mut W,
                session: &mut ClientSession,
                msg: &AgentMessage|
     -> Result<(), SessionEnd> {
        session.check_outbound(msg).map_err(SessionEnd::Error)?;
        write_frame(writer, msg).map_err(SessionEnd::from)
    };

    let mut windows_error_tracker = SeamErrorTracker::default();
    let mut clipboard_error_tracker = SeamErrorTracker::default();
    let mut last_clipboard_sent: Option<Vec<u8>> = None;
    let mut drag_error_tracker = SeamErrorTracker::default();
    let mut last_drag_sent: Vec<String> = Vec::new();
    // File-transfer state: inbound receivers by transfer id,
    // at most one outbound send, and the names already sent
    // or failed this session (a failed file is not retried
    // until the next session; a sent file left in place by a
    // failed `.sent` rename is not re-offered).
    let mut file_receivers: BTreeMap<u32, FileReceiver> = BTreeMap::new();
    let mut outbound_send: Option<OutboundSend> = None;
    let mut sent_files: BTreeSet<String> = BTreeSet::new();
    let mut failed_files: BTreeSet<String> = BTreeSet::new();
    let mut next_transfer_id: u32 = 1;
    let mut outbox_error_tracker = SeamErrorTracker::default();
    let mut heartbeat_seq: u64 = 0;
    let mut next_heartbeat = Instant::now() + config.heartbeat_interval;

    // The initial announcements, first heartbeat, and the
    // session loop run as one closure so every exit — host
    // shutdown/error, EOF, a write to a host that has
    // already gone, max runtime, transport or protocol
    // error — passes the receiver cleanup below: an
    // interrupted receive is suspended for resume (when
    // negotiated) instead of being dropped and deleted.
    let loop_result: Result<(), SessionEnd> = (|| {
        // Initial state announcement for negotiated caps.
        if negotiated & caps::WINDOWS != 0 {
            for msg in diff_windows(&[], &windows) {
                send(&mut writer, &mut session, &msg)?;
                report.window_messages_sent += 1;
            }
        }
        if negotiated & caps::CLIPBOARD != 0 {
            if let Some(bytes) = &clipboard_state {
                if !bytes.is_empty() {
                    let announce = if bytes.len() > session.clipboard_max_bytes() as usize
                        || session.clipboard_max_bytes() == 0
                    {
                        Err("clipboard seam payload over the negotiated ceiling".to_string())
                    } else {
                        classify_clipboard_payload(bytes)
                    };
                    match announce {
                        Ok(format) => {
                            send(
                                &mut writer,
                                &mut session,
                                &AgentMessage::Clipboard {
                                    guest_to_host: true,
                                    format,
                                    data: bytes.clone(),
                                },
                            )?;
                            report.clipboard_sent += 1;
                            last_clipboard_sent = Some(bytes.clone());
                        }
                        Err(_) => {
                            // Invalid/oversize seam payload: skip
                            // the announcement, count the error
                            // transition, keep the session alive.
                            if clipboard_error_tracker.record_error() {
                                report.clipboard_errors += 1;
                                report.feed_errors += 1;
                            }
                        }
                    }
                }
            }
        }

        if negotiated & caps::DRAG_DROP != 0 && !drag_state.is_empty() {
            send(
                &mut writer,
                &mut session,
                &AgentMessage::DragDropOffer {
                    guest_to_host: true,
                    names: drag_state.clone(),
                },
            )?;
            report.drag_offers_sent += 1;
            last_drag_sent = drag_state.clone();
        }

        // Send the first heartbeat promptly so the host sees
        // liveness without waiting a full interval.
        if negotiated & caps::HEARTBEAT != 0 {
            heartbeat_seq += 1;
            send(
                &mut writer,
                &mut session,
                &AgentMessage::Heartbeat { seq: heartbeat_seq },
            )?;
            report.heartbeats_sent += 1;
        }

        loop {
            if inbound_flooded.load(Ordering::SeqCst) {
                return Err(SessionEnd::Error(inbound_flood_error()));
            }
            if let Some(max) = config.max_runtime {
                if started.elapsed() >= max {
                    report.end_reason = EndReason::MaxRuntime;
                    return Ok(());
                }
            }
            // While an accepted outbox send still has chunks to
            // stream, wake promptly between bursts instead of
            // waiting out the full poll interval; inbound is
            // still checked every iteration.
            let streaming = outbound_send
                .as_ref()
                .is_some_and(|active| active.accepted && !active.complete_sent);
            let wait = if streaming {
                config.poll_interval.min(Duration::from_millis(5))
            } else {
                config.poll_interval
            };
            match rx.recv_timeout(wait) {
                Ok(Inbound::Message(msg)) => {
                    let is_shutdown = matches!(msg, AgentMessage::Shutdown { .. });
                    let is_error = matches!(msg, AgentMessage::Error { .. });
                    // Window-control requests are validated
                    // here, against the negotiated cap and the
                    // daemon's current feed set, rather than
                    // by `accept_inbound`: a request for an
                    // unknown id is refused and counted, and
                    // must not end the session the way a
                    // protocol violation does. An unnegotiated
                    // request is still a protocol violation
                    // and ends it, like every other cap.
                    let window_control = match &msg {
                        AgentMessage::WindowFocusRequest { id } => Some(("focus", *id)),
                        AgentMessage::WindowCloseRequest { id } => Some(("close", *id)),
                        _ => None,
                    };
                    if let Some((action, id)) = window_control {
                        if negotiated & caps::WINDOW_CONTROL == 0 {
                            return Err(SessionEnd::Error(format!(
                                "window-{action}-request arrived but that capability \
                                 was not negotiated"
                            )));
                        }
                        match &mut window_control_seam {
                            Some(seam) if windows.iter().any(|w| w.id == id) => {
                                report.window_control_requests += 1;
                                if seam.record(action, id).is_err() {
                                    // Counted, never fatal (the
                                    // drag-drop seam rule); the
                                    // request stays queued for
                                    // the next rewrite.
                                    report.window_control_errors += 1;
                                    report.feed_errors += 1;
                                }
                            }
                            _ => {
                                report.window_control_refused += 1;
                            }
                        }
                    } else {
                        session.accept_inbound(&msg)?;
                    }
                    match &msg {
                        // Handled above, before `accept_inbound`.
                        AgentMessage::WindowFocusRequest { .. }
                        | AgentMessage::WindowCloseRequest { .. } => {}
                        AgentMessage::Clipboard { data, .. } => {
                            if let Some(file) = &config.clipboard_file {
                                write_clipboard_file(file, data)?;
                                clipboard_state = Some(data.clone());
                                clipboard_stamp = seam_stamp(file);
                                clipboard_error_tracker.record_ok();
                                // Echo suppression: what the host
                                // just gave us is not re-announced
                                // as a guest clipboard change.
                                last_clipboard_sent = Some(data.clone());
                                report.clipboard_received += 1;
                            }
                        }
                        AgentMessage::DragDropOffer { names, .. } => {
                            // Names only; nothing is materialized
                            // in the guest filesystem. With a seam
                            // directory the offer is recorded to
                            // the inbox for an operator bridge; a
                            // failed record is counted, never
                            // fatal to the session.
                            report.drag_offers_received += 1;
                            if let Some(dir) = &config.drag_drop_dir {
                                let inbox = crate::drag_drop::drag_inbox_path(dir);
                                match crate::drag_drop::write_drag_names(&inbox, names) {
                                    Ok(()) => drag_error_tracker.record_ok(),
                                    Err(_) => {
                                        if drag_error_tracker.record_error() {
                                            report.drag_drop_errors += 1;
                                            report.feed_errors += 1;
                                        }
                                    }
                                }
                            }
                        }
                        // File transfer. `accept_inbound` above has
                        // already validated direction, caps, ids,
                        // offsets, and sizes; what remains is the
                        // storage/send bookkeeping. Every reply
                        // goes through `send`, so outbound state is
                        // validated the same way.
                        AgentMessage::FileOffer {
                            transfer_id,
                            name,
                            size,
                            sha256,
                            ..
                        } => {
                            let reply = match &config.file_inbox_dir {
                                Some(inbox) => match FileReceiver::begin_with_resume(
                                    inbox,
                                    *transfer_id,
                                    name,
                                    *size,
                                    *sha256,
                                    config.file_max_bytes,
                                    negotiated & caps::FILE_RESUME != 0,
                                ) {
                                    Ok(receiver) => {
                                        let resumed_from = receiver.resumed_from();
                                        file_receivers.insert(*transfer_id, receiver);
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
                                    Err(reason) => {
                                        report.file_errors += 1;
                                        AgentMessage::FileAbort {
                                            transfer_id: *transfer_id,
                                            reason: abort_reason(&reason),
                                        }
                                    }
                                },
                                None => {
                                    report.file_errors += 1;
                                    AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: "no file inbox configured".into(),
                                    }
                                }
                            };
                            send(&mut writer, &mut session, &reply)?;
                        }
                        AgentMessage::FileChunk {
                            transfer_id,
                            offset,
                            data,
                        } => {
                            let failure = match file_receivers.get_mut(transfer_id) {
                                Some(receiver) => receiver.write_chunk(*offset, data).err(),
                                None => {
                                    Some(format!("no active receiver for transfer {transfer_id}"))
                                }
                            };
                            if let Some(reason) = failure {
                                if let Some(receiver) = file_receivers.remove(transfer_id) {
                                    let name = receiver.name().to_string();
                                    receiver.abort();
                                    report
                                        .files_retained_for_resume
                                        .retain(|(kept, _, _)| kept != &name);
                                }
                                report.file_errors += 1;
                                send(
                                    &mut writer,
                                    &mut session,
                                    &AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: abort_reason(&reason),
                                    },
                                )?;
                            }
                        }
                        AgentMessage::FileComplete { transfer_id } => {
                            let reply = match file_receivers.remove(transfer_id) {
                                Some(receiver) => {
                                    let name = receiver.name().to_string();
                                    match receiver.finish() {
                                        Ok(_) => {
                                            report
                                                .files_retained_for_resume
                                                .retain(|(kept, _, _)| kept != &name);
                                            report.files_received += 1;
                                            AgentMessage::FileStored {
                                                transfer_id: *transfer_id,
                                            }
                                        }
                                        Err(reason) => {
                                            // Digest/size mismatch
                                            // deletes the retained
                                            // state too.
                                            report
                                                .files_retained_for_resume
                                                .retain(|(kept, _, _)| kept != &name);
                                            report.file_errors += 1;
                                            AgentMessage::FileAbort {
                                                transfer_id: *transfer_id,
                                                reason: abort_reason(&reason),
                                            }
                                        }
                                    }
                                }
                                None => {
                                    report.file_errors += 1;
                                    AgentMessage::FileAbort {
                                        transfer_id: *transfer_id,
                                        reason: format!(
                                            "no active receiver for transfer {transfer_id}"
                                        ),
                                    }
                                }
                            };
                            send(&mut writer, &mut session, &reply)?;
                        }
                        AgentMessage::FileAbort { transfer_id, .. } => {
                            // Host interrupted a transfer: retain
                            // an inbound partial for a later resume
                            // when resume was negotiated (a
                            // suspension, not a file error), else
                            // drop the receiver; or mark the
                            // outbound file failed for this
                            // session, leaving it in place.
                            if let Some(receiver) = file_receivers.remove(transfer_id) {
                                let before = report.files_retained_for_resume.len();
                                if let Some(error) = retain_or_abort(
                                    receiver,
                                    negotiated & caps::FILE_RESUME != 0,
                                    &mut report.files_retained_for_resume,
                                ) {
                                    return Err(SessionEnd::Error(error));
                                }
                                if report.files_retained_for_resume.len() == before {
                                    report.file_errors += 1;
                                }
                            } else if outbound_send
                                .as_ref()
                                .is_some_and(|active| active.transfer_id == *transfer_id)
                            {
                                let done = outbound_send.take().unwrap();
                                failed_files.insert(done.name);
                                report.file_errors += 1;
                            }
                        }
                        AgentMessage::FileAccept { transfer_id } => {
                            if let Some(active) = outbound_send.as_mut() {
                                if active.transfer_id == *transfer_id {
                                    // Streaming happens in the
                                    // outbox poll below, this same
                                    // iteration.
                                    active.accepted = true;
                                }
                            }
                        }
                        AgentMessage::FileResume {
                            transfer_id,
                            offset,
                        } => {
                            // Host retained `offset` bytes of the
                            // outbox file from an earlier session:
                            // seek so only the suffix streams (in
                            // the outbox poll below, this same
                            // iteration). An offset past the file
                            // is a host protocol violation: abort
                            // the transfer and end the session,
                            // like other protocol violations. A
                            // local seek failure instead aborts
                            // and marks the file failed, leaving
                            // it in place.
                            let active_size = outbound_send
                                .as_ref()
                                .filter(|active| active.transfer_id == *transfer_id)
                                .map(|active| active.sender.size());
                            if let Some(size) = active_size {
                                if *offset > size {
                                    let reason = format!(
                                        "file resume offset {offset} past file size {size}"
                                    );
                                    let _ = send(
                                        &mut writer,
                                        &mut session,
                                        &AgentMessage::FileAbort {
                                            transfer_id: *transfer_id,
                                            reason: reason.clone(),
                                        },
                                    );
                                    return Err(SessionEnd::Error(reason));
                                }
                                let seek_result = {
                                    let active = outbound_send.as_mut().unwrap();
                                    match active.sender.seek_to(*offset) {
                                        Ok(()) => {
                                            active.accepted = true;
                                            active.resumed_from = *offset;
                                            Ok(())
                                        }
                                        Err(reason) => Err(reason),
                                    }
                                };
                                if let Err(reason) = seek_result {
                                    let done = outbound_send.take().unwrap();
                                    failed_files.insert(done.name);
                                    report.file_errors += 1;
                                    send(
                                        &mut writer,
                                        &mut session,
                                        &AgentMessage::FileAbort {
                                            transfer_id: *transfer_id,
                                            reason: abort_reason(&reason),
                                        },
                                    )?;
                                }
                            }
                        }
                        AgentMessage::FileStored { transfer_id } => {
                            if outbound_send
                                .as_ref()
                                .is_some_and(|active| active.transfer_id == *transfer_id)
                            {
                                let done = outbound_send.take().unwrap();
                                if done.resumed_from > 0 {
                                    report
                                        .files_sent_resumed_from
                                        .push((done.name.clone(), done.resumed_from));
                                }
                                // Record sent before the rename: if
                                // the rename cannot be done the file
                                // stays in place but is not
                                // re-offered this session.
                                sent_files.insert(done.name);
                                report.files_sent += 1;
                                if rename_sent_file(&done.path, *transfer_id).is_err() {
                                    report.file_errors += 1;
                                }
                            }
                        }
                        _ => {}
                    }
                    if is_shutdown {
                        report.end_reason = EndReason::HostShutdown;
                        return Ok(());
                    }
                    if is_error {
                        report.end_reason = EndReason::HostError;
                        return Ok(());
                    }
                }
                Ok(Inbound::Closed) => {
                    report.end_reason = EndReason::HostClosed;
                    return Ok(());
                }
                Ok(Inbound::Failed(e)) => return Err(SessionEnd::Error(e)),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if inbound_flooded.load(Ordering::SeqCst) {
                        return Err(SessionEnd::Error(inbound_flood_error()));
                    }
                    report.end_reason = EndReason::HostClosed;
                    return Ok(());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }

            if negotiated & caps::HEARTBEAT != 0 && Instant::now() >= next_heartbeat {
                heartbeat_seq += 1;
                send(
                    &mut writer,
                    &mut session,
                    &AgentMessage::Heartbeat { seq: heartbeat_seq },
                )?;
                report.heartbeats_sent += 1;
                next_heartbeat = Instant::now() + config.heartbeat_interval;
            }

            // Poll the feed when either cap needs it:
            // WINDOWS announces changes, WINDOW_CONTROL
            // checks requests against the current set even
            // when the host granted control without windows.
            if negotiated & (caps::WINDOWS | caps::WINDOW_CONTROL) != 0 {
                if let Some(feed) = &config.windows_feed {
                    let stamp = seam_stamp(feed);
                    if !seam_unchanged(windows_stamp, stamp, SystemTime::now()) {
                        match read_windows_feed(feed) {
                            Ok(current) => {
                                windows_stamp = stamp;
                                windows_error_tracker.record_ok();
                                if current != windows {
                                    if negotiated & caps::WINDOWS != 0 {
                                        for msg in diff_windows(&windows, &current) {
                                            send(&mut writer, &mut session, &msg)?;
                                            report.window_messages_sent += 1;
                                        }
                                    }
                                    windows = current;
                                }
                            }
                            Err(_) => {
                                // Keep last good state; a torn feed
                                // write must not flap every window.
                                // Count the transition into broken,
                                // not every poll while broken.
                                if windows_error_tracker.record_error() {
                                    report.windows_feed_errors += 1;
                                    report.feed_errors += 1;
                                }
                            }
                        }
                    }
                }
            }

            if negotiated & caps::CLIPBOARD != 0 {
                if let Some(file) = &config.clipboard_file {
                    let stamp = seam_stamp(file);
                    if !seam_unchanged(clipboard_stamp, stamp, SystemTime::now()) {
                        match read_seam_file(file, MAX_CLIPBOARD_FILE_BYTES) {
                            Ok(bytes) => {
                                clipboard_stamp = stamp;
                                let changed = last_clipboard_sent.as_deref()
                                    != Some(bytes.as_slice())
                                    && clipboard_state.as_deref() != Some(bytes.as_slice());
                                if changed {
                                    let announce = if bytes.len()
                                        > session.clipboard_max_bytes() as usize
                                        || session.clipboard_max_bytes() == 0
                                    {
                                        Err(())
                                    } else {
                                        classify_clipboard_payload(&bytes).map_err(|_| ())
                                    };
                                    match announce {
                                        Ok(format) => {
                                            send(
                                                &mut writer,
                                                &mut session,
                                                &AgentMessage::Clipboard {
                                                    guest_to_host: true,
                                                    format,
                                                    data: bytes.clone(),
                                                },
                                            )?;
                                            report.clipboard_sent += 1;
                                            last_clipboard_sent = Some(bytes.clone());
                                            clipboard_error_tracker.record_ok();
                                        }
                                        Err(()) => {
                                            // Binary/invalid/oversize
                                            // seam payload: skip, count
                                            // the error transition, do
                                            // not announce as text.
                                            if clipboard_error_tracker.record_error() {
                                                report.clipboard_errors += 1;
                                                report.feed_errors += 1;
                                            }
                                        }
                                    }
                                    clipboard_state = Some(bytes);
                                }
                            }
                            Err(_) if !file.exists() => {
                                clipboard_stamp = None;
                            }
                            Err(_) => {
                                if clipboard_error_tracker.record_error() {
                                    report.clipboard_errors += 1;
                                    report.feed_errors += 1;
                                }
                            }
                        }
                    }
                }
            }

            if negotiated & caps::DRAG_DROP != 0 {
                if let Some(dir) = &config.drag_drop_dir {
                    let outbox = crate::drag_drop::drag_outbox_path(dir);
                    let stamp = seam_stamp(&outbox);
                    if !seam_unchanged(drag_stamp, stamp, SystemTime::now()) {
                        match crate::drag_drop::read_drag_names(&outbox) {
                            Ok(current) => {
                                drag_stamp = stamp;
                                drag_error_tracker.record_ok();
                                if current != drag_state {
                                    // Empty = offer cleared: the
                                    // protocol has no retract, so
                                    // nothing is sent; a later
                                    // non-empty list announces anew
                                    // even if it repeats an earlier
                                    // offer.
                                    if !current.is_empty() && current != last_drag_sent {
                                        send(
                                            &mut writer,
                                            &mut session,
                                            &AgentMessage::DragDropOffer {
                                                guest_to_host: true,
                                                names: current.clone(),
                                            },
                                        )?;
                                        report.drag_offers_sent += 1;
                                    }
                                    if current.is_empty() {
                                        last_drag_sent = Vec::new();
                                    } else {
                                        last_drag_sent = current.clone();
                                    }
                                    drag_state = current;
                                }
                            }
                            Err(_) if !outbox.exists() => {
                                drag_stamp = None;
                                drag_state = Vec::new();
                                last_drag_sent = Vec::new();
                            }
                            Err(_) => {
                                // Torn/invalid outbox: keep last
                                // good state, count the transition.
                                if drag_error_tracker.record_error() {
                                    report.drag_drop_errors += 1;
                                    report.feed_errors += 1;
                                }
                            }
                        }
                    }
                }
            }

            if negotiated & caps::FILE_TRANSFER != 0 {
                if let Some(outbox) = &config.file_outbox_dir {
                    // Pick the next file to offer (one active
                    // send at a time). An unreadable/oversize
                    // file is marked failed for this session and
                    // counted, never retried in a hot loop.
                    if outbound_send.is_none() {
                        match scan_file_outbox(outbox, &sent_files, &failed_files) {
                            Ok(Some(path)) => {
                                outbox_error_tracker.record_ok();
                                let name = path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or_default()
                                    .to_string();
                                match FileSender::open(&path, config.file_max_bytes) {
                                    Ok(sender) => {
                                        outbound_send = Some(OutboundSend {
                                            transfer_id: next_free_transfer_id(
                                                next_transfer_id,
                                                &file_receivers,
                                            ),
                                            path,
                                            name,
                                            sender,
                                            offered: false,
                                            accepted: false,
                                            complete_sent: false,
                                            resumed_from: 0,
                                        });
                                    }
                                    Err(_) => {
                                        failed_files.insert(name);
                                        report.file_errors += 1;
                                    }
                                }
                            }
                            Ok(None) => outbox_error_tracker.record_ok(),
                            Err(_) => {
                                // Outbox became unreadable mid-
                                // session: count the transition,
                                // keep the session alive.
                                if outbox_error_tracker.record_error() {
                                    report.file_errors += 1;
                                }
                            }
                        }
                    }

                    // Offer the pending send. The id is refreshed
                    // against inbound receivers first (the host
                    // may have taken the pending id); a collision
                    // the session validator still reports is
                    // bumped and retried once, then the file is
                    // marked failed. Hitting the concurrent cap
                    // is transient: the send stays pending and is
                    // retried next poll without re-hashing.
                    if outbound_send.as_ref().is_some_and(|active| !active.offered) {
                        let mut offer_result = {
                            let active = outbound_send.as_mut().unwrap();
                            active.transfer_id =
                                next_free_transfer_id(active.transfer_id, &file_receivers);
                            let offer = active.sender.offer(active.transfer_id, true);
                            send(&mut writer, &mut session, &offer)
                        };
                        if matches!(&offer_result, Err(SessionEnd::Error(e)) if e.contains("already in use"))
                        {
                            let active = outbound_send.as_mut().unwrap();
                            active.transfer_id = next_free_transfer_id(
                                active.transfer_id.wrapping_add(1),
                                &file_receivers,
                            );
                            let offer = active.sender.offer(active.transfer_id, true);
                            offer_result = send(&mut writer, &mut session, &offer);
                        }
                        match offer_result {
                            Ok(()) => {
                                let active = outbound_send.as_mut().unwrap();
                                active.offered = true;
                                next_transfer_id = active.transfer_id.wrapping_add(1);
                                if next_transfer_id == 0 {
                                    next_transfer_id = 1;
                                }
                            }
                            Err(SessionEnd::Error(e)) if e.contains("concurrent-transfer cap") => {}
                            Err(SessionEnd::Error(e)) if e.contains("already in use") => {
                                let done = outbound_send.take().unwrap();
                                failed_files.insert(done.name);
                                report.file_errors += 1;
                            }
                            Err(SessionEnd::HostClosed) => return Err(SessionEnd::HostClosed),
                            Err(SessionEnd::Error(e)) => return Err(SessionEnd::Error(e)),
                        }
                    }

                    // Stream an accepted send in bounded bursts
                    // so inbound stays responsive; complete as
                    // soon as the sender is exhausted (including
                    // a zero-length file, which has no chunks).
                    let mut stream_failure: Option<String> = None;
                    if let Some(active) = outbound_send.as_mut() {
                        if active.offered && active.accepted && !active.complete_sent {
                            for _ in 0..FILE_CHUNK_BURST {
                                match active.sender.next_chunk(active.transfer_id) {
                                    Some(Ok(chunk)) => {
                                        send(&mut writer, &mut session, &chunk)?;
                                    }
                                    Some(Err(reason)) => {
                                        stream_failure = Some(reason);
                                        break;
                                    }
                                    None => break,
                                }
                            }
                            if stream_failure.is_none() && active.sender.is_exhausted() {
                                let complete = AgentMessage::FileComplete {
                                    transfer_id: active.transfer_id,
                                };
                                send(&mut writer, &mut session, &complete)?;
                                active.complete_sent = true;
                            }
                        }
                    }
                    if let Some(reason) = stream_failure {
                        // The file changed under the sender: abort
                        // the transfer, mark the file failed for
                        // this session, leave it in place.
                        let done = outbound_send.take().unwrap();
                        failed_files.insert(done.name);
                        report.file_errors += 1;
                        send(
                            &mut writer,
                            &mut session,
                            &AgentMessage::FileAbort {
                                transfer_id: done.transfer_id,
                                reason: abort_reason(&reason),
                            },
                        )?;
                    }
                }
            }
        }
    })();
    // A write to a vanished host can jump ahead of inbound
    // frames the host sent before closing (the reader thread
    // queues them, the loop writes a heartbeat first). Drain
    // what already arrived — bounded by the queue cap and a
    // short grace for the reader to deliver the close — so
    // an offer/chunk/complete the host did send is retained
    // or stored exactly, never silently dropped. Replies
    // are impossible (the host is gone); bookkeeping only.
    let loop_result = match loop_result {
        Err(SessionEnd::HostClosed) => {
            report.end_reason = EndReason::HostClosed;
            let grace = Instant::now() + Duration::from_secs(1);
            let mut drained = 0usize;
            let mut drain_error: Option<String> = None;
            while drained <= MAX_QUEUED_INBOUND_MESSAGES {
                let remaining = grace.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match rx.recv_timeout(remaining) {
                    Ok(Inbound::Message(msg)) => {
                        drained += 1;
                        if matches!(
                            msg,
                            AgentMessage::WindowFocusRequest { .. }
                                | AgentMessage::WindowCloseRequest { .. }
                        ) {
                            continue;
                        }
                        if let Err(e) = session.accept_inbound(&msg) {
                            drain_error = Some(e);
                            break;
                        }
                        match &msg {
                            AgentMessage::FileOffer {
                                transfer_id,
                                name,
                                size,
                                sha256,
                                ..
                            } => match &config.file_inbox_dir {
                                Some(inbox) => match FileReceiver::begin_with_resume(
                                    inbox,
                                    *transfer_id,
                                    name,
                                    *size,
                                    *sha256,
                                    config.file_max_bytes,
                                    negotiated & caps::FILE_RESUME != 0,
                                ) {
                                    Ok(receiver) => {
                                        // No reply can reach the
                                        // host, but register the
                                        // accept/resume with the
                                        // session validator so
                                        // drained chunks validate
                                        // exactly as in the loop.
                                        let resumed_from = receiver.resumed_from();
                                        let reply = if resumed_from > 0 {
                                            AgentMessage::FileResume {
                                                transfer_id: *transfer_id,
                                                offset: resumed_from,
                                            }
                                        } else {
                                            AgentMessage::FileAccept {
                                                transfer_id: *transfer_id,
                                            }
                                        };
                                        let _ = session.check_outbound(&reply);
                                        file_receivers.insert(*transfer_id, receiver);
                                    }
                                    Err(_) => report.file_errors += 1,
                                },
                                None => report.file_errors += 1,
                            },
                            AgentMessage::FileChunk {
                                transfer_id,
                                offset,
                                data,
                            } => {
                                let failure = match file_receivers.get_mut(transfer_id) {
                                    Some(receiver) => receiver.write_chunk(*offset, data).err(),
                                    None => Some(format!(
                                        "no active receiver for transfer {transfer_id}"
                                    )),
                                };
                                if failure.is_some() {
                                    if let Some(receiver) = file_receivers.remove(transfer_id) {
                                        let name = receiver.name().to_string();
                                        receiver.abort();
                                        report
                                            .files_retained_for_resume
                                            .retain(|(kept, _, _)| kept != &name);
                                    }
                                    report.file_errors += 1;
                                }
                            }
                            AgentMessage::FileComplete { transfer_id } => {
                                match file_receivers.remove(transfer_id) {
                                    Some(receiver) => {
                                        let name = receiver.name().to_string();
                                        report
                                            .files_retained_for_resume
                                            .retain(|(kept, _, _)| kept != &name);
                                        match receiver.finish() {
                                            Ok(_) => report.files_received += 1,
                                            Err(_) => report.file_errors += 1,
                                        }
                                    }
                                    None => report.file_errors += 1,
                                }
                            }
                            AgentMessage::FileAbort { transfer_id, .. } => {
                                if let Some(receiver) = file_receivers.remove(transfer_id) {
                                    let before = report.files_retained_for_resume.len();
                                    if let Some(error) = retain_or_abort(
                                        receiver,
                                        negotiated & caps::FILE_RESUME != 0,
                                        &mut report.files_retained_for_resume,
                                    ) {
                                        drain_error = Some(error);
                                        break;
                                    }
                                    if report.files_retained_for_resume.len() == before {
                                        report.file_errors += 1;
                                    }
                                }
                            }
                            AgentMessage::Shutdown { .. } => {
                                report.end_reason = EndReason::HostShutdown;
                            }
                            AgentMessage::Error { .. } => {
                                report.end_reason = EndReason::HostError;
                            }
                            _ => {}
                        }
                    }
                    Ok(Inbound::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Ok(Inbound::Failed(e)) => {
                        drain_error = Some(e);
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                }
            }
            match drain_error {
                Some(e) => Err(SessionEnd::Error(e)),
                None => Ok(()),
            }
        }
        other => other,
    };
    let mut suspend_errors: Vec<String> = Vec::new();
    for (_, receiver) in std::mem::take(&mut file_receivers) {
        if let Some(error) = retain_or_abort(
            receiver,
            negotiated & caps::FILE_RESUME != 0,
            &mut report.files_retained_for_resume,
        ) {
            suspend_errors.push(error);
        }
    }
    if let Err(SessionEnd::Error(reason)) = loop_result {
        let mut message = format!(
            "{reason}{}",
            retained_note(&report.files_retained_for_resume)
        );
        if !suspend_errors.is_empty() {
            message.push_str(&format!("; {}", suspend_errors.join("; ")));
        }
        return Err(message);
    }
    if !suspend_errors.is_empty() {
        return Err(format!(
            "{}{}",
            suspend_errors.join("; "),
            retained_note(&report.files_retained_for_resume)
        ));
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_agent::PROTOCOL_VERSION;

    #[test]
    fn feed_parse_accepts_and_refuses() {
        let ok = parse_windows_feed("# comment\n1\tEditor\n2\tTerminal\tfocused\n").unwrap();
        assert_eq!(ok.len(), 2);
        assert!(ok[1].focused);
        assert!(parse_windows_feed("1\tA\n1\tB\n").is_err(), "duplicate id");
        assert!(parse_windows_feed("x\tA\n").is_err(), "bad id");
        assert!(parse_windows_feed("1\n").is_err(), "missing title");
        assert!(parse_windows_feed("1\tA\tfocused\n2\tB\tfocused\n").is_err());
        assert!(parse_windows_feed("1\tA\tbogus\n").is_err());
        assert!(parse_windows_feed("0\tA\n").is_err(), "window id 0");
        assert!(parse_windows_feed("1\t\n").is_err(), "empty title");
        assert!(parse_windows_feed("1\t\tfocused\n").is_err(), "empty title");
        assert!(parse_windows_feed(&format!("1\t{}\n", "x".repeat(MAX_TITLE_BYTES + 1))).is_err());
        assert_eq!(parse_windows_feed("").unwrap().len(), 0);
    }

    #[test]
    fn diff_covers_open_close_retitle_focus() {
        let old = vec![
            GuestWindow {
                id: 1,
                title: "A".into(),
                focused: true,
            },
            GuestWindow {
                id: 2,
                title: "B".into(),
                focused: false,
            },
        ];
        let new = vec![
            GuestWindow {
                id: 1,
                title: "A2".into(),
                focused: false,
            },
            GuestWindow {
                id: 3,
                title: "C".into(),
                focused: true,
            },
        ];
        let msgs = diff_windows(&old, &new);
        assert_eq!(
            msgs,
            vec![
                AgentMessage::WindowClosed { id: 1 },
                AgentMessage::WindowClosed { id: 2 },
                AgentMessage::WindowOpened {
                    id: 1,
                    title: "A2".into()
                },
                AgentMessage::WindowOpened {
                    id: 3,
                    title: "C".into()
                },
                AgentMessage::WindowFocused { id: 3 },
            ]
        );
        assert!(diff_windows(&old, &old).is_empty());
    }

    #[test]
    fn focus_clear_announced_while_window_stays_open() {
        // Clearing focus while the window stays open announces
        // WindowFocusCleared; closing the focused window
        // announces only the close (host clears focus on close).
        let focused = vec![GuestWindow {
            id: 1,
            title: "A".into(),
            focused: true,
        }];
        let unfocused = vec![GuestWindow {
            id: 1,
            title: "A".into(),
            focused: false,
        }];
        assert_eq!(
            diff_windows(&focused, &unfocused),
            vec![AgentMessage::WindowFocusCleared]
        );
        // No focus before or after: nothing to announce.
        assert!(diff_windows(&unfocused, &unfocused).is_empty());
        assert_eq!(
            diff_windows(&focused, &[]),
            vec![AgentMessage::WindowClosed { id: 1 }]
        );
    }

    #[test]
    fn inbound_queue_is_bounded() {
        let (tx, _rx) = mpsc::sync_channel::<u32>(2);
        assert_eq!(try_enqueue(&tx, 1), Ok(()));
        assert_eq!(try_enqueue(&tx, 2), Ok(()));
        assert_eq!(try_enqueue(&tx, 3), Err(EnqueueError::Full));
        assert!(MAX_QUEUED_INBOUND_MESSAGES > 0);
        assert!(inbound_flood_error().contains(&MAX_QUEUED_INBOUND_MESSAGES.to_string()));
    }

    #[test]
    fn seam_errors_count_transitions_not_polls() {
        let mut tracker = SeamErrorTracker::default();
        assert!(tracker.record_error(), "first error counts");
        assert!(!tracker.record_error(), "still broken: no recount");
        assert!(!tracker.record_error());
        tracker.record_ok();
        assert!(tracker.record_error(), "recovery re-arms");
    }

    #[test]
    fn seam_clipboard_classification_is_honest() {
        assert_eq!(
            classify_clipboard_payload(b"hello\nworld").unwrap(),
            ClipboardFormat::Text
        );
        assert!(
            classify_clipboard_payload(&[0xff, 0xfe, 0x00]).is_err(),
            "binary"
        );
        assert!(
            classify_clipboard_payload(b"\x1b[31mred").is_err(),
            "escapes"
        );
        let png = crate::guest_agent::test_png(2, 3);
        assert_eq!(
            classify_clipboard_payload(&png).unwrap(),
            ClipboardFormat::Png
        );
        assert!(
            classify_clipboard_payload(b"\x89PNG\r\n\x1a\nrest").is_err(),
            "PNG magic without a valid IHDR is not announced"
        );
    }

    #[test]
    fn seam_stamp_skips_only_settled_unchanged_files() {
        let now = SystemTime::now();
        let settled = SeamStamp {
            len: 5,
            modified: Some(now - Duration::from_secs(60)),
        };
        let recent = SeamStamp {
            len: 5,
            modified: Some(now),
        };
        assert!(seam_unchanged(Some(settled), Some(settled), now));
        assert!(
            !seam_unchanged(Some(recent), Some(recent), now),
            "recent mtime is always re-read"
        );
        assert!(!seam_unchanged(
            Some(settled),
            Some(SeamStamp { len: 6, ..settled }),
            now
        ));
        assert!(seam_unchanged(None, None, now));
        assert!(!seam_unchanged(None, Some(settled), now));
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_write_survives_stale_temp_file() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-guest-agent-tmp-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let clip = dir.join("clipboard.txt");
        // Stale/planted temp under the old pid-only name.
        let stale = dir.join(format!(".clipboard.txt.crabby-tmp-{}", std::process::id()));
        std::fs::write(&stale, "stale").unwrap();
        write_clipboard_file(&clip, b"fresh").unwrap();
        assert_eq!(std::fs::read(&clip).unwrap(), b"fresh");
        assert_eq!(
            std::fs::read(&stale).unwrap(),
            b"stale",
            "stale temp is left alone, not deleted or followed"
        );
        write_clipboard_file(&clip, b"again").unwrap();
        assert_eq!(std::fs::read(&clip).unwrap(), b"again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn handshake_timeout_defaults_from_config() {
        assert_eq!(
            GuestAgentConfig::default().handshake_timeout,
            DEFAULT_HANDSHAKE_TIMEOUT
        );
    }

    #[test]
    fn offered_caps_reflect_seams_only() {
        let bare = GuestAgentConfig::default();
        assert_eq!(offered_caps(&bare), caps::HEARTBEAT);
        let full = GuestAgentConfig {
            windows_feed: Some(PathBuf::from("/tmp/feed")),
            clipboard_file: Some(PathBuf::from("/tmp/clip")),
            drag_drop_dir: Some(PathBuf::from("/tmp/drag")),
            ..GuestAgentConfig::default()
        };
        assert_eq!(
            offered_caps(&full),
            caps::HEARTBEAT | caps::WINDOWS | caps::CLIPBOARD | caps::DRAG_DROP
        );
        // Either file directory alone offers file transfer.
        let inbox_only = GuestAgentConfig {
            file_inbox_dir: Some(PathBuf::from("/tmp/file-inbox")),
            ..GuestAgentConfig::default()
        };
        assert_eq!(
            offered_caps(&inbox_only),
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME
        );
        let outbox_only = GuestAgentConfig {
            file_outbox_dir: Some(PathBuf::from("/tmp/file-outbox")),
            ..GuestAgentConfig::default()
        };
        assert_eq!(
            offered_caps(&outbox_only),
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME
        );
        assert_eq!(GuestAgentConfig::default().file_max_bytes, MAX_FILE_BYTES);
        // Window control needs both seams: feed alone and
        // control file alone offer no control cap.
        let feed_only = GuestAgentConfig {
            windows_feed: Some(PathBuf::from("/tmp/feed")),
            ..GuestAgentConfig::default()
        };
        assert_eq!(offered_caps(&feed_only), caps::HEARTBEAT | caps::WINDOWS);
        let control_only = GuestAgentConfig {
            window_control_file: Some(PathBuf::from("/tmp/control")),
            ..GuestAgentConfig::default()
        };
        assert_eq!(offered_caps(&control_only), caps::HEARTBEAT);
        let both = GuestAgentConfig {
            windows_feed: Some(PathBuf::from("/tmp/feed")),
            window_control_file: Some(PathBuf::from("/tmp/control")),
            ..GuestAgentConfig::default()
        };
        assert_eq!(
            offered_caps(&both),
            caps::HEARTBEAT | caps::WINDOWS | caps::WINDOW_CONTROL
        );
        assert_eq!(GuestAgentConfig::default().window_control_file, None);
    }

    #[test]
    fn abort_reasons_are_truncated_and_sanitized() {
        let reason = abort_reason(&format!("bad\u{1b}[31m{}\npath", "x".repeat(300)));
        assert!(reason.len() <= MAX_TITLE_BYTES, "{}", reason.len());
        assert!(!reason.chars().any(|c| c.is_control()));
        // Bidi/format characters are replaced too.
        let reason = abort_reason("safe\u{202e}txt.exe\u{feff}");
        assert_eq!(reason, "safe txt.exe ");
        // Truncation is by bytes on a char boundary to the
        // protocol cap, not by char count: multibyte text
        // must not exceed the byte cap the codec enforces.
        let reason = abort_reason(&"é".repeat(400));
        assert_eq!(reason.len(), MAX_TITLE_BYTES);
        let reason = abort_reason(&"\u{1f600}".repeat(200));
        assert_eq!(reason.len(), MAX_TITLE_BYTES);
        // A char that would straddle the cap is dropped whole.
        let reason = abort_reason(&format!("{}é", "a".repeat(MAX_TITLE_BYTES - 1)));
        assert_eq!(reason.len(), MAX_TITLE_BYTES - 1);
    }

    #[cfg(unix)]
    #[test]
    fn session_loop_against_fake_host() {
        use crate::guest_agent::{decode_frame, encode_message};
        use std::os::unix::net::UnixStream;

        let dir =
            std::env::temp_dir().join(format!("crabby-guest-agent-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let feed = dir.join("windows.txt");
        let clip = dir.join("clipboard.txt");
        std::fs::write(&feed, "7\tEditor\tfocused\n").unwrap();
        std::fs::write(&clip, "hello from guest").unwrap();

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            windows_feed: Some(feed.clone()),
            clipboard_file: Some(clip.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));

        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        let read_msg = |stream: &mut UnixStream| -> AgentMessage {
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).unwrap();
            let len = u32::from_le_bytes(header) as usize;
            let mut buf = header.to_vec();
            buf.resize(4 + len, 0);
            stream.read_exact(&mut buf[4..]).unwrap();
            decode_frame(&buf).unwrap().0
        };

        // Hello offers exactly the seam-backed caps.
        match read_msg(&mut host_read) {
            AgentMessage::Hello { caps: offered, .. } => {
                assert_eq!(offered, caps::HEARTBEAT | caps::WINDOWS | caps::CLIPBOARD)
            }
            other => panic!("expected hello, got {}", other.describe()),
        }
        let ack = AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::HEARTBEAT | caps::WINDOWS | caps::CLIPBOARD,
            clipboard_max_bytes: 1024,
        };
        host_write
            .write_all(&encode_message(&ack).unwrap())
            .unwrap();

        // Initial announcement: window open + focus, clipboard,
        // first heartbeat (order: windows, clipboard, heartbeat).
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(read_msg(&mut host_read).describe());
        }
        assert!(
            seen.iter().any(|s| s.contains("window-opened id=7")),
            "{seen:?}"
        );
        assert!(
            seen.iter().any(|s| s.contains("window-focused id=7")),
            "{seen:?}"
        );
        assert!(
            seen.iter().any(|s| s.contains("clipboard guest->host")),
            "{seen:?}"
        );
        assert!(seen.iter().any(|s| s.contains("heartbeat")), "{seen:?}");

        // Host clipboard lands in the seam file, not echoed back.
        let inbound = AgentMessage::Clipboard {
            guest_to_host: false,
            format: ClipboardFormat::Text,
            data: b"from host".to_vec(),
        };
        host_write
            .write_all(&encode_message(&inbound).unwrap())
            .unwrap();
        // Guest clipboard change is announced.
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(std::fs::read(&clip).unwrap(), b"from host");
        std::fs::write(&clip, "guest again").unwrap();

        // Feed change: window closes.
        std::fs::write(&feed, "").unwrap();

        // Collect until we see the clipboard + close, then shut down.
        host_read
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got_clip = false;
        let mut got_close = false;
        for _ in 0..40 {
            if got_clip && got_close {
                break;
            }
            match read_msg(&mut host_read) {
                AgentMessage::Clipboard { data, .. } => {
                    assert_eq!(data, b"guest again");
                    got_clip = true;
                }
                AgentMessage::WindowClosed { id: 7 } => got_close = true,
                AgentMessage::Heartbeat { .. } => {}
                other => panic!("unexpected {}", other.describe()),
            }
        }
        assert!(got_clip && got_close);

        let shutdown = AgentMessage::Shutdown {
            reason: "test done".into(),
        };
        host_write
            .write_all(&encode_message(&shutdown).unwrap())
            .unwrap();
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.clipboard_received, 1);
        assert_eq!(report.clipboard_sent, 2);
        assert!(report.heartbeats_sent >= 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn host_granting_unoffered_caps_is_refused() {
        use crate::guest_agent::encode_message;
        use std::os::unix::net::UnixStream;

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            max_runtime: Some(Duration::from_secs(5)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        let mut header = [0u8; 4];
        host_read.read_exact(&mut header).unwrap();
        let len = u32::from_le_bytes(header) as usize;
        let mut buf = vec![0u8; len];
        host_read.read_exact(&mut buf).unwrap();
        // Bare config offers heartbeat only; host grants clipboard.
        let ack = AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::HEARTBEAT | caps::CLIPBOARD,
            clipboard_max_bytes: 1024,
        };
        host_write
            .write_all(&encode_message(&ack).unwrap())
            .unwrap();
        let result = agent.join().unwrap();
        assert!(result.is_err(), "unoffered cap grant must refuse");
    }

    #[cfg(unix)]
    #[test]
    fn drag_drop_seam_session_against_fake_host() {
        use crate::guest_agent::{decode_frame, encode_message};
        use std::os::unix::net::UnixStream;

        let dir = std::env::temp_dir().join(format!(
            "crabby-guest-agent-drag-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("outbox"), "report.pdf\nphoto.png\n").unwrap();

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            drag_drop_dir: Some(dir.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));

        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_read
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let read_msg = |stream: &mut UnixStream| -> AgentMessage {
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).unwrap();
            let len = u32::from_le_bytes(header) as usize;
            let mut buf = header.to_vec();
            buf.resize(4 + len, 0);
            stream.read_exact(&mut buf[4..]).unwrap();
            decode_frame(&buf).unwrap().0
        };

        match read_msg(&mut host_read) {
            AgentMessage::Hello { caps: offered, .. } => {
                assert_eq!(offered, caps::HEARTBEAT | caps::DRAG_DROP)
            }
            other => panic!("expected hello, got {}", other.describe()),
        }
        let ack = AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::HEARTBEAT | caps::DRAG_DROP,
            clipboard_max_bytes: 0,
        };
        host_write
            .write_all(&encode_message(&ack).unwrap())
            .unwrap();

        // Initial outbox offer announced, then first heartbeat.
        let mut got_offer = false;
        for _ in 0..4 {
            if got_offer {
                break;
            }
            match read_msg(&mut host_read) {
                AgentMessage::DragDropOffer {
                    guest_to_host: true,
                    names,
                } => {
                    assert_eq!(names, vec!["report.pdf".to_string(), "photo.png".into()]);
                    got_offer = true;
                }
                AgentMessage::Heartbeat { .. } => {}
                other => panic!("unexpected {}", other.describe()),
            }
        }
        assert!(got_offer, "initial outbox offer announced");

        // Inbound host offer recorded to inbox, never materialized.
        let inbound = AgentMessage::DragDropOffer {
            guest_to_host: false,
            names: vec!["from-host.txt".into()],
        };
        host_write
            .write_all(&encode_message(&inbound).unwrap())
            .unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            std::fs::read_to_string(dir.join("inbox")).unwrap(),
            "from-host.txt\n"
        );
        assert!(!dir.join("from-host.txt").exists(), "names only");

        // Invalid outbox (path name) is skipped + counted, not
        // announced; a later valid list announces anew.
        std::fs::write(dir.join("outbox"), "dir/evil.txt\n").unwrap();
        std::thread::sleep(Duration::from_millis(80));
        std::fs::write(dir.join("outbox"), "second.txt\n").unwrap();
        let mut got_second = false;
        for _ in 0..40 {
            if got_second {
                break;
            }
            match read_msg(&mut host_read) {
                AgentMessage::DragDropOffer { names, .. } => {
                    assert_eq!(names, vec!["second.txt".to_string()]);
                    got_second = true;
                }
                AgentMessage::Heartbeat { .. } => {}
                other => panic!("unexpected {}", other.describe()),
            }
        }
        assert!(got_second);

        let shutdown = AgentMessage::Shutdown {
            reason: "test done".into(),
        };
        host_write
            .write_all(&encode_message(&shutdown).unwrap())
            .unwrap();
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.drag_offers_sent, 2);
        assert_eq!(report.drag_offers_received, 1);
        assert_eq!(report.drag_drop_errors, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn file_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-guest-agent-{tag}-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn host_read_msg(stream: &mut std::os::unix::net::UnixStream) -> AgentMessage {
        use crate::guest_agent::decode_frame;
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).unwrap();
        let len = u32::from_le_bytes(header) as usize;
        let mut buf = header.to_vec();
        buf.resize(4 + len, 0);
        stream.read_exact(&mut buf[4..]).unwrap();
        decode_frame(&buf).unwrap().0
    }

    #[cfg(unix)]
    fn host_send_msg(stream: &mut std::os::unix::net::UnixStream, msg: &AgentMessage) {
        use crate::guest_agent::encode_message;
        stream.write_all(&encode_message(msg).unwrap()).unwrap();
    }

    /// Read until a non-heartbeat message arrives (bounded,
    /// so a broken daemon fails the test instead of hanging).
    #[cfg(unix)]
    fn host_read_non_heartbeat(stream: &mut std::os::unix::net::UnixStream) -> AgentMessage {
        for _ in 0..100 {
            match host_read_msg(stream) {
                AgentMessage::Heartbeat { .. } => {}
                other => return other,
            }
        }
        panic!("only heartbeats from the daemon");
    }

    #[cfg(unix)]
    fn host_handshake(
        host_read: &mut std::os::unix::net::UnixStream,
        host_write: &mut std::os::unix::net::UnixStream,
        expected_caps: u32,
    ) {
        host_read
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        match host_read_msg(host_read) {
            AgentMessage::Hello { caps: offered, .. } => assert_eq!(offered, expected_caps),
            other => panic!("expected hello, got {}", other.describe()),
        }
        host_send_msg(
            host_write,
            &AgentMessage::HelloAck {
                version: PROTOCOL_VERSION,
                caps: expected_caps,
                clipboard_max_bytes: 0,
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_inbox_session_against_fake_host() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("file-inbox");
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        // Over one chunk, so the transfer takes several.
        let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            file_inbox_dir: Some(inbox.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );

        host_send_msg(
            &mut host_write,
            &AgentMessage::FileOffer {
                transfer_id: 42,
                guest_to_host: false,
                name: "hello.bin".into(),
                size: data.len() as u64,
                sha256: crate::file_transfer::sha256(&data),
            },
        );
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileAccept { transfer_id: 42 } => {}
            other => panic!("expected file-accept, got {}", other.describe()),
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + 100_000).min(data.len());
            host_send_msg(
                &mut host_write,
                &AgentMessage::FileChunk {
                    transfer_id: 42,
                    offset: offset as u64,
                    data: data[offset..end].to_vec(),
                },
            );
            offset = end;
        }
        host_send_msg(
            &mut host_write,
            &AgentMessage::FileComplete { transfer_id: 42 },
        );
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileStored { transfer_id: 42 } => {}
            other => panic!("expected file-stored, got {}", other.describe()),
        }
        assert_eq!(std::fs::read(inbox.join("hello.bin")).unwrap(), data);
        assert_eq!(
            std::fs::read_dir(&inbox).unwrap().count(),
            1,
            "no temp file left behind"
        );

        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.files_received, 1);
        assert_eq!(report.files_sent, 0);
        assert_eq!(report.file_errors, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rename_sent_file_refuses_swapped_symlink_source() {
        let dir = std::env::temp_dir().join(format!("crabby-sent-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Regular source renames to .sent, never overwriting.
        let sent = dir.join("a.bin");
        std::fs::write(&sent, b"data").unwrap();
        rename_sent_file(&sent, 7).unwrap();
        assert_eq!(std::fs::read(dir.join("a.bin.sent")).unwrap(), b"data");
        assert!(!sent.exists());
        // Source swapped for a symlink to a victim: refuse,
        // victim intact, no .sent link to its inode created.
        let victim = dir.join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        let swapped = dir.join("b.bin");
        std::os::unix::fs::symlink(&victim, &swapped).unwrap();
        assert!(rename_sent_file(&swapped, 8).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert!(!dir.join("b.bin.sent").exists());
        assert!(swapped.symlink_metadata().unwrap().file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_outbox_session_against_fake_host() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("file-outbox");
        let outbox = dir.join("outbox");
        std::fs::create_dir(&outbox).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 253) as u8).collect();
        std::fs::write(outbox.join("payload.bin"), &data).unwrap();
        // Staging/done names are never offered.
        std::fs::write(outbox.join(".hidden"), b"no").unwrap();
        std::fs::write(outbox.join("skip.part"), b"no").unwrap();
        std::fs::write(outbox.join("old.txt.sent"), b"no").unwrap();

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            file_outbox_dir: Some(outbox.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );

        let transfer_id = match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileOffer {
                transfer_id,
                guest_to_host: true,
                name,
                size,
                sha256,
            } => {
                assert_eq!(name, "payload.bin");
                assert_eq!(size, data.len() as u64);
                assert_eq!(sha256, crate::file_transfer::sha256(&data));
                transfer_id
            }
            other => panic!("expected file-offer, got {}", other.describe()),
        };
        host_send_msg(&mut host_write, &AgentMessage::FileAccept { transfer_id });

        let mut reassembled: Vec<u8> = Vec::new();
        let mut completed = false;
        for _ in 0..100 {
            if completed {
                break;
            }
            match host_read_msg(&mut host_read) {
                AgentMessage::FileChunk {
                    transfer_id: id,
                    offset,
                    data: chunk,
                } => {
                    assert_eq!(id, transfer_id);
                    assert_eq!(offset, reassembled.len() as u64);
                    reassembled.extend_from_slice(&chunk);
                }
                AgentMessage::FileComplete { transfer_id: id } => {
                    assert_eq!(id, transfer_id);
                    completed = true;
                }
                AgentMessage::Heartbeat { .. } => {}
                other => panic!("unexpected {}", other.describe()),
            }
        }
        assert!(completed, "daemon completed the send");
        assert_eq!(reassembled, data);
        assert_eq!(
            crate::file_transfer::sha256(&reassembled),
            crate::file_transfer::sha256(&data)
        );

        host_send_msg(&mut host_write, &AgentMessage::FileStored { transfer_id });
        // The daemon renames to .sent once storage is
        // confirmed; poll briefly instead of sleeping blind.
        let sent_path = outbox.join("payload.bin.sent");
        for _ in 0..200 {
            if sent_path.exists() && !outbox.join("payload.bin").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(std::fs::read(&sent_path).unwrap(), data);
        assert!(!outbox.join("payload.bin").exists(), "renamed, not copied");

        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.files_sent, 1);
        assert_eq!(report.files_received, 0);
        assert_eq!(report.file_errors, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_offer_without_inbox_is_aborted() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("file-no-inbox");
        let outbox = dir.join("outbox");
        std::fs::create_dir(&outbox).unwrap();

        let (host, guest) = UnixStream::pair().unwrap();
        // Outbox only: the cap is negotiated, but there is
        // nowhere to store a host->guest file.
        let config = GuestAgentConfig {
            file_outbox_dir: Some(outbox),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );

        host_send_msg(
            &mut host_write,
            &AgentMessage::FileOffer {
                transfer_id: 7,
                guest_to_host: false,
                name: "nope.bin".into(),
                size: 3,
                sha256: crate::file_transfer::sha256(b"abc"),
            },
        );
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileAbort {
                transfer_id: 7,
                reason,
            } => assert!(
                reason.contains("no file inbox configured"),
                "reason: {reason}"
            ),
            other => panic!("expected file-abort, got {}", other.describe()),
        }

        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.files_received, 0);
        assert_eq!(report.files_sent, 0);
        assert_eq!(report.file_errors, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn file_inbox_receive_resumes_across_sessions() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("file-resume-inbox");
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
        let partial = 100_000usize;
        let config = GuestAgentConfig {
            file_inbox_dir: Some(inbox.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let offer = AgentMessage::FileOffer {
            transfer_id: 42,
            guest_to_host: false,
            name: "hello.bin".into(),
            size: data.len() as u64,
            sha256: crate::file_transfer::sha256(&data),
        };

        // Session 1: partial chunk, then the host drops the
        // connection. The daemon retains the partial for
        // resume and does not claim it received or stored.
        let (host, guest) = UnixStream::pair().unwrap();
        let guest_reader = guest.try_clone().unwrap();
        let session_config = config.clone();
        let agent =
            std::thread::spawn(move || run_guest_agent(guest_reader, guest, &session_config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );
        host_send_msg(&mut host_write, &offer);
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileAccept { transfer_id: 42 } => {}
            other => panic!("expected file-accept, got {}", other.describe()),
        }
        host_send_msg(
            &mut host_write,
            &AgentMessage::FileChunk {
                transfer_id: 42,
                offset: 0,
                data: data[..partial].to_vec(),
            },
        );
        drop(host_write);
        drop(host_read);
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostClosed);
        assert_eq!(report.files_received, 0);
        assert_eq!(report.file_errors, 0);
        assert_eq!(
            report.files_retained_for_resume,
            vec![("hello.bin".to_string(), partial as u64, data.len() as u64)]
        );
        assert!(!inbox.join("hello.bin").exists());

        // Session 2: same offer resumes from the exact
        // retained offset; only the suffix is sent.
        let (host, guest) = UnixStream::pair().unwrap();
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );
        host_send_msg(&mut host_write, &offer);
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileResume {
                transfer_id: 42,
                offset,
            } => assert_eq!(offset, partial as u64),
            other => panic!("expected file-resume, got {}", other.describe()),
        }
        host_send_msg(
            &mut host_write,
            &AgentMessage::FileChunk {
                transfer_id: 42,
                offset: partial as u64,
                data: data[partial..].to_vec(),
            },
        );
        host_send_msg(
            &mut host_write,
            &AgentMessage::FileComplete { transfer_id: 42 },
        );
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileStored { transfer_id: 42 } => {}
            other => panic!("expected file-stored, got {}", other.describe()),
        }
        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.files_received, 1);
        assert_eq!(report.file_errors, 0);
        assert!(report.files_retained_for_resume.is_empty());
        assert_eq!(std::fs::read(inbox.join("hello.bin")).unwrap(), data);
        assert_eq!(
            std::fs::read_dir(&inbox).unwrap().count(),
            1,
            "partial and sidecar gone after the stored resume"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writer that accepts `writes_left` frames, then fails
    /// every write with `kind` — a host that vanished
    /// mid-session (broken pipe / reset) or a real transport
    /// fault (permission denied).
    struct FailWriter {
        writes_left: usize,
        kind: std::io::ErrorKind,
        sink: Vec<u8>,
    }

    impl Write for FailWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.writes_left == 0 {
                return Err(std::io::Error::new(self.kind, "injected write failure"));
            }
            self.writes_left -= 1;
            self.sink.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn proof146_closed_write_ends_session_and_drains_inbound() {
        use crate::guest_agent::encode_message;

        let dir = file_test_dir("proof146-closed-write");
        let inbox = dir.join("inbox");
        std::fs::create_dir(&inbox).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
        let partial = 100_000usize;
        let config = GuestAgentConfig {
            file_inbox_dir: Some(inbox.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let inbound = |tail: &[AgentMessage]| {
            let mut bytes = encode_message(&AgentMessage::HelloAck {
                version: PROTOCOL_VERSION,
                caps: caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
                clipboard_max_bytes: 0,
            })
            .unwrap();
            for msg in tail {
                bytes.extend_from_slice(&encode_message(msg).unwrap());
            }
            std::io::Cursor::new(bytes)
        };
        let offer = AgentMessage::FileOffer {
            transfer_id: 42,
            guest_to_host: false,
            name: "hello.bin".into(),
            size: data.len() as u64,
            sha256: crate::file_transfer::sha256(&data),
        };
        let chunk = AgentMessage::FileChunk {
            transfer_id: 42,
            offset: 0,
            data: data[..partial].to_vec(),
        };

        // Broken pipe on the first post-hello write (the
        // initial heartbeat): the host is gone, so the
        // session ends HostClosed — not an error — and the
        // offer+chunk the host already sent are drained and
        // retained for resume at the exact offset.
        let report = run_guest_agent(
            inbound(&[offer.clone(), chunk.clone()]),
            FailWriter {
                writes_left: 1,
                kind: std::io::ErrorKind::BrokenPipe,
                sink: Vec::new(),
            },
            &config,
        )
        .unwrap();
        assert_eq!(report.end_reason, EndReason::HostClosed);
        assert_eq!(report.files_received, 0);
        assert_eq!(report.file_errors, 0);
        assert_eq!(
            report.files_retained_for_resume,
            vec![("hello.bin".to_string(), partial as u64, data.len() as u64)]
        );
        assert!(!inbox.join("hello.bin").exists());

        std::fs::remove_dir_all(&inbox).unwrap();
        std::fs::create_dir(&inbox).unwrap();
        // Connection reset on the accept reply (hello +
        // initial heartbeat got out): same HostClosed end,
        // same exact retained partial, no double-retain.
        let report = run_guest_agent(
            inbound(&[offer.clone(), chunk.clone()]),
            FailWriter {
                writes_left: 2,
                kind: std::io::ErrorKind::ConnectionReset,
                sink: Vec::new(),
            },
            &config,
        )
        .unwrap();
        assert_eq!(report.end_reason, EndReason::HostClosed);
        assert_eq!(report.file_errors, 0);
        assert_eq!(
            report.files_retained_for_resume,
            vec![("hello.bin".to_string(), partial as u64, data.len() as u64)]
        );

        std::fs::remove_dir_all(&inbox).unwrap();
        std::fs::create_dir(&inbox).unwrap();
        // A non-closed write fault is still a session error,
        // with the retained partial named, never stored.
        let err = run_guest_agent(
            inbound(&[offer, chunk]),
            FailWriter {
                writes_left: 1,
                kind: std::io::ErrorKind::PermissionDenied,
                sink: Vec::new(),
            },
            &config,
        )
        .unwrap_err();
        assert!(err.contains("write failed"), "err: {err}");
        assert!(!inbox.join("hello.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_outbox_send_resumes_from_host_offset() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("file-resume-outbox");
        let outbox = dir.join("outbox");
        std::fs::create_dir(&outbox).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 253) as u8).collect();
        let partial = 100_000usize;
        std::fs::write(outbox.join("payload.bin"), &data).unwrap();

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            file_outbox_dir: Some(outbox.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );
        let transfer_id = match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileOffer {
                transfer_id,
                guest_to_host: true,
                name,
                size,
                ..
            } => {
                assert_eq!(name, "payload.bin");
                assert_eq!(size, data.len() as u64);
                transfer_id
            }
            other => panic!("expected file-offer, got {}", other.describe()),
        };
        host_send_msg(
            &mut host_write,
            &AgentMessage::FileResume {
                transfer_id,
                offset: partial as u64,
            },
        );
        let mut reassembled: Vec<u8> = Vec::new();
        let mut first_offset = None;
        let mut completed = false;
        for _ in 0..100 {
            if completed {
                break;
            }
            match host_read_msg(&mut host_read) {
                AgentMessage::FileChunk {
                    transfer_id: id,
                    offset,
                    data: chunk,
                } => {
                    assert_eq!(id, transfer_id);
                    first_offset.get_or_insert(offset);
                    assert_eq!(offset, partial as u64 + reassembled.len() as u64);
                    reassembled.extend_from_slice(&chunk);
                }
                AgentMessage::FileComplete { transfer_id: id } => {
                    assert_eq!(id, transfer_id);
                    completed = true;
                }
                AgentMessage::Heartbeat { .. } => {}
                other => panic!("unexpected {}", other.describe()),
            }
        }
        assert!(completed);
        assert_eq!(first_offset, Some(partial as u64));
        assert_eq!(reassembled, data[partial..], "only the suffix crossed");
        host_send_msg(&mut host_write, &AgentMessage::FileStored { transfer_id });
        let sent_path = outbox.join("payload.bin.sent");
        for _ in 0..200 {
            if sent_path.exists() && !outbox.join("payload.bin").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(std::fs::read(&sent_path).unwrap(), data);
        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.files_sent, 1);
        assert_eq!(report.file_errors, 0);
        assert_eq!(
            report.files_sent_resumed_from,
            vec![("payload.bin".to_string(), partial as u64)]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_outbox_send_refuses_resume_offset_past_size() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("file-resume-oversize");
        let outbox = dir.join("outbox");
        std::fs::create_dir(&outbox).unwrap();
        std::fs::write(outbox.join("payload.bin"), b"data").unwrap();

        let (host, guest) = UnixStream::pair().unwrap();
        let config = GuestAgentConfig {
            file_outbox_dir: Some(outbox.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::FILE_TRANSFER | caps::FILE_RESUME,
        );
        let transfer_id = match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileOffer { transfer_id, .. } => transfer_id,
            other => panic!("expected file-offer, got {}", other.describe()),
        };
        host_send_msg(
            &mut host_write,
            &AgentMessage::FileResume {
                transfer_id,
                offset: 5,
            },
        );
        match host_read_non_heartbeat(&mut host_read) {
            AgentMessage::FileAbort {
                transfer_id: id,
                reason,
            } => {
                assert_eq!(id, transfer_id);
                assert!(reason.contains("offset"), "{reason}");
            }
            other => panic!("expected file-abort, got {}", other.describe()),
        }
        let err = agent.join().unwrap().unwrap_err();
        assert!(err.contains("offset"), "{err}");
        assert!(
            outbox.join("payload.bin").exists(),
            "file left in place, never renamed or deleted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn window_control_seam_header_queue_and_refusals() {
        use std::os::unix::fs::PermissionsExt;

        let dir = file_test_dir("window-control-seam");
        let seam_path = dir.join("control.txt");
        // A previous session's queue is replaced at startup.
        std::fs::write(&seam_path, "#session old\n1\tclose\t7\n").unwrap();
        let mut seam = WindowControlSeam::start(&seam_path).unwrap();
        let text = std::fs::read_to_string(&seam_path).unwrap();
        let mut lines = text.lines();
        let header = lines.next().unwrap();
        assert!(
            header.starts_with(&format!("#session {}-", std::process::id())),
            "{header}"
        );
        assert_eq!(lines.next(), None, "header only at startup: {text:?}");
        assert_eq!(
            std::fs::metadata(&seam_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        seam.record("focus", 7).unwrap();
        seam.record("close", 8).unwrap();
        let text = std::fs::read_to_string(&seam_path).unwrap();
        assert!(text.ends_with("1\tfocus\t7\n2\tclose\t8\n"), "{text:?}");

        // Queue cap: oldest dropped, seq keeps increasing.
        for _ in 0..MAX_WINDOW_CONTROL_REQUESTS {
            seam.record("focus", 7).unwrap();
        }
        let text = std::fs::read_to_string(&seam_path).unwrap();
        let request_lines: Vec<&str> = text.lines().skip(1).collect();
        assert_eq!(request_lines.len(), MAX_WINDOW_CONTROL_REQUESTS);
        assert_eq!(request_lines[0], "3\tfocus\t7");
        assert_eq!(
            request_lines[MAX_WINDOW_CONTROL_REQUESTS - 1],
            format!("{}\tfocus\t7", MAX_WINDOW_CONTROL_REQUESTS + 2)
        );

        // Symlinked target refused, victim untouched; the
        // request stays queued for a later rewrite.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").unwrap();
        std::fs::remove_file(&seam_path).unwrap();
        std::os::unix::fs::symlink(&victim, &seam_path).unwrap();
        assert!(seam.record("close", 7).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
        // Symlinked parent refused at startup too.
        let dir_link = dir.join("link-dir");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert!(WindowControlSeam::start(&dir_link.join("control.txt")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn window_control_config(dir: &Path) -> (GuestAgentConfig, PathBuf, PathBuf) {
        let feed = dir.join("windows.txt");
        let control = dir.join("control.txt");
        std::fs::write(&feed, "7\tEditor\tfocused\n8\tTerminal\n").unwrap();
        let config = GuestAgentConfig {
            windows_feed: Some(feed.clone()),
            window_control_file: Some(control.clone()),
            heartbeat_interval: Duration::from_millis(50),
            poll_interval: Duration::from_millis(10),
            max_runtime: Some(Duration::from_secs(10)),
            ..GuestAgentConfig::default()
        };
        (config, feed, control)
    }

    #[cfg(unix)]
    #[test]
    fn window_control_session_against_fake_host() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("window-control-session");
        let (config, _feed, control) = window_control_config(&dir);
        std::fs::write(&control, "#session stale\n9\tclose\t7\n").unwrap();
        let (host, guest) = UnixStream::pair().unwrap();
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        // The header replaced the stale queue before hello.
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::WINDOWS | caps::WINDOW_CONTROL,
        );
        let text = std::fs::read_to_string(&control).unwrap();
        assert!(text.starts_with("#session "), "{text:?}");
        assert!(!text.contains("stale"), "{text:?}");
        assert_eq!(text.lines().count(), 1, "header only: {text:?}");

        host_send_msg(&mut host_write, &AgentMessage::WindowFocusRequest { id: 8 });
        host_send_msg(&mut host_write, &AgentMessage::WindowCloseRequest { id: 7 });
        // Unknown id: refused and counted, session survives
        // (the shutdown after it is still honored).
        host_send_msg(
            &mut host_write,
            &AgentMessage::WindowFocusRequest { id: 99 },
        );
        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.window_control_requests, 2);
        assert_eq!(report.window_control_refused, 1);
        assert_eq!(report.window_control_errors, 0);
        let text = std::fs::read_to_string(&control).unwrap();
        let mut lines = text.lines();
        assert!(lines.next().unwrap().starts_with("#session "));
        assert_eq!(lines.next(), Some("1\tfocus\t8"));
        assert_eq!(lines.next(), Some("2\tclose\t7"));
        assert_eq!(lines.next(), None, "refused request not recorded");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn window_control_unnegotiated_request_ends_session() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("window-control-unnegotiated");
        let (config, _feed, control) = window_control_config(&dir);
        let (host, guest) = UnixStream::pair().unwrap();
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_read
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        match host_read_msg(&mut host_read) {
            AgentMessage::Hello { caps: offered, .. } => assert_eq!(
                offered,
                caps::HEARTBEAT | caps::WINDOWS | caps::WINDOW_CONTROL
            ),
            other => panic!("expected hello, got {}", other.describe()),
        }
        // Host grants windows but not window control.
        host_send_msg(
            &mut host_write,
            &AgentMessage::HelloAck {
                version: PROTOCOL_VERSION,
                caps: caps::HEARTBEAT | caps::WINDOWS,
                clipboard_max_bytes: 0,
            },
        );
        host_send_msg(&mut host_write, &AgentMessage::WindowFocusRequest { id: 7 });
        let err = agent.join().unwrap().unwrap_err();
        assert!(err.contains("not negotiated"), "{err}");
        let text = std::fs::read_to_string(&control).unwrap();
        assert_eq!(text.lines().count(), 1, "nothing recorded: {text:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn window_control_seam_write_failure_is_counted_not_fatal() {
        use std::os::unix::net::UnixStream;

        let dir = file_test_dir("window-control-write-failure");
        let (config, _feed, control) = window_control_config(&dir);
        let (host, guest) = UnixStream::pair().unwrap();
        let guest_reader = guest.try_clone().unwrap();
        let agent = std::thread::spawn(move || run_guest_agent(guest_reader, guest, &config));
        let mut host_read = host.try_clone().unwrap();
        let mut host_write = host;
        host_handshake(
            &mut host_read,
            &mut host_write,
            caps::HEARTBEAT | caps::WINDOWS | caps::WINDOW_CONTROL,
        );
        // Replace the seam with a symlink after startup: the
        // rewrite is refused, counted, and the session lives.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim").unwrap();
        std::fs::remove_file(&control).unwrap();
        std::os::unix::fs::symlink(&victim, &control).unwrap();
        host_send_msg(&mut host_write, &AgentMessage::WindowCloseRequest { id: 7 });
        host_send_msg(
            &mut host_write,
            &AgentMessage::Shutdown {
                reason: "test done".into(),
            },
        );
        let report = agent.join().unwrap().unwrap();
        assert_eq!(report.end_reason, EndReason::HostShutdown);
        assert_eq!(report.window_control_requests, 1);
        assert_eq!(report.window_control_refused, 0);
        assert_eq!(report.window_control_errors, 1);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_windows_feed_title_and_id_strictness() {
        for bad in [
            "1\tEvil\u{1b}[2Ktitle\n",
            "1\tEvil\u{202e}title\n",
            "1\tEvil\u{2028}forged\n",
            "1\t   \n",
            "+1\tTitle\n",
            "001\tTitle\n",
            "1\tTitle\u{2060}\n",
        ] {
            assert!(parse_windows_feed(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(
            parse_windows_feed("1\tReal Title\tfocused\n")
                .unwrap()
                .len(),
            1
        );
    }
}
