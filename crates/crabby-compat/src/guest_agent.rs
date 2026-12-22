//! Guest-agent wire protocol for the seamless VM (Leap 8).
//!
//! `docs/COMPATIBILITY.md` named "no guest-agent communication"
//! as an honest limit: clipboard/window enforcement was said to
//! live in the guest agent, but no protocol existed for the host
//! to validate what an agent claims. This module is that
//! protocol — framing, message set, and a host-side session
//! validator — as pure encode/decode over byte slices.
//!
//! Honest limits: this module is the contract only — the
//! host-side socket transport lives in `guest_transport.rs`,
//! the guest-side agent binary (`crabby-guest-agent`) in
//! `guest_agent_daemon.rs`; a native display-protocol
//! enumerator inside the guest and live channel verification
//! remain owed, and the host refuses anything outside the
//! contract.
//!
//! Wire format: `u32` little-endian payload length (kind byte
//! included), one kind byte, then the body. Strings are `u16`
//! little-endian length + UTF-8, control characters refused so a
//! hostile guest cannot smuggle terminal escapes into host logs
//! or window titles. Clipboard payloads are raw bytes bounded by
//! [`ClipboardPolicy`]; drag-and-drop carries file *names* only,
//! never host paths. File-content transfer (kinds 12-18) is a
//! separate negotiated capability: an offer names one base name,
//! its exact size, and its SHA-256; the receiver accepts (from
//! offset 0), resumes from a retained prefix offset (kind 18,
//! only under the separately negotiated `FILE_RESUME`
//! capability), or aborts before any content flows, chunks
//! arrive strictly in order from the accepted/resumed offset,
//! and the receiver confirms storage only after the size and
//! digest verify — contents are never printed by
//! [`AgentMessage::describe`]. Window control (kinds 19-20)
//! is the one host->guest window direction: under the
//! separately negotiated `WINDOW_CONTROL` capability the
//! host may ask the guest to focus or close a window the
//! guest previously announced open. A request is not an
//! assertion — the guest's next window announcements remain
//! the truth about focus and lifetime, and id 0 is refused
//! structurally on both sides.

use crate::vm::ClipboardPolicy;
use std::collections::{BTreeMap, BTreeSet};

pub const PROTOCOL_VERSION: u16 = 1;
/// Hard frame cap regardless of policy: kind byte + body.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024 + 4096;
/// Cap on messages materialized by [`decode_stream`], so a capture
/// of minimum-size frames cannot expand into millions of messages.
pub const MAX_STREAM_MESSAGES: usize = 65_536;
pub const MAX_WINDOWS: usize = 256;
pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_DRAG_FILES: usize = 64;
/// Hard protocol ceiling on one transferred file, regardless of
/// policy. A receiver's policy cap may be lower, never higher.
pub const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Ceiling on one file chunk's payload. Well under the frame
/// cap so a chunk frame never crowds out control messages.
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;
/// Hard ceiling on simultaneous transfers in one session
/// (both directions combined); policy may lower it.
pub const MAX_CONCURRENT_TRANSFERS: usize = 4;

/// Capability bits negotiated in the hello handshake. Unknown
/// bits from a newer agent are masked off, not fatal; the
/// session only ever enables the intersection.
pub mod caps {
    pub const WINDOWS: u32 = 1 << 0;
    pub const CLIPBOARD: u32 = 1 << 1;
    pub const DRAG_DROP: u32 = 1 << 2;
    pub const HEARTBEAT: u32 = 1 << 3;
    pub const FILE_TRANSFER: u32 = 1 << 4;
    /// Receiver may answer an offer with `FileResume` (kind 18)
    /// instead of `FileAccept`, continuing from a retained
    /// prefix. Negotiated separately so a peer that cannot seek
    /// its sender never has to.
    pub const FILE_RESUME: u32 = 1 << 5;
    /// Host may send `WindowFocusRequest` (kind 19) /
    /// `WindowCloseRequest` (kind 20) for windows the guest
    /// announced open. Negotiated separately from `WINDOWS`:
    /// announcing windows never by itself lets the host
    /// drive them.
    pub const WINDOW_CONTROL: u32 = 1 << 6;
    pub const KNOWN: u32 =
        WINDOWS | CLIPBOARD | DRAG_DROP | HEARTBEAT | FILE_TRANSFER | FILE_RESUME | WINDOW_CONTROL;
}

/// Receiver-side file-transfer policy, mirroring
/// [`ClipboardPolicy`]'s shape. Disabled by default: file
/// content crossing the boundary is opt-in per direction, and
/// an offer over `max_file_bytes` (or over the protocol hard
/// cap, whichever is lower) is refused before any chunk flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileTransferPolicy {
    pub enabled: bool,
    pub host_to_guest: bool,
    pub guest_to_host: bool,
    pub max_file_bytes: u64,
    pub max_concurrent: usize,
}

impl FileTransferPolicy {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            host_to_guest: false,
            guest_to_host: false,
            max_file_bytes: 0,
            max_concurrent: 0,
        }
    }

    /// Both directions at the protocol ceilings. Callers that
    /// configure a real inbox/outbox narrow this as needed.
    pub fn permissive() -> Self {
        Self {
            enabled: true,
            host_to_guest: true,
            guest_to_host: true,
            max_file_bytes: MAX_FILE_BYTES,
            max_concurrent: MAX_CONCURRENT_TRANSFERS,
        }
    }

    fn effective_max_file_bytes(&self) -> u64 {
        self.max_file_bytes.min(MAX_FILE_BYTES)
    }

    fn effective_max_concurrent(&self) -> usize {
        self.max_concurrent.min(MAX_CONCURRENT_TRANSFERS)
    }
}

impl Default for FileTransferPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardFormat {
    Text,
    Png,
    FileList,
}

impl ClipboardFormat {
    fn code(self) -> u8 {
        match self {
            Self::Text => 1,
            Self::Png => 2,
            Self::FileList => 3,
        }
    }
    fn from_code(code: u8) -> Result<Self, String> {
        match code {
            1 => Ok(Self::Text),
            2 => Ok(Self::Png),
            3 => Ok(Self::FileList),
            other => Err(format!("unknown clipboard format code {other}")),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Png => "png",
            Self::FileList => "file-list",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentMessage {
    /// Guest -> host, must be first. `caps` is a bitmask from
    /// [`caps`]; unknown bits are masked by the session.
    Hello {
        version: u16,
        agent_name: String,
        caps: u32,
    },
    /// Host -> guest reply: negotiated version + caps and the
    /// clipboard ceiling the guest must respect.
    HelloAck {
        version: u16,
        caps: u32,
        clipboard_max_bytes: u32,
    },
    WindowOpened {
        id: u32,
        title: String,
    },
    WindowFocused {
        id: u32,
    },
    WindowClosed {
        id: u32,
    },
    /// Guest -> host: no guest window holds focus any more
    /// (focus moved to a host window, the desktop, or nowhere)
    /// while the previously focused window stays open. Without
    /// this the host keeps the last focused window indefinitely.
    /// Idempotent: clearing when nothing is focused is accepted
    /// as a state assertion, not an error.
    WindowFocusCleared,
    /// Host -> guest: focus the named window, which the guest
    /// previously announced open. Only valid when
    /// `WINDOW_CONTROL` was negotiated; `id` 0 is refused
    /// structurally. The guest answers by announcing the
    /// resulting focus (or not, if it cannot comply) — there
    /// is no acknowledgement kind.
    WindowFocusRequest {
        id: u32,
    },
    /// Host -> guest: close the named window, which the guest
    /// previously announced open. Same negotiation and id
    /// rules as [`AgentMessage::WindowFocusRequest`]; the
    /// guest answers with `WindowClosed` if it complies.
    WindowCloseRequest {
        id: u32,
    },
    /// Clipboard contents crossing the boundary. `guest_to_host`
    /// picks the direction the policy is checked against.
    Clipboard {
        guest_to_host: bool,
        format: ClipboardFormat,
        data: Vec<u8>,
    },
    /// Drag-and-drop offer: base names only. A name containing a
    /// path separator is refused at encode and decode — the
    /// guest never learns or dictates host paths.
    DragDropOffer {
        guest_to_host: bool,
        names: Vec<String>,
    },
    Heartbeat {
        seq: u64,
    },
    Shutdown {
        reason: String,
    },
    Error {
        code: u16,
        message: String,
    },
    /// File-content transfer offer (sender -> receiver). One
    /// base name (same rule as drag-drop), the exact size, and
    /// the SHA-256 of the contents. No chunk may flow until
    /// the receiver answers [`AgentMessage::FileAccept`]; the
    /// receiver may instead answer [`AgentMessage::FileAbort`].
    /// Transfer ids are unique across both directions for the
    /// life of a transfer.
    FileOffer {
        transfer_id: u32,
        guest_to_host: bool,
        name: String,
        size: u64,
        sha256: [u8; 32],
    },
    /// Receiver -> sender: the offer is accepted, send chunks
    /// from offset 0.
    FileAccept {
        transfer_id: u32,
    },
    /// Receiver -> sender: the offer is accepted and the
    /// receiver already holds the first `offset` bytes as a
    /// retained partial (see `file_transfer.rs`); send chunks
    /// starting at `offset`. Only valid when `FILE_RESUME` was
    /// negotiated, in place of [`AgentMessage::FileAccept`]
    /// (never after it), with `1 <= offset <= size` — offset 0
    /// is `FileAccept`'s job, and `offset == size` means the
    /// sender answers with `FileComplete` and no chunks. The
    /// retained prefix is still covered by the offer's digest
    /// check at complete time; resume never skips verification.
    FileResume {
        transfer_id: u32,
        offset: u64,
    },
    /// Sender -> receiver: the next bytes, strictly in order.
    /// `offset` must equal the bytes already received (the
    /// resume offset plus chunks since); there is no seeking
    /// or retransmission beyond the one resume point.
    FileChunk {
        transfer_id: u32,
        offset: u64,
        data: Vec<u8>,
    },
    /// Sender -> receiver: all `size` bytes have been sent.
    /// Not a success claim — the receiver verifies size and
    /// digest, then answers [`AgentMessage::FileStored`] or
    /// [`AgentMessage::FileAbort`].
    FileComplete {
        transfer_id: u32,
    },
    /// Either side: the transfer is dead. From the receiver
    /// after [`AgentMessage::FileComplete`] it means the file
    /// was rejected (digest, overwrite, or storage failure)
    /// and nothing was stored under the offered name.
    FileAbort {
        transfer_id: u32,
        reason: String,
    },
    /// Receiver -> sender: the file verified and is stored
    /// under the offered base name in the receiver's inbox.
    FileStored {
        transfer_id: u32,
    },
}

impl AgentMessage {
    fn kind(&self) -> u8 {
        match self {
            Self::Hello { .. } => 1,
            Self::HelloAck { .. } => 2,
            Self::WindowOpened { .. } => 3,
            Self::WindowFocused { .. } => 4,
            Self::WindowClosed { .. } => 5,
            Self::Clipboard { .. } => 6,
            Self::DragDropOffer { .. } => 7,
            Self::Heartbeat { .. } => 8,
            Self::Shutdown { .. } => 9,
            Self::Error { .. } => 10,
            Self::WindowFocusCleared => 11,
            Self::FileOffer { .. } => 12,
            Self::FileAccept { .. } => 13,
            Self::FileChunk { .. } => 14,
            Self::FileComplete { .. } => 15,
            Self::FileAbort { .. } => 16,
            Self::FileStored { .. } => 17,
            Self::FileResume { .. } => 18,
            Self::WindowFocusRequest { .. } => 19,
            Self::WindowCloseRequest { .. } => 20,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Hello {
                version,
                agent_name,
                caps,
            } => format!("hello v{version} agent={agent_name:?} caps=0x{caps:08x}"),
            Self::HelloAck {
                version,
                caps,
                clipboard_max_bytes,
            } => format!(
                "hello-ack v{version} caps=0x{caps:08x} clipboard-max={clipboard_max_bytes}"
            ),
            Self::WindowOpened { id, title } => format!("window-opened id={id} title={title:?}"),
            Self::WindowFocused { id } => format!("window-focused id={id}"),
            Self::WindowClosed { id } => format!("window-closed id={id}"),
            Self::WindowFocusCleared => "window-focus-cleared".into(),
            Self::Clipboard {
                guest_to_host,
                format,
                data,
            } => format!(
                "clipboard {} {} {} bytes",
                if *guest_to_host {
                    "guest->host"
                } else {
                    "host->guest"
                },
                format.label(),
                data.len()
            ),
            Self::DragDropOffer {
                guest_to_host,
                names,
            } => format!(
                "drag-drop {} {} file(s)",
                if *guest_to_host {
                    "guest->host"
                } else {
                    "host->guest"
                },
                names.len()
            ),
            Self::Heartbeat { seq } => format!("heartbeat seq={seq}"),
            Self::Shutdown { reason } => format!("shutdown reason={reason:?}"),
            Self::Error { code, message } => format!("error code={code} message={message:?}"),
            Self::FileOffer {
                transfer_id,
                guest_to_host,
                name,
                size,
                sha256,
            } => format!(
                "file-offer {} id={transfer_id} name={name:?} size={size} sha256={:02x}{:02x}{:02x}{:02x}...",
                if *guest_to_host {
                    "guest->host"
                } else {
                    "host->guest"
                },
                sha256[0],
                sha256[1],
                sha256[2],
                sha256[3]
            ),
            Self::FileAccept { transfer_id } => format!("file-accept id={transfer_id}"),
            Self::FileResume {
                transfer_id,
                offset,
            } => format!("file-resume id={transfer_id} offset={offset}"),
            // Chunk contents are never described, only counted.
            Self::FileChunk {
                transfer_id,
                offset,
                data,
            } => format!(
                "file-chunk id={transfer_id} offset={offset} {} bytes",
                data.len()
            ),
            Self::FileComplete { transfer_id } => format!("file-complete id={transfer_id}"),
            Self::FileAbort {
                transfer_id,
                reason,
            } => format!("file-abort id={transfer_id} reason={reason:?}"),
            Self::FileStored { transfer_id } => format!("file-stored id={transfer_id}"),
            Self::WindowFocusRequest { id } => format!("window-focus-request id={id}"),
            Self::WindowCloseRequest { id } => format!("window-close-request id={id}"),
        }
    }
}

fn check_text(field: &str, value: &str, max_bytes: usize) -> Result<(), String> {
    if value.len() > max_bytes {
        return Err(format!(
            "{field} is {} bytes, over the {max_bytes}-byte cap",
            value.len()
        ));
    }
    // Control chars smuggle terminal escapes; bidi/format chars
    // (U+202A..202E, U+2066..2069, marks, BOM) spoof titles
    // visually without being control characters.
    if value
        .chars()
        .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
    {
        return Err(format!(
            "{field} contains control or bidi/format characters"
        ));
    }
    Ok(())
}

/// Validate a whole drag-drop name list against the
/// protocol rule: at most [`MAX_DRAG_FILES`] base names,
/// each passing [`check_drag_name`]. Empty is valid here
/// (the seam's "no current offer"); an offer message is
/// only ever sent with a non-empty list.
/// Validate a drag-drop name list's count cap and per-name
/// rules. An empty list is valid here (the seam file's "no
/// current offer" sentinel); the wire codec separately
/// refuses an empty `DragDropOffer` frame.
pub fn validate_drag_names(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_DRAG_FILES {
        return Err(format!(
            "drag-drop offer has {} files, over the {MAX_DRAG_FILES} cap",
            names.len()
        ));
    }
    for name in names {
        check_drag_name(name)?;
    }
    // Duplicates (including case variants, which collide on
    // case-insensitive filesystems the names may land on) would
    // materialize as one file overwriting another.
    for (i, name) in names.iter().enumerate() {
        if names[..i]
            .iter()
            .any(|other| other.to_lowercase() == name.to_lowercase())
        {
            return Err(format!("drag-drop offer repeats file name {name:?}"));
        }
    }
    Ok(())
}

pub(crate) fn check_drag_name(name: &str) -> Result<(), String> {
    check_text("drag-drop file name", name, MAX_NAME_BYTES)?;
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("drag-drop file name {name:?} is not a base name"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(format!(
            "drag-drop file name {name:?} contains a path separator; names only, never paths"
        ));
    }
    // Windows-hostile forms a host consumer would otherwise have
    // to sanitize at materialization time: NTFS alternate data
    // streams (`a.txt:evil`), reserved device names, and
    // trailing dot/space (silently stripped by Win32).
    if name.contains(':') {
        return Err(format!(
            "drag-drop file name {name:?} contains ':' (alternate data stream form)"
        ));
    }
    // The rest of the Win32-invalid set: a name carrying
    // `<>"|?*` cannot materialize on a Windows consumer and
    // `?`/`*` are glob metacharacters for a shell consumer.
    if name.contains(['<', '>', '"', '|', '?', '*']) {
        return Err(format!(
            "drag-drop file name {name:?} contains a Windows-invalid character"
        ));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(format!(
            "drag-drop file name {name:?} ends with a dot or space"
        ));
    }
    // Win32 strips trailing spaces/dots from each component, so
    // `con .txt` is CON; COM0/LPT0 are reserved on modern Win32.
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    // Superscript digits are device digits too on modern
    // Win32: COM\u{b9} and LPT\u{b2} name the same devices.
    let stem: String = stem
        .chars()
        .map(|c| match c {
            '\u{b9}' => '1',
            '\u{b2}' => '2',
            '\u{b3}' => '3',
            other => other,
        })
        .collect();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || (stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        return Err(format!(
            "drag-drop file name {name:?} is a reserved device name"
        ));
    }
    Ok(())
}

/// Decoded-size ceiling for a clipboard PNG: the compressed
/// payload is frame-capped, but a tiny IHDR can claim
/// 16384x16384 RGBA (1 GiB decoded). A screenshot clipboard
/// never needs a quarter-gigabyte raster; anything larger is
/// refused before a decoder allocates for it.
pub const MAX_PNG_DECODED_BYTES: u64 = 256 * 1024 * 1024;

/// PNG CRC-32 (IEEE, reflected), table-free: payloads are
/// frame-capped at ~1 MiB, so the bitwise loop is bounded.
fn png_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32).wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Row segments `(row_len_including_filter_byte, row_count,
/// pixels_per_row)` the IDAT stream must decode to for this
/// IHDR: one segment
/// for a non-interlaced image, one per non-empty Adam7 pass
/// for an interlaced one (pass rows are narrower and carry
/// their own filter bytes, so the interlaced decoded size is
/// not the non-interlaced one).
fn png_row_segments(
    width: u32,
    height: u32,
    channels: u64,
    bit_depth: u8,
    interlace: u8,
) -> Vec<(u64, u64, u64)> {
    let row_len =
        |pixels: u32| (u64::from(pixels) * channels * u64::from(bit_depth)).div_ceil(8) + 1;
    if interlace == 0 {
        return vec![(row_len(width), u64::from(height), u64::from(width))];
    }
    // Adam7 passes: (x_start, y_start, x_step, y_step).
    const PASSES: [(u32, u32, u32, u32); 7] = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ];
    let mut segments = Vec::new();
    for (x_start, y_start, x_step, y_step) in PASSES {
        let pass_width = if width > x_start {
            (width - x_start).div_ceil(x_step)
        } else {
            0
        };
        let pass_height = if height > y_start {
            (height - y_start).div_ceil(y_step)
        } else {
            0
        };
        if pass_width > 0 && pass_height > 0 {
            segments.push((
                row_len(pass_width),
                u64::from(pass_height),
                u64::from(pass_width),
            ));
        }
    }
    segments
}

/// PNG keyword (tEXt/zTXt/iTXt/iCCP/sPLT name): 1..=79
/// printable Latin-1 bytes, no leading/trailing space, no
/// consecutive spaces.
fn png_keyword_ok(keyword: &[u8]) -> bool {
    !keyword.is_empty()
        && keyword.len() <= 79
        && keyword.first() != Some(&b' ')
        && keyword.last() != Some(&b' ')
        && keyword.iter().all(|&b| (32..=126).contains(&b) || b >= 161)
        && !keyword.windows(2).any(|w| w == b"  ")
}

/// Split a `keyword\0rest` chunk body, validating the keyword.
fn png_keyword_split<'a>(kind: &[u8], body: &'a [u8]) -> Result<&'a [u8], String> {
    let nul = body.iter().position(|&b| b == 0).ok_or_else(|| {
        format!(
            "clipboard PNG {} chunk has no keyword separator",
            String::from_utf8_lossy(kind)
        )
    })?;
    if !png_keyword_ok(&body[..nul]) {
        return Err(format!(
            "clipboard PNG {} chunk keyword is not a legal PNG keyword",
            String::from_utf8_lossy(kind)
        ));
    }
    Ok(&body[nul + 1..])
}

/// Validate one known ancillary chunk's body, length, and
/// value rules. Ordering/singleton rules live in the chunk
/// walk; unknown ancillary chunks are ignored by the caller
/// (PNG requires that), unknown critical chunks refuse.
#[allow(clippy::too_many_arguments)]
fn check_png_ancillary(
    kind: &[u8],
    body: &[u8],
    colour_type: u8,
    bit_depth: u8,
    palette_entries: Option<usize>,
) -> Result<(), String> {
    let name = String::from_utf8_lossy(kind);
    let bad = |what: &str| Err(format!("clipboard PNG {name} chunk {what}"));
    let max_sample: u32 = if bit_depth >= 16 {
        0xffff
    } else {
        (1u32 << bit_depth) - 1
    };
    let u16_at = |i: usize| u32::from(u16::from_be_bytes([body[i], body[i + 1]]));
    match kind {
        b"gAMA" => {
            if body.len() != 4 {
                return bad("length is not 4");
            }
        }
        b"cHRM" => {
            if body.len() != 32 {
                return bad("length is not 32");
            }
        }
        b"cICP" => {
            // PNG 3rd edition: primaries, transfer, matrix
            // (must be 0 for RGB), video-full-range flag.
            if body.len() != 4 || body[2] != 0 || body[3] > 1 {
                return bad("is not a legal cICP chunk");
            }
        }
        b"cLLI" => {
            if body.len() != 8 {
                return bad("length is not 8");
            }
        }
        b"mDCv" => {
            if body.len() != 24 {
                return bad("length is not 24");
            }
        }
        b"sRGB" => {
            if body.len() != 1 || body[0] > 3 {
                return bad("rendering intent is not 0..=3");
            }
        }
        b"sBIT" => {
            let want = match colour_type {
                0 => 1,
                2 | 3 => 3,
                4 => 2,
                _ => 4,
            };
            // Indexed sBIT describes the palette samples (8-bit).
            let cap = if colour_type == 3 { 8 } else { bit_depth };
            if body.len() != want || body.iter().any(|&v| v == 0 || v > cap) {
                return bad("significant bits are out of range");
            }
        }
        b"iCCP" => {
            let rest = png_keyword_split(kind, body)?;
            if rest.len() < 2 || rest[0] != 0 {
                return bad("compression method is not 0 or profile is empty");
            }
            // The profile is a zlib stream: validate it (bounded
            // inflate, Adler-32, ICC-header minimum) rather than
            // announcing a colour profile no decoder can open.
            crate::png_inflate::validate_zlib_ancillary(
                &rest[1..],
                16 * 1024 * 1024,
                crate::png_inflate::AncillaryKind::IccProfile,
                "iCCP",
            )?;
        }
        b"bKGD" => match colour_type {
            3 => {
                if body.len() != 1
                    || palette_entries.is_none_or(|entries| usize::from(body[0]) >= entries)
                {
                    return bad("background index has no PLTE entry");
                }
            }
            0 | 4 => {
                if body.len() != 2 || u16_at(0) > max_sample {
                    return bad("background gray is out of range");
                }
            }
            _ => {
                if body.len() != 6 || (0..3).any(|i| u16_at(i * 2) > max_sample) {
                    return bad("background colour is out of range");
                }
            }
        },
        b"hIST" => {
            if palette_entries.is_none_or(|entries| body.len() != entries * 2) {
                return bad("length is not twice the palette size");
            }
        }
        b"tRNS" => match colour_type {
            3 => {
                if palette_entries.is_none_or(|entries| body.len() > entries) {
                    return bad("alpha list is longer than the palette");
                }
            }
            0 => {
                if body.len() != 2 || u16_at(0) > max_sample {
                    return bad("transparent gray is out of range");
                }
            }
            2 => {
                if body.len() != 6 || (0..3).any(|i| u16_at(i * 2) > max_sample) {
                    return bad("transparent colour is out of range");
                }
            }
            _ => return bad("is forbidden with an alpha channel"),
        },
        b"pHYs" => {
            if body.len() != 9 || body[8] > 1 {
                return bad("length or unit specifier is illegal");
            }
        }
        b"sPLT" => {
            let rest = png_keyword_split(kind, body)?;
            if rest.is_empty() || !matches!(rest[0], 8 | 16) {
                return bad("sample depth is not 8 or 16");
            }
            let entry = if rest[0] == 8 { 6 } else { 10 };
            if rest.len() < 1 + entry || (rest.len() - 1) % entry != 0 {
                return bad("palette entries are truncated or empty");
            }
        }
        b"tIME" => {
            if body.len() != 7
                || !(1..=12).contains(&body[2])
                || !(1..=31).contains(&body[3])
                || body[4] > 23
                || body[5] > 59
                || body[6] > 60
            {
                return bad("timestamp fields are out of range");
            }
        }
        b"tEXt" => {
            let text = png_keyword_split(kind, body)?;
            if text
                .iter()
                .any(|&b| !(32..=126).contains(&b) && b < 161 && b != b'\n')
            {
                return bad("text is not printable Latin-1");
            }
        }
        b"zTXt" => {
            let rest = png_keyword_split(kind, body)?;
            if rest.len() < 2 || rest[0] != 0 {
                return bad("compression method is not 0 or text is empty");
            }
            crate::png_inflate::validate_zlib_ancillary(
                &rest[1..],
                4 * 1024 * 1024,
                crate::png_inflate::AncillaryKind::Latin1Text,
                "zTXt",
            )?;
        }
        b"iTXt" => {
            let rest = png_keyword_split(kind, body)?;
            if rest.len() < 2 || rest[0] > 1 || rest[1] != 0 {
                return bad("compression flag/method is illegal");
            }
            // Language tag and translated keyword are each
            // NUL-terminated; the text itself is UTF-8.
            let mut parts = rest[2..].splitn(3, |&b| b == 0);
            let (Some(language), Some(translated), Some(text)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return bad("is missing its language/translated-keyword fields");
            };
            if !language.iter().all(|&b| (32..=126).contains(&b))
                || std::str::from_utf8(translated).is_err()
            {
                return bad("language or translated keyword is not valid");
            }
            if rest[0] == 1 {
                crate::png_inflate::validate_zlib_ancillary(
                    text,
                    4 * 1024 * 1024,
                    crate::png_inflate::AncillaryKind::Utf8Text,
                    "iTXt",
                )?;
            } else if std::str::from_utf8(text).is_err() {
                return bad("text is not valid UTF-8");
            }
        }
        b"sTER" => {
            if body.len() != 1 || body[0] > 1 {
                return bad("mode is not 0 or 1");
            }
        }
        b"oFFs" => {
            if body.len() != 9 || body[8] > 2 {
                return bad("length or unit specifier is illegal");
            }
        }
        _ => {}
    }
    Ok(())
}

/// PNG validation: signature, a well-formed IHDR (legal
/// bit-depth/colour-type pair, compression/filter/interlace
/// bytes, bounded dimensions and decoded size), then a chunk
/// walk requiring consecutive IDAT chunks, a terminal IEND
/// exactly at the end, chunk lengths inside the payload,
/// ASCII-letter chunk types, and a correct CRC per chunk —
/// and finally bounded inflate validation of the concatenated
/// IDAT payload (see `crate::png_inflate`): the zlib stream
/// must decode to exactly the raster size the IHDR declares,
/// with legal filter bytes and a matching Adler-32. A
/// header-only, truncated, corrupt-IDAT, or
/// oversize-expanding PNG is refused here rather than
/// announced as a validated clipboard image that no decoder
/// can open. Indexed rows are unfiltered and every sample
/// must name a PLTE entry; ancillary chunks are validated
/// for the PNG chunk rules (unknown critical chunks refuse,
/// singleton/order/length/value rules for the known
/// ancillary set, keyword structure for text/profile
/// chunks). A rendering decoder must still decode
/// defensively.
fn check_png_payload(data: &[u8]) -> Result<(), String> {
    const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
    if !data.starts_with(PNG_SIGNATURE) {
        return Err("clipboard PNG payload lacks the PNG signature".into());
    }
    if data.len() < 33 || &data[8..12] != 13u32.to_be_bytes() || &data[12..16] != b"IHDR" {
        return Err("clipboard PNG payload lacks a well-formed IHDR chunk".into());
    }
    let width = u32::from_be_bytes(data[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(data[20..24].try_into().unwrap());
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err(format!(
            "clipboard PNG dimensions {width}x{height} are out of bounds"
        ));
    }
    let (bit_depth, colour_type, compression, filter, interlace) =
        (data[24], data[25], data[26], data[27], data[28]);
    let channels: u64 = match colour_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        other => {
            return Err(format!(
                "clipboard PNG colour type {other} is not a PNG colour type"
            ))
        }
    };
    let depth_ok = match colour_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => matches!(bit_depth, 8 | 16),
    };
    if !depth_ok || compression != 0 || filter != 0 || interlace > 1 {
        return Err(format!(
            "clipboard PNG IHDR fields (depth {bit_depth}, colour {colour_type}, \
             compression {compression}, filter {filter}, interlace {interlace}) \
             are not a legal PNG header"
        ));
    }
    let segments = png_row_segments(width, height, channels, bit_depth, interlace);
    let decoded: u64 = segments
        .iter()
        .map(|(row_len, rows, _)| row_len * rows)
        .sum();
    if decoded > MAX_PNG_DECODED_BYTES {
        return Err(format!(
            "clipboard PNG {width}x{height} decodes past the \
             {MAX_PNG_DECODED_BYTES}-byte ceiling"
        ));
    }
    // Chunk walk from the IHDR onward. IDAT bodies are
    // concatenated for inflate validation at IEND; the payload
    // is frame-capped by every caller, so the copy is bounded
    // by the payload already in memory.
    let mut pos = 8usize;
    let mut seen_idat = false;
    let mut idat_ended = false;
    let mut idat: Vec<u8> = Vec::new();
    let mut seen_plte = false;
    let mut palette_entries: Option<usize> = None;
    // Singleton ancillary chunks already seen, and whether a
    // chunk that must follow PLTE (bKGD/hIST/tRNS) has been
    // seen — PLTE after one of those is out of order even
    // when the PLTE is only a suggested palette.
    let mut seen_singletons: Vec<[u8; 4]> = Vec::new();
    let mut seen_splt_names: Vec<Vec<u8>> = Vec::new();
    let mut seen_after_plte_chunk = false;
    let mut first = true;
    loop {
        if data.len() - pos < 12 {
            return Err("clipboard PNG payload is truncated mid-chunk".into());
        }
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        if len > 0x7fff_ffff {
            return Err("clipboard PNG chunk length exceeds the PNG maximum".into());
        }
        let kind = &data[pos + 4..pos + 8];
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return Err("clipboard PNG chunk type is not ASCII letters".into());
        }
        // The third letter is the reserved bit: it must be
        // uppercase in every conforming PNG.
        if kind[2].is_ascii_lowercase() {
            return Err("clipboard PNG chunk type sets the reserved bit".into());
        }
        let end = pos
            .checked_add(12)
            .and_then(|p| p.checked_add(len))
            .filter(|end| *end <= data.len())
            .ok_or("clipboard PNG chunk length runs past the payload")?;
        let stored_crc = u32::from_be_bytes(data[end - 4..end].try_into().unwrap());
        if png_crc32(&data[pos + 4..end - 4]) != stored_crc {
            return Err(format!(
                "clipboard PNG {} chunk CRC does not match",
                String::from_utf8_lossy(kind)
            ));
        }
        if first && kind != b"IHDR" {
            return Err("clipboard PNG first chunk is not IHDR".into());
        }
        let was_first = first;
        first = false;
        let body = &data[pos + 8..end - 4];
        match kind {
            b"IHDR" if !was_first => {
                return Err("clipboard PNG has a second IHDR chunk".into());
            }
            b"IHDR" => {}
            b"PLTE" => {
                if seen_plte {
                    return Err("clipboard PNG has a second PLTE chunk".into());
                }
                if seen_idat {
                    return Err("clipboard PNG PLTE chunk follows IDAT".into());
                }
                if seen_after_plte_chunk {
                    return Err(
                        "clipboard PNG PLTE chunk follows a chunk that must follow PLTE".into(),
                    );
                }
                if matches!(colour_type, 0 | 4) {
                    return Err("clipboard PNG grayscale image must not carry a PLTE chunk".into());
                }
                if len == 0 || len % 3 != 0 || len > 768 {
                    return Err("clipboard PNG PLTE chunk length is not a palette".into());
                }
                // An indexed image's palette must cover every
                // value its bit depth can name at most; a
                // palette larger than 2^bit_depth entries is
                // not a legal PNG palette for the depth.
                if colour_type == 3 && len / 3 > 1usize << bit_depth {
                    return Err(
                        "clipboard PNG PLTE chunk has more entries than its bit depth allows"
                            .into(),
                    );
                }
                seen_plte = true;
                palette_entries = Some(len / 3);
            }
            b"IDAT" => {
                if idat_ended {
                    return Err("clipboard PNG IDAT chunks are not consecutive".into());
                }
                if colour_type == 3 && !seen_plte {
                    return Err("clipboard PNG indexed-colour image has no PLTE chunk".into());
                }
                seen_idat = true;
                idat.extend_from_slice(body);
            }
            b"IEND" => {
                if len != 0 {
                    return Err("clipboard PNG IEND chunk is not empty".into());
                }
                if end != data.len() {
                    return Err("clipboard PNG has trailing bytes after IEND".into());
                }
                if !seen_idat {
                    return Err("clipboard PNG has no IDAT chunk".into());
                }
                let palette = (colour_type == 3).then(|| crate::png_inflate::PaletteCheck {
                    entries: palette_entries.unwrap_or(0) as u64,
                    bit_depth,
                });
                return crate::png_inflate::validate_png_idat(&idat, &segments, palette);
            }
            _ => {
                // Unknown critical chunk: PNG requires a
                // decoder to refuse, never to ignore it.
                if kind[0].is_ascii_uppercase() {
                    return Err(format!(
                        "clipboard PNG carries unknown critical chunk {}",
                        String::from_utf8_lossy(kind)
                    ));
                }
                if seen_idat {
                    idat_ended = true;
                }
                // Known ancillary chunks: singleton, ordering,
                // and body rules. Unknown ancillary chunks are
                // ignored, as PNG requires.
                const SINGLETONS: [&[u8; 4]; 16] = [
                    b"bKGD", b"cHRM", b"cICP", b"cLLI", b"eXIf", b"gAMA", b"hIST", b"iCCP",
                    b"mDCv", b"oFFs", b"pHYs", b"sBIT", b"sRGB", b"sTER", b"tIME", b"tRNS",
                ];
                // Colour-space chunks precede PLTE and IDAT.
                const BEFORE_PLTE: [&[u8; 4]; 8] = [
                    b"cHRM", b"cICP", b"cLLI", b"gAMA", b"iCCP", b"mDCv", b"sBIT", b"sRGB",
                ];
                // These follow PLTE (when present; hIST and
                // indexed bKGD/tRNS require it) and precede IDAT.
                const AFTER_PLTE: [&[u8; 4]; 3] = [b"bKGD", b"hIST", b"tRNS"];
                // These precede IDAT but may sit either side
                // of PLTE.
                const BEFORE_IDAT: [&[u8; 4]; 4] = [b"eXIf", b"oFFs", b"pHYs", b"sTER"];
                let known = SINGLETONS.iter().any(|k| kind == *k)
                    || matches!(kind, b"sPLT" | b"tEXt" | b"zTXt" | b"iTXt");
                if known {
                    let kind4: [u8; 4] = kind.try_into().unwrap();
                    if SINGLETONS.iter().any(|k| kind == *k) {
                        if seen_singletons.contains(&kind4) {
                            return Err(format!(
                                "clipboard PNG has a second {} chunk",
                                String::from_utf8_lossy(kind)
                            ));
                        }
                        seen_singletons.push(kind4);
                    }
                    if BEFORE_PLTE.iter().any(|k| kind == *k) && (seen_plte || seen_idat) {
                        return Err(format!(
                            "clipboard PNG {} chunk follows PLTE or IDAT",
                            String::from_utf8_lossy(kind)
                        ));
                    }
                    if AFTER_PLTE.iter().any(|k| kind == *k) {
                        if seen_idat {
                            return Err(format!(
                                "clipboard PNG {} chunk follows IDAT",
                                String::from_utf8_lossy(kind)
                            ));
                        }
                        if (kind == b"hIST" || colour_type == 3) && !seen_plte {
                            return Err(format!(
                                "clipboard PNG {} chunk precedes PLTE",
                                String::from_utf8_lossy(kind)
                            ));
                        }
                        seen_after_plte_chunk = true;
                    }
                    if (BEFORE_IDAT.iter().any(|k| kind == *k) || kind == b"sPLT") && seen_idat {
                        return Err(format!(
                            "clipboard PNG {} chunk follows IDAT",
                            String::from_utf8_lossy(kind)
                        ));
                    }
                    if kind == b"sPLT" {
                        // Multiple sPLT chunks are legal, but
                        // each palette name must be unique.
                        let name = body.split(|&b| b == 0).next().unwrap_or(body);
                        if seen_splt_names.iter().any(|n| n == name) {
                            return Err(
                                "clipboard PNG has two sPLT chunks with one palette name".into()
                            );
                        }
                        seen_splt_names.push(name.to_vec());
                    }
                    check_png_ancillary(kind, body, colour_type, bit_depth, palette_entries)?;
                }
            }
        }
        pos = end;
    }
}

/// Valid PNG fixture (IHDR + IDAT + IEND, correct CRCs) for
/// tests across the crate: the IDAT is a real zlib stream of
/// stored blocks decoding to an all-zero RGBA8 raster of the
/// declared size. Dimensions whose raster would be huge keep
/// a placeholder IDAT instead — those fixtures exist to be
/// refused on the decoded-size ceiling before inflate runs,
/// and materialising their raster would defeat the point.
#[cfg(test)]
pub(crate) fn test_png(width: u32, height: u32) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend_from_slice(&png_crc32(&crc_input).to_be_bytes());
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    let decoded = (u64::from(width) * 4 + 1).checked_mul(u64::from(height));
    match decoded {
        Some(decoded) if width > 0 && height > 0 && decoded <= 1024 * 1024 => {
            let raw = vec![0u8; decoded as usize];
            let mut idat = vec![0x78, 0x01];
            let mut blocks = raw.chunks(65535).peekable();
            while let Some(block) = blocks.next() {
                idat.push(u8::from(blocks.peek().is_none()));
                idat.extend_from_slice(&(block.len() as u16).to_le_bytes());
                idat.extend_from_slice(&(!(block.len() as u16)).to_le_bytes());
                idat.extend_from_slice(block);
            }
            // Adler-32 of `decoded` zero bytes: a stays 1, so
            // b accumulates 1 per byte.
            let adler = (((decoded % 65521) as u32) << 16) | 1;
            idat.extend_from_slice(&adler.to_be_bytes());
            chunk(&mut out, b"IDAT", &idat);
        }
        _ => chunk(&mut out, b"IDAT", b"placeholder"),
    }
    chunk(&mut out, b"IEND", &[]);
    out
}

/// Clipboard payloads are validated by format at the session
/// boundary, not passed through as opaque bytes: text must be
/// UTF-8 without terminal escapes, a file list is one base name
/// per line (same rule and count cap as drag-drop), and PNG must
/// be a complete image whose IDAT inflates to exactly its
/// declared raster (see `check_png_payload`). Anything else is refused before a
/// consumer sees it. Clipboard text is user content, so bidi/
/// format characters are deliberately allowed there (legitimate
/// RTL text uses them; refusing would corrupt pastes) — unlike
/// titles/names, which are chrome and refuse them. A consumer
/// rendering clipboard text must treat it as untrusted plain
/// text, never as markup or a terminal stream.
pub(crate) fn check_clipboard_payload(format: ClipboardFormat, data: &[u8]) -> Result<(), String> {
    match format {
        ClipboardFormat::Text => {
            let text = std::str::from_utf8(data)
                .map_err(|_| "clipboard text is not valid UTF-8".to_string())?;
            if text
                .chars()
                .any(|c| (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || c == '\u{feff}')
            {
                return Err("clipboard text contains control characters".into());
            }
            Ok(())
        }
        ClipboardFormat::FileList => {
            let text = std::str::from_utf8(data)
                .map_err(|_| "clipboard file list is not valid UTF-8".to_string())?;
            if text.is_empty() {
                return Err("clipboard file list is empty".into());
            }
            // Same count cap as a drag-drop offer: without it a
            // 1 MiB frame of "a\n" lines materializes ~500k names
            // in any consumer that splits the list.
            let names: Vec<String> = text.lines().map(str::to_string).collect();
            if names.len() > MAX_DRAG_FILES {
                return Err(format!(
                    "clipboard file list has over {MAX_DRAG_FILES} files"
                ));
            }
            // Same per-name and duplicate rules as a drag-drop
            // offer (validate_drag_names covers both).
            validate_drag_names(&names)
        }
        ClipboardFormat::Png => check_png_payload(data),
    }
}

/// Structural window-id rule shared by encode and decode:
/// id 0 is not a real window (the windows feed refuses it
/// too), so any message naming it — opened, focused, closed,
/// or a control request — is malformed, not merely unknown.
/// Without this a guest could announce window 0 open and a
/// host control request for it would still be refused,
/// leaving a window the host can see but never drive.
fn check_window_id(id: u32) -> Result<(), String> {
    if id == 0 {
        return Err("window message names window id 0".into());
    }
    Ok(())
}

/// Structural chunk rule shared by encode and decode: a chunk
/// carries 1..=[`MAX_CHUNK_BYTES`] bytes and ends within the
/// protocol file-size cap. (A zero-length file is offered with
/// size 0 and completes with no chunks at all.)
fn check_chunk(offset: u64, len: usize) -> Result<(), String> {
    if len == 0 {
        return Err("file chunk carries no bytes".into());
    }
    if len > MAX_CHUNK_BYTES {
        return Err(format!(
            "file chunk is {len} bytes, over the {MAX_CHUNK_BYTES}-byte cap"
        ));
    }
    match offset.checked_add(len as u64) {
        Some(end) if end <= MAX_FILE_BYTES => Ok(()),
        _ => Err(format!(
            "file chunk at offset {offset} ends past the {MAX_FILE_BYTES}-byte protocol cap"
        )),
    }
}

/// Structural resume rule shared by encode and decode: the
/// offset is `1..=`[`MAX_FILE_BYTES`]. Offset 0 is refused
/// (that is `FileAccept`'s job, so a resume frame always
/// asserts a real retained prefix), and the session validators
/// additionally require `offset <=` the offered size.
/// Transfer id 0 is the allocator's skipped sentinel (ids
/// start at 1 and wrap past 0), so a frame naming it is
/// malformed, exactly like window id 0.
fn check_transfer_id(id: u32) -> Result<(), String> {
    if id == 0 {
        return Err("file message names transfer id 0".into());
    }
    Ok(())
}

/// Offer digest sanity: an all-zero SHA-256 is no file's
/// digest, and an empty file's digest is known exactly. Both
/// are forged offers that can only fail at store time.
fn check_offer_hash(size: u64, sha256: &[u8; 32]) -> Result<(), String> {
    const EMPTY_SHA256: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    if sha256.iter().all(|&c| c == 0) {
        return Err("file offer sha256 is all zero".into());
    }
    if size == 0 && *sha256 != EMPTY_SHA256 {
        return Err("empty file offer sha256 is not the empty digest".into());
    }
    Ok(())
}

fn check_resume_offset(offset: u64) -> Result<(), String> {
    if offset == 0 || offset > MAX_FILE_BYTES {
        return Err(format!(
            "file resume offset {offset} outside the 1..={MAX_FILE_BYTES} rule"
        ));
    }
    Ok(())
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

/// Encode one message as a length-prefixed frame. Validation is
/// the same the decoder applies, so a locally built message that
/// would be refused on receipt fails here instead.
pub fn encode_message(msg: &AgentMessage) -> Result<Vec<u8>, String> {
    let mut body = vec![msg.kind()];
    match msg {
        AgentMessage::Hello {
            version,
            agent_name,
            caps,
        } => {
            check_text("agent name", agent_name, MAX_NAME_BYTES)?;
            if agent_name.is_empty() {
                return Err("agent name is empty".into());
            }
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&caps.to_le_bytes());
            put_str(&mut body, agent_name);
        }
        AgentMessage::HelloAck {
            version,
            caps,
            clipboard_max_bytes,
        } => {
            if *clipboard_max_bytes as usize > MAX_FRAME_BYTES {
                return Err(format!(
                    "hello-ack clipboard ceiling {clipboard_max_bytes} exceeds the {MAX_FRAME_BYTES}-byte frame cap"
                ));
            }
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&caps.to_le_bytes());
            body.extend_from_slice(&clipboard_max_bytes.to_le_bytes());
        }
        AgentMessage::WindowOpened { id, title } => {
            check_window_id(*id)?;
            check_text("window title", title, MAX_TITLE_BYTES)?;
            body.extend_from_slice(&id.to_le_bytes());
            put_str(&mut body, title);
        }
        AgentMessage::WindowFocused { id } | AgentMessage::WindowClosed { id } => {
            check_window_id(*id)?;
            body.extend_from_slice(&id.to_le_bytes());
        }
        AgentMessage::WindowFocusCleared => {}
        AgentMessage::WindowFocusRequest { id } | AgentMessage::WindowCloseRequest { id } => {
            check_window_id(*id)?;
            body.extend_from_slice(&id.to_le_bytes());
        }
        AgentMessage::Clipboard {
            guest_to_host,
            format,
            data,
        } => {
            // Refuse over-frame payloads before scanning or
            // copying them: a constructed message can carry a
            // payload far past the frame cap, and validation
            // must not allocate/work proportional to it.
            if data.len() > MAX_FRAME_BYTES {
                return Err(format!(
                    "clipboard payload is {} bytes, over the {MAX_FRAME_BYTES}-byte frame cap",
                    data.len()
                ));
            }
            check_clipboard_payload(*format, data)?;
            body.push(u8::from(*guest_to_host));
            body.push(format.code());
            body.extend_from_slice(data);
        }
        AgentMessage::DragDropOffer {
            guest_to_host,
            names,
        } => {
            if names.is_empty() {
                return Err("drag-drop offer has no files".into());
            }
            validate_drag_names(names)?;
            body.push(u8::from(*guest_to_host));
            body.extend_from_slice(&(names.len() as u16).to_le_bytes());
            for name in names {
                put_str(&mut body, name);
            }
        }
        AgentMessage::Heartbeat { seq } => body.extend_from_slice(&seq.to_le_bytes()),
        AgentMessage::Shutdown { reason } => {
            check_text("shutdown reason", reason, MAX_TITLE_BYTES)?;
            put_str(&mut body, reason);
        }
        AgentMessage::Error { code, message } => {
            check_text("error message", message, MAX_TITLE_BYTES)?;
            body.extend_from_slice(&code.to_le_bytes());
            put_str(&mut body, message);
        }
        AgentMessage::FileOffer {
            transfer_id,
            guest_to_host,
            name,
            size,
            sha256,
        } => {
            check_transfer_id(*transfer_id)?;
            check_drag_name(name)?;
            check_offer_hash(*size, sha256)?;
            if *size > MAX_FILE_BYTES {
                return Err(format!(
                    "file offer size {size} is over the {MAX_FILE_BYTES}-byte protocol cap"
                ));
            }
            body.extend_from_slice(&transfer_id.to_le_bytes());
            body.push(u8::from(*guest_to_host));
            body.extend_from_slice(&size.to_le_bytes());
            body.extend_from_slice(sha256);
            put_str(&mut body, name);
        }
        AgentMessage::FileAccept { transfer_id }
        | AgentMessage::FileComplete { transfer_id }
        | AgentMessage::FileStored { transfer_id } => {
            check_transfer_id(*transfer_id)?;
            body.extend_from_slice(&transfer_id.to_le_bytes());
        }
        AgentMessage::FileResume {
            transfer_id,
            offset,
        } => {
            check_transfer_id(*transfer_id)?;
            check_resume_offset(*offset)?;
            body.extend_from_slice(&transfer_id.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
        }
        AgentMessage::FileChunk {
            transfer_id,
            offset,
            data,
        } => {
            check_transfer_id(*transfer_id)?;
            check_chunk(*offset, data.len())?;
            body.extend_from_slice(&transfer_id.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(data);
        }
        AgentMessage::FileAbort {
            transfer_id,
            reason,
        } => {
            check_transfer_id(*transfer_id)?;
            check_text("file abort reason", reason, MAX_TITLE_BYTES)?;
            body.extend_from_slice(&transfer_id.to_le_bytes());
            put_str(&mut body, reason);
        }
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "frame is {} bytes, over the {MAX_FRAME_BYTES}-byte cap",
            body.len()
        ));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.buf.len())
            .ok_or("truncated frame body")?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn text(&mut self, field: &str, max_bytes: usize) -> Result<String, String> {
        let len = self.u16()? as usize;
        if len > max_bytes {
            return Err(format!(
                "{field} is {len} bytes, over the {max_bytes}-byte cap"
            ));
        }
        let raw = self.take(len)?;
        let value = std::str::from_utf8(raw)
            .map_err(|_| format!("{field} is not valid UTF-8"))?
            .to_string();
        check_text(field, &value, max_bytes)?;
        Ok(value)
    }
    fn done(&self) -> Result<(), String> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(format!(
                "{} trailing byte(s) after message body",
                self.buf.len() - self.pos
            ))
        }
    }
}

/// Decode one frame from the front of `buf`, returning the
/// message and bytes consumed. A declared length over the cap
/// is refused before any body is trusted.
pub fn decode_frame(buf: &[u8]) -> Result<(AgentMessage, usize), String> {
    if buf.len() < 4 {
        return Err("truncated frame header".into());
    }
    let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    if len == 0 {
        return Err("zero-length frame".into());
    }
    if len > MAX_FRAME_BYTES {
        return Err(format!(
            "declared frame length {len} is over the {MAX_FRAME_BYTES}-byte cap"
        ));
    }
    if buf.len() < 4 + len {
        return Err(format!(
            "truncated frame: declared {len} payload bytes, {} available",
            buf.len() - 4
        ));
    }
    let mut r = Reader {
        buf: &buf[4..4 + len],
        pos: 0,
    };
    let kind = r.u8()?;
    let msg = match kind {
        1 => {
            let version = r.u16()?;
            let caps = r.u32()?;
            let agent_name = r.text("agent name", MAX_NAME_BYTES)?;
            if agent_name.is_empty() {
                return Err("agent name is empty".into());
            }
            AgentMessage::Hello {
                version,
                caps,
                agent_name,
            }
        }
        2 => {
            let version = r.u16()?;
            let caps = r.u32()?;
            let clipboard_max_bytes = r.u32()?;
            if clipboard_max_bytes as usize > MAX_FRAME_BYTES {
                return Err(format!(
                    "hello-ack clipboard ceiling {clipboard_max_bytes} exceeds the {MAX_FRAME_BYTES}-byte frame cap"
                ));
            }
            AgentMessage::HelloAck {
                version,
                caps,
                clipboard_max_bytes,
            }
        }
        3 => {
            let id = r.u32()?;
            check_window_id(id)?;
            AgentMessage::WindowOpened {
                id,
                title: r.text("window title", MAX_TITLE_BYTES)?,
            }
        }
        4 => {
            let id = r.u32()?;
            check_window_id(id)?;
            AgentMessage::WindowFocused { id }
        }
        5 => {
            let id = r.u32()?;
            check_window_id(id)?;
            AgentMessage::WindowClosed { id }
        }
        11 => AgentMessage::WindowFocusCleared,
        6 => {
            let direction = r.u8()?;
            let format = ClipboardFormat::from_code(r.u8()?)?;
            let data = r.take(r.buf.len() - r.pos)?.to_vec();
            check_clipboard_payload(format, &data)?;
            AgentMessage::Clipboard {
                guest_to_host: match direction {
                    0 => false,
                    1 => true,
                    other => return Err(format!("invalid clipboard direction byte {other}")),
                },
                format,
                data,
            }
        }
        7 => {
            let direction = r.u8()?;
            let count = r.u16()? as usize;
            if count == 0 {
                return Err("drag-drop offer has no files".into());
            }
            if count > MAX_DRAG_FILES {
                return Err(format!(
                    "drag-drop offer has {count} files, over the {MAX_DRAG_FILES} cap"
                ));
            }
            let mut names = Vec::with_capacity(count);
            for _ in 0..count {
                let name = r.text("drag-drop file name", MAX_NAME_BYTES)?;
                check_drag_name(&name)?;
                names.push(name);
            }
            AgentMessage::DragDropOffer {
                guest_to_host: match direction {
                    0 => false,
                    1 => true,
                    other => return Err(format!("invalid drag-drop direction byte {other}")),
                },
                names,
            }
        }
        8 => AgentMessage::Heartbeat { seq: r.u64()? },
        9 => AgentMessage::Shutdown {
            reason: r.text("shutdown reason", MAX_TITLE_BYTES)?,
        },
        10 => AgentMessage::Error {
            code: r.u16()?,
            message: r.text("error message", MAX_TITLE_BYTES)?,
        },
        12 => {
            let transfer_id = r.u32()?;
            let direction = r.u8()?;
            let size = r.u64()?;
            if size > MAX_FILE_BYTES {
                return Err(format!(
                    "file offer size {size} is over the {MAX_FILE_BYTES}-byte protocol cap"
                ));
            }
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(r.take(32)?);
            check_transfer_id(transfer_id)?;
            check_offer_hash(size, &sha256)?;
            let name = r.text("file name", MAX_NAME_BYTES)?;
            check_drag_name(&name)?;
            AgentMessage::FileOffer {
                transfer_id,
                guest_to_host: match direction {
                    0 => false,
                    1 => true,
                    other => return Err(format!("invalid file-offer direction byte {other}")),
                },
                name,
                size,
                sha256,
            }
        }
        13 => {
            let transfer_id = r.u32()?;
            check_transfer_id(transfer_id)?;
            AgentMessage::FileAccept { transfer_id }
        }
        14 => {
            let transfer_id = r.u32()?;
            check_transfer_id(transfer_id)?;
            let offset = r.u64()?;
            let data = r.take(r.buf.len() - r.pos)?.to_vec();
            check_chunk(offset, data.len())?;
            AgentMessage::FileChunk {
                transfer_id,
                offset,
                data,
            }
        }
        15 => {
            let transfer_id = r.u32()?;
            check_transfer_id(transfer_id)?;
            AgentMessage::FileComplete { transfer_id }
        }
        16 => {
            let transfer_id = r.u32()?;
            check_transfer_id(transfer_id)?;
            AgentMessage::FileAbort {
                transfer_id,
                reason: r.text("file abort reason", MAX_TITLE_BYTES)?,
            }
        }
        17 => {
            let transfer_id = r.u32()?;
            check_transfer_id(transfer_id)?;
            AgentMessage::FileStored { transfer_id }
        }
        18 => {
            let transfer_id = r.u32()?;
            check_transfer_id(transfer_id)?;
            let offset = r.u64()?;
            check_resume_offset(offset)?;
            AgentMessage::FileResume {
                transfer_id,
                offset,
            }
        }
        19 => {
            let id = r.u32()?;
            check_window_id(id)?;
            AgentMessage::WindowFocusRequest { id }
        }
        20 => {
            let id = r.u32()?;
            check_window_id(id)?;
            AgentMessage::WindowCloseRequest { id }
        }
        other => return Err(format!("unknown message kind {other}")),
    };
    r.done()?;
    Ok((msg, 4 + len))
}

/// Decode a whole captured stream; the first bad frame fails
/// the stream with its index named, and more than
/// [`MAX_STREAM_MESSAGES`] frames are refused rather than
/// materialized. Decoding is structural only: consumers must
/// still run messages through [`AgentSession::accept`], which
/// enforces negotiated caps, clipboard policy, and name/window
/// lifecycle — a decoded message is not a trusted one.
pub fn decode_stream(buf: &[u8]) -> Result<Vec<AgentMessage>, String> {
    let mut messages = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        if messages.len() >= MAX_STREAM_MESSAGES {
            return Err(format!(
                "stream exceeds the {MAX_STREAM_MESSAGES}-message cap"
            ));
        }
        let (msg, consumed) =
            decode_frame(rest).map_err(|e| format!("frame {}: {e}", messages.len()))?;
        messages.push(msg);
        rest = &rest[consumed..];
    }
    Ok(messages)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    AwaitingHello,
    Ready,
    Closed,
}

/// Host-side session validator. `SeamlessReady` in `vm.rs` is
/// only reachable after the agent connects; this is the check
/// that connection must pass — hello first, version pinned,
/// capabilities intersected, then every message held to the
/// negotiated caps and the clipboard policy.
/// One in-flight transfer as the session validator tracks it.
/// `received` is bytes validated so far (inbound) or the size
/// the host declared (outbound, where `received` counts bytes
/// the host driver reports sent via the note methods).
#[derive(Debug)]
struct TransferState {
    size: u64,
    received: u64,
    accepted: bool,
    completed: bool,
}

#[derive(Debug)]
pub struct AgentSession {
    state: SessionState,
    negotiated_caps: u32,
    windows: BTreeSet<u32>,
    focused: Option<u32>,
    last_heartbeat: Option<u64>,
    /// Guest -> host transfers the guest offered.
    inbound_transfers: BTreeMap<u32, TransferState>,
    /// Host -> guest transfers the host driver offered via
    /// [`AgentSession::note_file_offer_sent`].
    outbound_transfers: BTreeMap<u32, TransferState>,
}

impl Default for AgentSession {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentSession {
    pub fn new() -> Self {
        Self {
            state: SessionState::AwaitingHello,
            negotiated_caps: 0,
            windows: BTreeSet::new(),
            focused: None,
            last_heartbeat: None,
            inbound_transfers: BTreeMap::new(),
            outbound_transfers: BTreeMap::new(),
        }
    }

    /// Transfers currently in flight, both directions.
    pub fn active_transfers(&self) -> usize {
        self.inbound_transfers.len() + self.outbound_transfers.len()
    }

    /// Host decision: accept a guest's file offer. Chunks for
    /// the transfer are refused until this is called; the
    /// driver sends the `FileAccept` frame itself.
    pub fn accept_file_transfer(&mut self, transfer_id: u32) -> Result<(), String> {
        match self.inbound_transfers.get_mut(&transfer_id) {
            Some(state) if !state.accepted => {
                state.accepted = true;
                Ok(())
            }
            Some(_) => Err(format!("file transfer {transfer_id} already accepted")),
            None => Err(format!("accept for unknown file transfer {transfer_id}")),
        }
    }

    /// Host decision: resume a guest's file offer from a
    /// retained prefix of `offset` bytes, instead of
    /// [`AgentSession::accept_file_transfer`]. Requires the
    /// negotiated `FILE_RESUME` capability and
    /// `1 <= offset <=` the offered size; the expected next
    /// chunk offset and the complete-requires-full-size check
    /// both continue from `offset`. The driver sends the
    /// `FileResume` frame itself.
    pub fn resume_file_transfer(&mut self, transfer_id: u32, offset: u64) -> Result<(), String> {
        self.require_cap(caps::FILE_TRANSFER, "file-resume")?;
        self.require_cap(caps::FILE_RESUME, "file-resume")?;
        check_resume_offset(offset)?;
        match self.inbound_transfers.get_mut(&transfer_id) {
            Some(state) if !state.accepted => {
                if offset > state.size {
                    return Err(format!(
                        "file resume offset {offset} past transfer {transfer_id} size {}",
                        state.size
                    ));
                }
                state.accepted = true;
                state.received = offset;
                Ok(())
            }
            Some(_) => Err(format!("file transfer {transfer_id} already accepted")),
            None => Err(format!("resume for unknown file transfer {transfer_id}")),
        }
    }

    /// Host-side local abort (receiver storage failure, policy
    /// change): forget an inbound transfer so later chunks for
    /// it are refused. Returns whether one was active. The
    /// driver sends the `FileAbort` frame itself.
    pub fn abort_file_transfer(&mut self, transfer_id: u32) -> bool {
        self.inbound_transfers.remove(&transfer_id).is_some()
    }

    /// Record a host -> guest offer the driver is about to
    /// send, so the guest's accept/stored/abort replies can be
    /// validated against it. Ids must not collide with any
    /// active transfer in either direction.
    pub fn note_file_offer_sent(
        &mut self,
        transfer_id: u32,
        size: u64,
        policy: &FileTransferPolicy,
    ) -> Result<(), String> {
        check_transfer_id(transfer_id)?;
        if self.state != SessionState::Ready {
            return Err("file offer noted outside a ready session".into());
        }
        self.require_cap(caps::FILE_TRANSFER, "file-offer")?;
        if !policy.enabled || !policy.host_to_guest {
            return Err("host->guest file transfer disabled by policy".into());
        }
        if size > policy.effective_max_file_bytes() {
            return Err(format!(
                "file offer size {size} over the {}-byte policy cap",
                policy.effective_max_file_bytes()
            ));
        }
        if self.inbound_transfers.contains_key(&transfer_id)
            || self.outbound_transfers.contains_key(&transfer_id)
        {
            return Err(format!("file transfer id {transfer_id} already in use"));
        }
        if self.active_transfers() >= policy.effective_max_concurrent() {
            return Err(format!(
                "over the {} concurrent-transfer cap",
                policy.effective_max_concurrent()
            ));
        }
        self.outbound_transfers.insert(
            transfer_id,
            TransferState {
                size,
                received: 0,
                accepted: false,
                completed: false,
            },
        );
        Ok(())
    }

    /// Record that the driver sent `len` chunk bytes for an
    /// accepted outbound transfer (offset bookkeeping for the
    /// stored/abort validation).
    pub fn note_file_chunk_sent(&mut self, transfer_id: u32, len: u64) -> Result<(), String> {
        // Same structural chunk rule as the wire: an empty or
        // over-cap chunk cannot advance the transfer, or the
        // bookkeeping would claim bytes no frame could carry.
        if len == 0 || len > MAX_CHUNK_BYTES as u64 {
            return Err(format!(
                "outbound file chunk of {len} bytes outside the 1..={MAX_CHUNK_BYTES} rule"
            ));
        }
        match self.outbound_transfers.get_mut(&transfer_id) {
            Some(state) if state.accepted && !state.completed => {
                state.received = state
                    .received
                    .checked_add(len)
                    .filter(|sent| *sent <= state.size)
                    .ok_or_else(|| {
                        format!("outbound file transfer {transfer_id} sent past its size")
                    })?;
                Ok(())
            }
            Some(_) => Err(format!(
                "chunk for outbound file transfer {transfer_id} before accept or after complete"
            )),
            None => Err(format!(
                "chunk for unknown outbound file transfer {transfer_id}"
            )),
        }
    }

    /// Record that the driver sent `FileComplete` for an
    /// outbound transfer; only then is a guest `FileStored`
    /// reply legitimate.
    pub fn note_file_complete_sent(&mut self, transfer_id: u32) -> Result<(), String> {
        match self.outbound_transfers.get_mut(&transfer_id) {
            Some(state) if state.accepted && !state.completed && state.received == state.size => {
                state.completed = true;
                Ok(())
            }
            Some(state) => Err(format!(
                "complete for outbound file transfer {transfer_id} with {} of {} bytes sent",
                state.received, state.size
            )),
            None => Err(format!(
                "complete for unknown outbound file transfer {transfer_id}"
            )),
        }
    }

    /// Forget an outbound transfer the driver is abandoning
    /// locally (its own `FileAbort`); later guest replies for
    /// the id are refused as unknown.
    pub fn forget_outbound_transfer(&mut self, transfer_id: u32) -> bool {
        self.outbound_transfers.remove(&transfer_id).is_some()
    }

    /// Validate one outbound (host -> guest) window-control
    /// request before the driver sends it: the session must
    /// be `Ready`, `WINDOW_CONTROL` must have been
    /// negotiated, and the id must name a window currently
    /// known open in this session (announced by the guest
    /// and not yet closed). Structural rules (id 0) are
    /// re-checked exactly as the wire decoder checks them,
    /// so a constructed request is held to the same contract
    /// as a decoded one. Any other message kind is refused:
    /// this is not a general outbound validator. The driver
    /// sends the frame itself; a request changes no session
    /// state (the guest's announcements stay the truth).
    pub fn check_window_control_request(&self, msg: &AgentMessage) -> Result<(), String> {
        let (what, id) = match msg {
            AgentMessage::WindowFocusRequest { id } => ("window-focus-request", *id),
            AgentMessage::WindowCloseRequest { id } => ("window-close-request", *id),
            other => {
                return Err(format!(
                    "{} is not a window-control request",
                    other.describe()
                ))
            }
        };
        encode_message(msg)?;
        if self.state != SessionState::Ready {
            return Err(format!("{what} outside a ready session"));
        }
        self.require_cap(caps::WINDOW_CONTROL, what)?;
        if !self.windows.contains(&id) {
            return Err(format!("{what} for unknown window id {id}"));
        }
        Ok(())
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn negotiated_caps(&self) -> u32 {
        self.negotiated_caps
    }

    pub fn open_windows(&self) -> usize {
        self.windows.len()
    }

    /// The window the guest last reported focused, if any.
    /// Cleared by `WindowFocusCleared`, by closing the focused
    /// window, and by shutdown.
    pub fn focused_window(&self) -> Option<u32> {
        self.focused
    }

    fn require_cap(&self, cap: u32, what: &str) -> Result<(), String> {
        if self.negotiated_caps & cap == 0 {
            return Err(format!(
                "{what} arrived but that capability was not negotiated"
            ));
        }
        Ok(())
    }

    /// Validate one inbound (guest -> host) message, returning
    /// the ack to send for a hello. Host-originated kinds
    /// (`HelloAck`, host->guest clipboard, window-control
    /// requests) are refused inbound; outbound window-control
    /// requests are validated by
    /// [`AgentSession::check_window_control_request`].
    /// File-transfer replies (`FileAccept`/`FileResume`/
    /// `FileStored`/`FileAbort`) are validated against outbound transfers
    /// recorded with the `note_file_*` methods.
    pub fn accept(
        &mut self,
        msg: &AgentMessage,
        policy: &ClipboardPolicy,
        file_policy: &FileTransferPolicy,
    ) -> Result<Option<AgentMessage>, String> {
        // Defense in depth for direct API consumers: re-run the
        // codec's structural validation so a constructed message
        // (oversize title/name/chunk, path-like drag or file
        // names, over-cap counts) is refused exactly as the wire
        // decoder would refuse it. Wire-originated messages
        // already passed decode; the re-encode is bounded by
        // MAX_FRAME_BYTES and discarded.
        encode_message(msg)?;
        match self.state {
            SessionState::Closed => return Err("message after session closed".into()),
            SessionState::AwaitingHello => match msg {
                AgentMessage::Hello { version, caps, .. } => {
                    if *version != PROTOCOL_VERSION {
                        return Err(format!(
                            "agent protocol v{version}, host speaks v{PROTOCOL_VERSION}"
                        ));
                    }
                    self.negotiated_caps = caps & caps::KNOWN;
                    // Dependent caps without their parent are
                    // unusable (resume needs transfer, window
                    // control needs announced windows): never
                    // advertise them as negotiated.
                    if self.negotiated_caps & caps::FILE_TRANSFER == 0 {
                        self.negotiated_caps &= !caps::FILE_RESUME;
                    }
                    if self.negotiated_caps & caps::WINDOWS == 0 {
                        self.negotiated_caps &= !caps::WINDOW_CONTROL;
                    }
                    self.state = SessionState::Ready;
                    Ok(Some(AgentMessage::HelloAck {
                        version: PROTOCOL_VERSION,
                        caps: self.negotiated_caps,
                        // Advertise a ceiling only when guest->host
                        // clipboard can actually flow; otherwise 0
                        // (disabled), not a misleading promise.
                        clipboard_max_bytes: if policy.enabled && policy.guest_to_host {
                            policy.max_bytes.min(MAX_FRAME_BYTES) as u32
                        } else {
                            0
                        },
                    }))
                }
                other => Err(format!(
                    "first message must be hello, got {}",
                    other.describe()
                )),
            },
            SessionState::Ready => {
                match msg {
                    AgentMessage::Hello { .. } => {
                        return Err("duplicate hello in one session".into())
                    }
                    AgentMessage::HelloAck { .. } => {
                        return Err("hello-ack is host-originated, refused inbound".into())
                    }
                    AgentMessage::WindowFocusRequest { .. }
                    | AgentMessage::WindowCloseRequest { .. } => {
                        return Err(
                            "window-control requests are host-originated, refused inbound".into(),
                        )
                    }
                    AgentMessage::WindowOpened { id, .. } => {
                        self.require_cap(caps::WINDOWS, "window-opened")?;
                        if self.windows.contains(id) {
                            return Err(format!("window id {id} opened twice"));
                        }
                        if self.windows.len() >= MAX_WINDOWS {
                            return Err(format!("over the {MAX_WINDOWS} open-window cap"));
                        }
                        self.windows.insert(*id);
                    }
                    AgentMessage::WindowFocused { id } => {
                        self.require_cap(caps::WINDOWS, "window-focused")?;
                        if !self.windows.contains(id) {
                            return Err(format!("focus for unknown window id {id}"));
                        }
                        self.focused = Some(*id);
                    }
                    AgentMessage::WindowClosed { id } => {
                        self.require_cap(caps::WINDOWS, "window-closed")?;
                        if !self.windows.remove(id) {
                            return Err(format!("close for unknown window id {id}"));
                        }
                        if self.focused == Some(*id) {
                            self.focused = None;
                        }
                    }
                    AgentMessage::WindowFocusCleared => {
                        self.require_cap(caps::WINDOWS, "window-focus-cleared")?;
                        self.focused = None;
                    }
                    AgentMessage::Clipboard {
                        guest_to_host,
                        data,
                        ..
                    } => {
                        // Payload shape already validated by the
                        // encode_message re-check above; do not
                        // inflate a clipboard PNG a second time.
                        self.require_cap(caps::CLIPBOARD, "clipboard")?;
                        if !guest_to_host {
                            return Err(
                                "host->guest clipboard is host-originated, refused inbound".into(),
                            );
                        }
                        if !policy.enabled || !policy.guest_to_host {
                            return Err("guest->host clipboard disabled by policy".into());
                        }
                        if data.len() > policy.max_bytes {
                            return Err(format!(
                                "clipboard payload {} bytes over the {}-byte policy cap",
                                data.len(),
                                policy.max_bytes
                            ));
                        }
                    }
                    AgentMessage::DragDropOffer { guest_to_host, .. } => {
                        self.require_cap(caps::DRAG_DROP, "drag-drop")?;
                        if !guest_to_host {
                            return Err(
                                "host->guest drag-drop is host-originated, refused inbound".into(),
                            );
                        }
                        if !policy.enabled || !policy.guest_to_host {
                            return Err("guest->host drag-drop disabled by policy".into());
                        }
                    }
                    AgentMessage::Heartbeat { seq } => {
                        self.require_cap(caps::HEARTBEAT, "heartbeat")?;
                        if let Some(last) = self.last_heartbeat {
                            if *seq <= last {
                                return Err(format!(
                                    "heartbeat seq {seq} does not advance past {last}"
                                ));
                            }
                        }
                        self.last_heartbeat = Some(*seq);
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
                                "host->guest file offer is host-originated, refused inbound".into(),
                            );
                        }
                        if !file_policy.enabled || !file_policy.guest_to_host {
                            return Err("guest->host file transfer disabled by policy".into());
                        }
                        if *size > file_policy.effective_max_file_bytes() {
                            return Err(format!(
                                "file offer size {size} over the {}-byte policy cap",
                                file_policy.effective_max_file_bytes()
                            ));
                        }
                        if self.inbound_transfers.contains_key(transfer_id)
                            || self.outbound_transfers.contains_key(transfer_id)
                        {
                            return Err(format!("file transfer id {transfer_id} already in use"));
                        }
                        if self.active_transfers() >= file_policy.effective_max_concurrent() {
                            return Err(format!(
                                "over the {} concurrent-transfer cap",
                                file_policy.effective_max_concurrent()
                            ));
                        }
                        self.inbound_transfers.insert(
                            *transfer_id,
                            TransferState {
                                size: *size,
                                received: 0,
                                accepted: false,
                                completed: false,
                            },
                        );
                    }
                    AgentMessage::FileAccept { transfer_id } => {
                        self.require_cap(caps::FILE_TRANSFER, "file-accept")?;
                        match self.outbound_transfers.get_mut(transfer_id) {
                            Some(state) if !state.accepted => state.accepted = true,
                            Some(_) => {
                                return Err(format!("file transfer {transfer_id} accepted twice"))
                            }
                            None => {
                                return Err(format!(
                                    "file-accept for unknown transfer {transfer_id}"
                                ))
                            }
                        }
                    }
                    AgentMessage::FileResume {
                        transfer_id,
                        offset,
                    } => {
                        // Guest is the receiver, host the sender:
                        // mirrors FileAccept against outbound
                        // transfers, plus the FILE_RESUME cap and
                        // the offset bound. `received` becomes the
                        // bytes the guest already holds, so chunk
                        // bookkeeping and complete continue from
                        // there.
                        self.require_cap(caps::FILE_TRANSFER, "file-resume")?;
                        self.require_cap(caps::FILE_RESUME, "file-resume")?;
                        check_resume_offset(*offset)?;
                        match self.outbound_transfers.get_mut(transfer_id) {
                            Some(state) if !state.accepted => {
                                if *offset > state.size {
                                    return Err(format!(
                                        "file resume offset {offset} past transfer \
                                         {transfer_id} size {}",
                                        state.size
                                    ));
                                }
                                state.accepted = true;
                                state.received = *offset;
                            }
                            Some(_) => {
                                return Err(format!("file transfer {transfer_id} already accepted"))
                            }
                            None => {
                                return Err(format!(
                                    "file-resume for unknown transfer {transfer_id}"
                                ))
                            }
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
                                        "file chunk for transfer {transfer_id} before host accept"
                                    ));
                                }
                                if *offset != state.received {
                                    return Err(format!(
                                        "file chunk offset {offset} does not continue \
                                         transfer {transfer_id} at {}",
                                        state.received
                                    ));
                                }
                                let end = state
                                    .received
                                    .checked_add(data.len() as u64)
                                    .filter(|end| *end <= state.size)
                                    .ok_or_else(|| {
                                        format!(
                                            "file chunk ends past transfer {transfer_id} size {}",
                                            state.size
                                        )
                                    })?;
                                state.received = end;
                            }
                            None => {
                                return Err(format!(
                                    "file chunk for unknown transfer {transfer_id}"
                                ))
                            }
                        }
                    }
                    AgentMessage::FileComplete { transfer_id } => {
                        self.require_cap(caps::FILE_TRANSFER, "file-complete")?;
                        match self.inbound_transfers.get(transfer_id) {
                            Some(state) if state.accepted && state.received == state.size => {
                                self.inbound_transfers.remove(transfer_id);
                            }
                            Some(state) => {
                                return Err(format!(
                                    "file complete for transfer {transfer_id} with {} of \
                                     {} bytes received",
                                    state.received, state.size
                                ))
                            }
                            None => {
                                return Err(format!(
                                    "file complete for unknown transfer {transfer_id}"
                                ))
                            }
                        }
                    }
                    AgentMessage::FileAbort { transfer_id, .. } => {
                        self.require_cap(caps::FILE_TRANSFER, "file-abort")?;
                        // An abort may kill either direction's
                        // transfer; an id active in neither is
                        // a protocol error, not a no-op.
                        if self.inbound_transfers.remove(transfer_id).is_none()
                            && self.outbound_transfers.remove(transfer_id).is_none()
                        {
                            return Err(format!("file abort for unknown transfer {transfer_id}"));
                        }
                    }
                    AgentMessage::FileStored { transfer_id } => {
                        self.require_cap(caps::FILE_TRANSFER, "file-stored")?;
                        match self.outbound_transfers.get(transfer_id) {
                            Some(state) if state.completed => {
                                self.outbound_transfers.remove(transfer_id);
                            }
                            Some(_) => {
                                return Err(format!(
                                    "file stored for transfer {transfer_id} before complete"
                                ))
                            }
                            None => {
                                return Err(format!(
                                    "file stored for unknown transfer {transfer_id}"
                                ))
                            }
                        }
                    }
                    AgentMessage::Shutdown { .. } => {
                        self.state = SessionState::Closed;
                        self.windows.clear();
                        self.focused = None;
                        self.inbound_transfers.clear();
                        self.outbound_transfers.clear();
                    }
                    AgentMessage::Error { .. } => {}
                }
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ClipboardPolicy {
        ClipboardPolicy {
            enabled: true,
            host_to_guest: true,
            guest_to_host: true,
            max_bytes: 1024,
        }
    }

    fn hello(caps: u32) -> AgentMessage {
        AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "crabby-guest-agent".into(),
            caps,
        }
    }

    #[test]
    fn round_trip_every_kind() {
        let messages = vec![
            hello(caps::KNOWN),
            AgentMessage::HelloAck {
                version: 1,
                caps: caps::WINDOWS,
                clipboard_max_bytes: 1024,
            },
            AgentMessage::WindowOpened {
                id: 7,
                title: "Notepad".into(),
            },
            AgentMessage::WindowFocused { id: 7 },
            AgentMessage::WindowClosed { id: 7 },
            AgentMessage::WindowFocusCleared,
            AgentMessage::Clipboard {
                guest_to_host: true,
                format: ClipboardFormat::Text,
                data: b"hello".to_vec(),
            },
            AgentMessage::DragDropOffer {
                guest_to_host: true,
                names: vec!["a.txt".into(), "b.png".into()],
            },
            AgentMessage::Heartbeat { seq: 42 },
            AgentMessage::Shutdown {
                reason: "guest reboot".into(),
            },
            AgentMessage::Error {
                code: 3,
                message: "vdagent missing".into(),
            },
            AgentMessage::FileOffer {
                transfer_id: 9,
                guest_to_host: true,
                name: "report.pdf".into(),
                size: 5,
                sha256: [7u8; 32],
            },
            AgentMessage::FileAccept { transfer_id: 9 },
            AgentMessage::FileChunk {
                transfer_id: 9,
                offset: 0,
                data: b"hello".to_vec(),
            },
            AgentMessage::FileComplete { transfer_id: 9 },
            AgentMessage::FileAbort {
                transfer_id: 10,
                reason: "inbox full".into(),
            },
            AgentMessage::FileStored { transfer_id: 9 },
            AgentMessage::FileResume {
                transfer_id: 9,
                offset: 3,
            },
            AgentMessage::WindowFocusRequest { id: 7 },
            AgentMessage::WindowCloseRequest { id: 7 },
        ];
        let mut stream = Vec::new();
        for msg in &messages {
            stream.extend_from_slice(&encode_message(msg).unwrap());
        }
        assert_eq!(decode_stream(&stream).unwrap(), messages);
    }

    #[test]
    fn hostile_frames_refused() {
        // Declared length over the cap: refused from the header.
        let mut buf = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes().to_vec();
        buf.push(8);
        assert!(decode_frame(&buf).unwrap_err().contains("over"));
        // Truncated body.
        let frame = encode_message(&AgentMessage::Heartbeat { seq: 1 }).unwrap();
        assert!(decode_frame(&frame[..frame.len() - 1])
            .unwrap_err()
            .contains("truncated"));
        // Unknown kind.
        let mut body = vec![99u8];
        body.extend_from_slice(&[0u8; 4]);
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        assert!(decode_frame(&frame).unwrap_err().contains("unknown"));
        // Control characters in a title (terminal-escape smuggling).
        let bad = AgentMessage::WindowOpened {
            id: 1,
            title: "evil\u{1b}[31m".into(),
        };
        assert!(encode_message(&bad).is_err());
        // Drag-drop path instead of a name.
        let bad = AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["../../etc/passwd".into()],
        };
        assert!(encode_message(&bad).unwrap_err().contains("separator"));
        // Trailing garbage after a valid frame fails the stream.
        let mut stream = encode_message(&hello(caps::KNOWN)).unwrap();
        stream.push(0);
        assert!(decode_stream(&stream).unwrap_err().contains("frame 1"));
        // A flood of minimum-size frames hits the message cap
        // instead of materializing without bound.
        let beat = encode_message(&AgentMessage::Heartbeat { seq: 1 }).unwrap();
        let flood = beat.repeat(MAX_STREAM_MESSAGES + 1);
        assert!(decode_stream(&flood).unwrap_err().contains("message cap"));
    }

    #[test]
    fn session_handshake_and_policy() {
        let mut session = AgentSession::new();
        // Anything before hello is refused.
        assert!(session
            .accept(
                &AgentMessage::Heartbeat { seq: 1 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_err());
        // Wrong version refused.
        let mut wrong = hello(caps::KNOWN);
        if let AgentMessage::Hello { version, .. } = &mut wrong {
            *version = 99;
        }
        assert!(session
            .accept(&wrong, &policy(), &FileTransferPolicy::disabled())
            .is_err());
        // Unknown cap bits masked; ack carries the intersection.
        let ack = session
            .accept(
                &hello(caps::KNOWN | (1 << 30)),
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            ack,
            AgentMessage::HelloAck {
                version: PROTOCOL_VERSION,
                caps: caps::KNOWN,
                clipboard_max_bytes: 1024,
            }
        );
        assert_eq!(session.state(), SessionState::Ready);
        // Duplicate hello refused.
        assert!(session
            .accept(
                &hello(caps::KNOWN),
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_err());
        // Clipboard over the policy cap refused; within cap ok.
        let big = AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: vec![b'x'; 1025],
        };
        assert!(session
            .accept(&big, &policy(), &FileTransferPolicy::disabled())
            .is_err());
        let small = AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: b"ok".to_vec(),
        };
        assert!(session
            .accept(&small, &policy(), &FileTransferPolicy::disabled())
            .is_ok());
        // Policy-disabled clipboard refused even when negotiated.
        let off = ClipboardPolicy {
            enabled: false,
            host_to_guest: false,
            guest_to_host: false,
            max_bytes: 0,
        };
        assert!(session
            .accept(&small, &off, &FileTransferPolicy::disabled())
            .is_err());
        // Heartbeat must advance.
        assert!(session
            .accept(
                &AgentMessage::Heartbeat { seq: 5 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_ok());
        assert!(session
            .accept(
                &AgentMessage::Heartbeat { seq: 5 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_err());
        // Shutdown closes; later messages refused.
        assert!(session
            .accept(
                &AgentMessage::Shutdown {
                    reason: "done".into()
                },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_ok());
        assert_eq!(session.state(), SessionState::Closed);
        assert!(session
            .accept(
                &AgentMessage::Heartbeat { seq: 6 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_err());
    }

    #[test]
    fn session_window_lifecycle_and_caps() {
        let mut session = AgentSession::new();
        session
            .accept(
                &hello(caps::WINDOWS),
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        // Unnegotiated capability refused.
        assert!(session
            .accept(
                &AgentMessage::Heartbeat { seq: 1 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .unwrap_err()
            .contains("not negotiated"));
        let open = AgentMessage::WindowOpened {
            id: 1,
            title: "App".into(),
        };
        assert!(session
            .accept(&open, &policy(), &FileTransferPolicy::disabled())
            .is_ok());
        assert!(session
            .accept(&open, &policy(), &FileTransferPolicy::disabled())
            .is_err()); // dup id
        assert!(session
            .accept(
                &AgentMessage::WindowFocused { id: 2 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_err()); // unknown id
        assert!(session
            .accept(
                &AgentMessage::WindowClosed { id: 1 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_ok());
        assert_eq!(session.open_windows(), 0);
        assert!(session
            .accept(
                &AgentMessage::WindowClosed { id: 1 },
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .is_err()); // double close
    }

    #[test]
    fn session_focus_tracking_and_clear() {
        let mut session = AgentSession::new();
        session
            .accept(
                &hello(caps::WINDOWS),
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        for id in [1, 2] {
            session
                .accept(
                    &AgentMessage::WindowOpened {
                        id,
                        title: format!("W{id}"),
                    },
                    &policy(),
                    &FileTransferPolicy::disabled(),
                )
                .unwrap();
        }
        assert_eq!(session.focused_window(), None);
        // Clearing with nothing focused is an accepted no-op.
        session
            .accept(
                &AgentMessage::WindowFocusCleared,
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        session
            .accept(
                &AgentMessage::WindowFocused { id: 1 },
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        assert_eq!(session.focused_window(), Some(1));
        // Focus moves, then clears while the window stays open.
        session
            .accept(
                &AgentMessage::WindowFocused { id: 2 },
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        session
            .accept(
                &AgentMessage::WindowFocusCleared,
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        assert_eq!(session.focused_window(), None);
        assert_eq!(session.open_windows(), 2);
        // Closing the focused window clears focus too.
        session
            .accept(
                &AgentMessage::WindowFocused { id: 1 },
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        session
            .accept(
                &AgentMessage::WindowClosed { id: 1 },
                &policy(),
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        assert_eq!(session.focused_window(), None);
        // Without the WINDOWS cap, focus-clear is refused.
        let mut bare = AgentSession::new();
        bare.accept(
            &hello(caps::HEARTBEAT),
            &policy(),
            &FileTransferPolicy::disabled(),
        )
        .unwrap();
        assert!(bare
            .accept(
                &AgentMessage::WindowFocusCleared,
                &policy(),
                &FileTransferPolicy::disabled()
            )
            .unwrap_err()
            .contains("not negotiated"));
    }

    // --- PNG IDAT inflate validation fixtures ---
    // Hand-built PNG/zlib streams (stored blocks, a fixed-
    // Huffman bit writer, and Python-zlib vectors noted inline)
    // so corrupt/truncated/oversize IDAT cases carry correct
    // chunk CRCs and only the zlib layer is wrong.

    fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(body);
        out.extend_from_slice(&png_crc32(&crc_input).to_be_bytes());
    }

    fn png_from_chunks(
        width: u32,
        height: u32,
        bit_depth: u8,
        colour_type: u8,
        interlace: u8,
        chunks: &[(&[u8; 4], Vec<u8>)],
    ) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[bit_depth, colour_type, 0, 0, interlace]);
        png_chunk(&mut out, b"IHDR", &ihdr);
        for (kind, body) in chunks {
            png_chunk(&mut out, kind, body);
        }
        out
    }

    fn png_with_idat(
        width: u32,
        height: u32,
        bit_depth: u8,
        colour_type: u8,
        interlace: u8,
        idat_parts: &[&[u8]],
    ) -> Vec<u8> {
        let mut chunks: Vec<(&[u8; 4], Vec<u8>)> =
            idat_parts.iter().map(|p| (b"IDAT", p.to_vec())).collect();
        chunks.push((b"IEND", Vec::new()));
        png_from_chunks(width, height, bit_depth, colour_type, interlace, &chunks)
    }

    fn png_rgba_idat(width: u32, height: u32, idat: &[u8]) -> Vec<u8> {
        png_with_idat(width, height, 8, 6, 0, &[idat])
    }

    fn adler32_of(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        let (mut a, mut b) = (1u32, 0u32);
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                a += u32::from(byte);
                b += a;
            }
            a %= MOD;
            b %= MOD;
        }
        (b << 16) | a
    }

    /// zlib stream of stored (uncompressed) DEFLATE blocks.
    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        if raw.is_empty() {
            out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
        }
        let mut chunks = raw.chunks(65535).peekable();
        while let Some(chunk) = chunks.next() {
            out.push(u8::from(chunks.peek().is_none()));
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&adler32_of(raw).to_be_bytes());
        out
    }

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u32,
        nbits: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                nbits: 0,
            }
        }
        fn bits(&mut self, value: u32, count: u32) {
            self.cur |= value << self.nbits;
            self.nbits += count;
            while self.nbits >= 8 {
                self.bytes.push(self.cur as u8);
                self.cur >>= 8;
                self.nbits -= 8;
            }
        }
        fn code(&mut self, code: u32, count: u32) {
            // Huffman codes are packed most-significant-bit first.
            self.bits(code.reverse_bits() >> (32 - count), count);
        }
        fn finish(mut self) -> Vec<u8> {
            if self.nbits > 0 {
                self.bytes.push(self.cur as u8);
            }
            self.bytes
        }
    }

    fn fixed_lit_code(symbol: u16) -> (u32, u32) {
        match symbol {
            0..=143 => (0x30 + u32::from(symbol), 8),
            144..=255 => (0x190 + u32::from(symbol - 144), 9),
            256..=279 => (u32::from(symbol - 256), 7),
            _ => (0xc0 + u32::from(symbol - 280), 8),
        }
    }

    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    enum FixedOp {
        Lit(u8),
        LitSymbol(u16),
        Match { len: usize, dist: usize },
        MatchDistSymbol { len: usize, dist_symbol: u16 },
    }

    /// One final fixed-Huffman DEFLATE block in a zlib wrapper;
    /// `raw_len`/Adler describe the bytes the ops claim to make.
    fn fixed_zlib(ops: &[FixedOp], raw_for_adler: &[u8]) -> Vec<u8> {
        let mut w = BitWriter::new();
        w.bits(1, 1); // BFINAL
        w.bits(1, 2); // BTYPE fixed
        for op in ops {
            match *op {
                FixedOp::Lit(byte) => {
                    let (code, len) = fixed_lit_code(u16::from(byte));
                    w.code(code, len);
                }
                FixedOp::LitSymbol(symbol) => {
                    let (code, len) = fixed_lit_code(symbol);
                    w.code(code, len);
                }
                FixedOp::Match { len, dist } => {
                    let idx = (0..29)
                        .rev()
                        .find(|&i| LEN_BASE[i] <= len && (len < 258 || i == 28))
                        .unwrap();
                    let (code, clen) = fixed_lit_code(257 + idx as u16);
                    w.code(code, clen);
                    w.bits((len - LEN_BASE[idx]) as u32, LEN_EXTRA[idx]);
                    let didx = (0..30).rev().find(|&i| DIST_BASE[i] <= dist).unwrap();
                    w.code(didx as u32, 5);
                    w.bits((dist - DIST_BASE[didx]) as u32, DIST_EXTRA[didx]);
                }
                FixedOp::MatchDistSymbol { len, dist_symbol } => {
                    let idx = (0..29)
                        .rev()
                        .find(|&i| LEN_BASE[i] <= len && (len < 258 || i == 28))
                        .unwrap();
                    let (code, clen) = fixed_lit_code(257 + idx as u16);
                    w.code(code, clen);
                    w.bits((len - LEN_BASE[idx]) as u32, LEN_EXTRA[idx]);
                    w.code(u32::from(dist_symbol), 5);
                }
            }
        }
        let (code, len) = fixed_lit_code(256);
        w.code(code, len);
        let mut out = vec![0x78, 0x9c];
        out.extend_from_slice(&w.finish());
        out.extend_from_slice(&adler32_of(raw_for_adler).to_be_bytes());
        out
    }

    /// Fixed-Huffman stream expanding to `total` zero bytes from
    /// a tiny IDAT (literal 0, then length/distance-1 matches).
    fn repeat_zero_zlib(total: usize) -> Vec<u8> {
        let mut ops = Vec::new();
        if total > 0 {
            ops.push(FixedOp::Lit(0));
            let mut remaining = total - 1;
            while remaining > 0 {
                // Match lengths are 3..=258; leave no 1/2 tail.
                let len = remaining.min(258);
                let len = if remaining - len == 1 || remaining - len == 2 {
                    len - (3 - (remaining - len))
                } else {
                    len
                };
                if len < 3 {
                    for _ in 0..len {
                        ops.push(FixedOp::Lit(0));
                    }
                    break;
                }
                ops.push(FixedOp::Match { len, dist: 1 });
                remaining -= len;
            }
        }
        fixed_zlib(&ops, &vec![0u8; total])
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn png_ok(png: &[u8]) -> bool {
        check_clipboard_payload(ClipboardFormat::Png, png).is_ok()
    }

    #[test]
    fn png_idat_valid_streams_accepted() {
        // 2x3 RGBA8: rows of 1 filter + 8 bytes = 27 raw bytes.
        let raw27 = vec![0u8; 27];
        assert!(png_ok(&png_rgba_idat(2, 3, &stored_zlib(&raw27))), "stored");
        // Python zlib level 9 and Z_FIXED vectors for 27 zeros.
        assert!(png_ok(&png_rgba_idat(
            2,
            3,
            &unhex("78da6360c00900001b0001")
        )));
        assert!(png_ok(&png_rgba_idat(
            2,
            3,
            &unhex("78016360c00900001b0001")
        )));
        // Filter bytes 0,1,2 with nonzero data (Python zlib).
        assert!(png_ok(&png_rgba_idat(
            2,
            3,
            &unhex("78da6360800246186082010000f3001c")
        )));
        // Every legal filter type 0..=4.
        let mut raw = Vec::new();
        for filter in 0..=4u8 {
            raw.push(filter);
            raw.extend_from_slice(&[9u8; 8]);
        }
        assert!(png_ok(&png_rgba_idat(2, 5, &stored_zlib(&raw))));
        // Split IDAT: the zlib stream is the concatenation, so
        // splits anywhere (and empty IDATs) still validate.
        let stream = stored_zlib(&raw27);
        for cut in [0, 1, 2, 7, stream.len() - 1, stream.len()] {
            let png = png_with_idat(2, 3, 8, 6, 0, &[&stream[..cut], &[], &stream[cut..]]);
            assert!(png_ok(&png), "split at {cut}");
        }
        // Dynamic-Huffman Python zlib vector: 64x64 RGBA8, raw
        // rows filter 0 + bytes (x*4+y)%256 for x in 0..256.
        let dynamic = unhex(
            "78dae5d4675b0d000006d0b7bdebb6f7baedbd7788909d152249a208591989544676465156b6929d51a9105219919151b2958ca221f377dce7fd01e7eb01246515051a3a0626e6d6f6ceeedefe017d070c193e7a5c584454cccc390b1627ae5899b6217dfbcedd39878ee59f2eb874f9caf55bb76b1ed6bd687cfbb1e5db8faedf22efc5a4e4945435750d4d2d6c1c5c3c7c7af4ee3770e88890d08993a74e9f35377ec9b2e4556b376ec9c8dab3ff70ee8933e70b4baedea8bc73ffd1d3fa57ef9a3eb7b6fffc23ea1ee2d2f2ca6a5a7a46424b5b47574fdf9e7dfa0f1a3672ccf8f0c8693366cf5b98b03c65f5ba4d5b33b3f71e389277f2ec85a2d26b37abee3e78fcace1f5fbe62f6d1ddd7f45dd43424641455d5bdfd8cccacec9cdcbaf5760d0e0e05163274c9a121d1b377fd1d2a4d435eb376fdbb16bdfc1a3c74f9dbb585c565e517daff6c9f3976f3e7cfafabdf3d73f51f7f40580bc00319017200ef20224405e8024c80b90027901d2202f4006e405c882bc00399017200ff20214405e8022c80b50027901ca202f4005e40508405e802ac80b50037901ea202f4003e4056882bc002d9017a00df20274405e802ec80bd0037901fa202fc000e4051882bc00239017600cf2024c405e8029c80b1082bc00339017600ef2022c405e8025c80bb0027901d6202fc006e405d882bc003b9017600ff2021c405e8023c80b70027901ce202fc005e405b882bc00379017e00ef2023c405e8027c80bf0027901de202fc007e405f882bc00bfffe695e1d2",
        );
        assert!(png_ok(&png_rgba_idat(64, 64, &dynamic)), "dynamic Huffman");
        // Multi-block stored stream past one 65535-byte block:
        // 200x100 RGBA8 raw is 100 * 801 = 80100 bytes.
        assert!(png_ok(&png_rgba_idat(
            200,
            100,
            &stored_zlib(&vec![0u8; 80100])
        )));
        // Back-references reaching across the 32 KiB window and
        // overlapping copies: exact-size zero expansion.
        assert!(png_ok(&png_rgba_idat(2, 3, &repeat_zero_zlib(27))));
        // A match whose distance reaches exactly to the first
        // decoded byte is legal.
        let reach_start = fixed_zlib(
            &[
                FixedOp::Lit(0),
                FixedOp::Lit(0),
                FixedOp::Match { len: 25, dist: 2 },
            ],
            &raw27,
        );
        assert!(png_ok(&png_rgba_idat(2, 3, &reach_start)));
        // Colour-type / bit-depth row sizes: gray1 13 wide packs
        // to 2 bytes/row; gray16 3 wide = 6; RGB8 3 wide = 9;
        // gray+alpha8 3 wide = 6; RGBA16 2 wide = 16 (+filter).
        for (w, h, depth, colour, raw_len) in [
            (13, 2, 1, 0, 6),
            (8, 1, 1, 0, 2),
            (3, 2, 16, 0, 14),
            (3, 2, 8, 2, 20),
            (3, 2, 8, 4, 14),
            (2, 3, 16, 6, 51),
            (5, 2, 2, 0, 6), // gray2: ceil(10/8)=2 bytes/row
            (5, 2, 4, 0, 8), // gray4: ceil(20/8)=3 bytes/row
        ] {
            let png = png_with_idat(w, h, depth, colour, 0, &[&stored_zlib(&vec![0u8; raw_len])]);
            assert!(png_ok(&png), "{w}x{h} depth {depth} colour {colour}");
        }
        // Indexed colour with PLTE before IDAT: 4x2 depth 8.
        let png = png_from_chunks(
            4,
            2,
            8,
            3,
            0,
            &[
                (b"PLTE", vec![0, 0, 0, 255, 255, 255]),
                (b"IDAT", stored_zlib(&vec![0u8; 10])),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(png_ok(&png), "indexed with PLTE");
        // Adam7: 8x8 gray8 passes carry 79 raw bytes (not the
        // 72 of the non-interlaced layout); 1x1 gray8 interlaced
        // is just pass 1, 2 raw bytes.
        assert!(png_ok(&png_with_idat(
            8,
            8,
            8,
            0,
            1,
            &[&stored_zlib(&vec![0u8; 79])]
        )));
        assert!(png_ok(&png_with_idat(
            1,
            1,
            8,
            0,
            1,
            &[&stored_zlib(&vec![0u8; 2])]
        )));
        // Interlaced filter bytes sit at each pass row start:
        // 8x8 gray8 segments are rows of 2,2,3,3,3,5,5,5,5,5,5,9,9,9,9.
        let mut raw79 = vec![0u8; 79];
        let mut at = 0usize;
        for row_len in [2, 2, 3, 3, 3, 5, 5, 5, 5, 5, 5, 9, 9, 9, 9] {
            raw79[at] = 4;
            at += row_len;
        }
        assert_eq!(at, 79);
        assert!(png_ok(&png_with_idat(
            8,
            8,
            8,
            0,
            1,
            &[&stored_zlib(&raw79)]
        )));
        // Indexed depth 1 with a full 2-entry palette, and a
        // suggested palette on an RGB image, both validate.
        let indexed1 = png_from_chunks(
            8,
            1,
            1,
            3,
            0,
            &[
                (b"PLTE", vec![0, 0, 0, 255, 255, 255]),
                (b"IDAT", stored_zlib(&vec![0u8; 2])),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(png_ok(&indexed1));
        let rgb_plte = png_from_chunks(
            1,
            1,
            8,
            2,
            0,
            &[
                (b"PLTE", vec![0, 0, 0]),
                (b"IDAT", stored_zlib(&vec![0u8; 4])),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(png_ok(&rgb_plte));
    }

    #[test]
    fn png_idat_corrupt_or_truncated_refused() {
        let raw27 = vec![0u8; 27];
        let good = stored_zlib(&raw27);
        // The old structural-only fixture: correct CRCs, IDAT
        // body is not a zlib stream at all.
        assert!(!png_ok(&png_rgba_idat(2, 3, b"placeholder")));
        assert!(!png_ok(&png_rgba_idat(2, 3, &[])), "empty IDAT");
        assert!(!png_ok(&png_rgba_idat(2, 3, &[0x78])), "1-byte IDAT");
        // Truncated zlib stream (chunk CRCs rebuilt by helper).
        for cut in [2, 5, good.len() / 2, good.len() - 5, good.len() - 1] {
            assert!(
                !png_ok(&png_rgba_idat(2, 3, &good[..cut])),
                "truncated at {cut}"
            );
        }
        // Corrupt Adler-32 trailer.
        let mut bad_adler = good.clone();
        let last = bad_adler.len() - 1;
        bad_adler[last] ^= 0xff;
        assert!(!png_ok(&png_rgba_idat(2, 3, &bad_adler)), "Adler");
        // Trailing garbage after the Adler-32 inside IDAT.
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(
            !png_ok(&png_rgba_idat(2, 3, &trailing)),
            "trailing IDAT byte"
        );
        // Stored-block LEN/NLEN mismatch.
        let mut bad_nlen = good.clone();
        bad_nlen[5] ^= 0xff;
        assert!(!png_ok(&png_rgba_idat(2, 3, &bad_nlen)), "NLEN");
        // Zlib header faults: FCHECK, CM != 8, CINFO > 7, FDICT
        // (PNG forbids preset dictionaries).
        for header in [[0x78, 0x9d], [0x77, 0x09], [0x88, 0x1c], [0x78, 0xbb]] {
            let mut stream = header.to_vec();
            stream.extend_from_slice(&good[2..]);
            assert!(
                !png_ok(&png_rgba_idat(2, 3, &stream)),
                "zlib header {header:02x?}"
            );
        }
        // Reserved DEFLATE block type (BFINAL=1, BTYPE=3).
        let mut reserved = vec![0x78, 0x9c, 0b111];
        reserved.extend_from_slice(&adler32_of(&raw27).to_be_bytes());
        assert!(!png_ok(&png_rgba_idat(2, 3, &reserved)), "reserved BTYPE");
        // Fixed-Huffman faults: distance reaching before the
        // output start, invalid distance symbols 30/31, invalid
        // literal/length symbols 286/287.
        let dist_too_far = fixed_zlib(
            &[FixedOp::Lit(0), FixedOp::Match { len: 26, dist: 2 }],
            &raw27,
        );
        assert!(
            !png_ok(&png_rgba_idat(2, 3, &dist_too_far)),
            "distance too far"
        );
        for dist_symbol in [30, 31] {
            let stream = fixed_zlib(
                &[
                    FixedOp::Lit(0),
                    FixedOp::MatchDistSymbol {
                        len: 26,
                        dist_symbol,
                    },
                ],
                &raw27,
            );
            assert!(
                !png_ok(&png_rgba_idat(2, 3, &stream)),
                "distance symbol {dist_symbol}"
            );
        }
        for symbol in [286, 287] {
            let stream = fixed_zlib(&[FixedOp::LitSymbol(symbol)], &raw27);
            assert!(
                !png_ok(&png_rgba_idat(2, 3, &stream)),
                "literal symbol {symbol}"
            );
        }
        // Corrupt dynamic-Huffman body: flipping an early byte
        // of the 64x64 Python vector must refuse (table, size,
        // filter, or Adler check catches it), as must truncating
        // it mid-stream.
        let dynamic = unhex(
            "78dae5d4675b0d000006d0b7bdebb6f7baedbd7788909d152249a208591989544676465156b6929d51a9105219919151b2958ca221f377dce7fd01e7eb01246515051a3a0626e6d6f6ceeedefe017d070c193e7a5c584454cccc390b1627ae5899b6217dfbcedd39878ee59f2eb874f9caf55bb76b1ed6bd687cfbb1e5db8faedf22efc5a4e4945435750d4d2d6c1c5c3c7c7af4ee3770e88890d08993a74e9f35377ec9b2e4556b376ec9c8dab3ff70ee8933e70b4baedea8bc73ffd1d3fa57ef9a3eb7b6fffc23ea1ee2d2f2ca6a5a7a46424b5b47574fdf9e7dfa0f1a3672ccf8f0c8693366cf5b98b03c65f5ba4d5b33b3f71e389277f2ec85a2d26b37abee3e78fcace1f5fbe62f6d1ddd7f45dd43424641455d5bdfd8cccacec9cdcbaf5760d0e0e05163274c9a121d1b377fd1d2a4d435eb376fdbb16bdfc1a3c74f9dbb585c565e517daff6c9f3976f3e7cfafabdf3d73f51f7f40580bc00319017200ef20224405e8024c80b90027901d2202f4006e405c882bc00399017200ff20214405e8022c80b50027901ca202f4005e40508405e802ac80b50037901ea202f4003e4056882bc002d9017a00df20274405e802ec80bd0037901fa202fc000e4051882bc00239017600cf2024c405e8029c80b1082bc00339017600ef2022c405e8025c80bb0027901d6202fc006e405d882bc003b9017600ff2021c405e8023c80b70027901ce202fc005e405b882bc00379017e00ef2023c405e8027c80bf0027901de202fc007e405f882bc00bfffe695e1d2",
        );
        let mut corrupt = dynamic.clone();
        corrupt[10] ^= 0xff;
        assert!(!png_ok(&png_rgba_idat(64, 64, &corrupt)), "corrupt dynamic");
        assert!(
            !png_ok(&png_rgba_idat(64, 64, &dynamic[..dynamic.len() / 2])),
            "truncated dynamic"
        );
    }

    #[test]
    fn png_idat_size_and_filter_consistency_refused() {
        // Decoded size must match IHDR exactly: one row short,
        // one byte over, and a tiny IDAT expanding far past the
        // 27 bytes a 2x3 RGBA8 image may decode to.
        assert!(!png_ok(&png_rgba_idat(2, 3, &stored_zlib(&vec![0u8; 26]))));
        assert!(!png_ok(&png_rgba_idat(2, 3, &stored_zlib(&vec![0u8; 28]))));
        assert!(!png_ok(&png_rgba_idat(2, 3, &stored_zlib(&[]))));
        let bomb = repeat_zero_zlib(100_000);
        assert!(bomb.len() < 1000, "bomb IDAT stays tiny: {}", bomb.len());
        assert!(!png_ok(&png_rgba_idat(2, 3, &bomb)), "oversize expansion");
        // Bit depth is part of the row size: 27 bytes is right
        // for RGBA8 2x3 but short for RGBA16 (51 bytes).
        assert!(!png_ok(&png_with_idat(
            2,
            3,
            16,
            6,
            0,
            &[&stored_zlib(&vec![0u8; 27])]
        )));
        // Filter bytes outside 0..=4 refuse, first row and later.
        for (at, filter) in [(0usize, 5u8), (9, 255), (18, 6)] {
            let mut raw = vec![0u8; 27];
            raw[at] = filter;
            assert!(
                !png_ok(&png_rgba_idat(2, 3, &stored_zlib(&raw))),
                "filter {filter} at {at}"
            );
        }
        // Interlaced size is the Adam7 total: the non-interlaced
        // 72 bytes and one-over 80 both refuse for 8x8 gray8.
        assert!(!png_ok(&png_with_idat(
            8,
            8,
            8,
            0,
            1,
            &[&stored_zlib(&vec![0u8; 72])]
        )));
        assert!(!png_ok(&png_with_idat(
            8,
            8,
            8,
            0,
            1,
            &[&stored_zlib(&vec![0u8; 80])]
        )));
        // IDAT chunks must be consecutive: an ancillary chunk
        // between two IDATs refuses even though the concatenated
        // zlib stream is valid.
        let stream = stored_zlib(&vec![0u8; 27]);
        let split = png_from_chunks(
            2,
            3,
            8,
            6,
            0,
            &[
                (b"IDAT", stream[..10].to_vec()),
                (b"tEXt", b"Comment\0hi".to_vec()),
                (b"IDAT", stream[10..].to_vec()),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(!png_ok(&split), "non-consecutive IDAT");
        // PLTE after IDAT and a second PLTE refuse.
        let plte_late = png_from_chunks(
            4,
            2,
            8,
            3,
            0,
            &[
                (b"PLTE", vec![0, 0, 0]),
                (b"IDAT", stored_zlib(&vec![0u8; 10])),
                (b"PLTE", vec![1, 1, 1]),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(!png_ok(&plte_late), "PLTE after IDAT");
        let plte_twice = png_from_chunks(
            4,
            2,
            8,
            3,
            0,
            &[
                (b"PLTE", vec![0, 0, 0]),
                (b"PLTE", vec![1, 1, 1]),
                (b"IDAT", stored_zlib(&vec![0u8; 10])),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(!png_ok(&plte_twice), "second PLTE");
        // PLTE on a grayscale image, and a palette with more
        // entries than the bit depth can name, refuse.
        let plte_gray = png_from_chunks(
            2,
            2,
            8,
            0,
            0,
            &[
                (b"PLTE", vec![0, 0, 0]),
                (b"IDAT", stored_zlib(&vec![0u8; 6])),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(!png_ok(&plte_gray), "PLTE on grayscale");
        let plte_too_big = png_from_chunks(
            8,
            1,
            1,
            3,
            0,
            &[
                (b"PLTE", vec![0; 9]),
                (b"IDAT", stored_zlib(&vec![0u8; 2])),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(!png_ok(&plte_too_big), "palette over bit depth");
    }

    #[test]
    fn png_palette_index_after_unfilter_refused() {
        // Indexed 4x1 depth 8, 2-entry palette: index 2 names
        // no palette entry, however it is filtered.
        let plte = (b"PLTE", vec![0, 0, 0, 255, 255, 255]);
        let mk = |raw: &[u8]| {
            png_from_chunks(
                4,
                1,
                8,
                3,
                0,
                &[
                    plte.clone(),
                    (b"IDAT", stored_zlib(raw)),
                    (b"IEND", Vec::new()),
                ],
            )
        };
        assert!(png_ok(&mk(&[0, 0, 1, 1, 0])), "filter 0 in range");
        assert!(!png_ok(&mk(&[0, 0, 1, 2, 0])), "filter 0 index 2");
        // Sub (bpp 1): filtered 0,1,0,0 reconstructs 0,1,1,1;
        // 0,1,1,0 reconstructs 0,1,2,2 — every filtered byte
        // is itself a legal index, only unfiltering exposes it.
        assert!(png_ok(&mk(&[1, 0, 1, 0, 0])), "Sub in range");
        assert!(!png_ok(&mk(&[1, 0, 1, 1, 0])), "Sub index 2");
        // Average: recon[i] = filt + floor((left+up)/2), up=0:
        // 0, 1+0, 1+0 ... choose filt 0,1,1,0 -> 0,1,1,0 valid;
        // filt 1,1,1,0 -> 1,1,1,0 valid; filt 0,1,2,0 -> 0,1,2.
        assert!(png_ok(&mk(&[3, 0, 1, 1, 0])), "Average in range");
        assert!(!png_ok(&mk(&[3, 0, 1, 2, 0])), "Average index 2");
        // Paeth with up=0 predicts left: same shape as Sub.
        assert!(png_ok(&mk(&[4, 0, 1, 0, 0])), "Paeth in range");
        assert!(!png_ok(&mk(&[4, 0, 1, 1, 0])), "Paeth index 2");
        // Up: second row adds the first row byte-wise.
        let mk2 = |raw: &[u8]| {
            png_from_chunks(
                2,
                2,
                8,
                3,
                0,
                &[
                    plte.clone(),
                    (b"IDAT", stored_zlib(raw)),
                    (b"IEND", Vec::new()),
                ],
            )
        };
        assert!(png_ok(&mk2(&[0, 1, 1, 2, 0, 0])), "Up in range");
        assert!(!png_ok(&mk2(&[0, 1, 1, 2, 1, 0])), "Up index 2");
        // Sub-byte depth 2, 2-entry palette: samples 0,1,2,0
        // packed 0b00_01_10_00 refuse; 0,1,1,0 accept. Padding
        // bits past the last pixel (width 3) are ignored.
        let mkd2 = |w: u32, raw: &[u8]| {
            png_from_chunks(
                w,
                1,
                2,
                3,
                0,
                &[
                    plte.clone(),
                    (b"IDAT", stored_zlib(raw)),
                    (b"IEND", Vec::new()),
                ],
            )
        };
        assert!(png_ok(&mkd2(4, &[0, 0b0001_0100])));
        assert!(!png_ok(&mkd2(4, &[0, 0b0001_1000])));
        assert!(png_ok(&mkd2(3, &[0, 0b0001_0011])), "padding ignored");
        // Depth 1 / 4 packing likewise.
        let mkd = |d: u8, raw: &[u8]| {
            png_from_chunks(
                2,
                1,
                d,
                3,
                0,
                &[
                    plte.clone(),
                    (b"IDAT", stored_zlib(raw)),
                    (b"IEND", Vec::new()),
                ],
            )
        };
        assert!(png_ok(&mkd(1, &[0, 0b0100_0000])));
        assert!(png_ok(&mkd(4, &[0, 0x01])));
        assert!(!png_ok(&mkd(4, &[0, 0x02])));
        // Adam7: 8x8 indexed, 1-entry palette, 79 raw bytes;
        // a 1 in the final pass row refuses, all-zero accepts.
        let one = (b"PLTE", vec![9, 9, 9]);
        let raw = vec![0u8; 79];
        let ok = png_from_chunks(
            8,
            8,
            8,
            3,
            1,
            &[
                one.clone(),
                (b"IDAT", stored_zlib(&raw)),
                (b"IEND", Vec::new()),
            ],
        );
        assert!(png_ok(&ok), "Adam7 in range");
        let mut raw = raw;
        let last = raw.len() - 1;
        raw[last] = 1;
        let bad = png_from_chunks(
            8,
            8,
            8,
            3,
            1,
            &[one, (b"IDAT", stored_zlib(&raw)), (b"IEND", Vec::new())],
        );
        assert!(!png_ok(&bad), "Adam7 index past palette");
    }

    #[test]
    fn png_chunk_rules_refused() {
        let idat = || (b"IDAT", stored_zlib(&[0, 0, 0, 0, 0]));
        let iend = || (b"IEND", Vec::new());
        // 1x1 gray8 raw is filter+1 byte; use RGBA helpers via
        // 1x1 colour 6 (filter + 4 bytes) for generic chunks.
        let mk = |chunks: &[(&[u8; 4], Vec<u8>)]| png_from_chunks(1, 1, 8, 6, 0, chunks);
        assert!(png_ok(&mk(&[idat(), iend()])));
        // Unknown critical chunk: a decoder must not ignore it.
        assert!(
            !png_ok(&mk(&[(b"ABCD", vec![1]), idat(), iend()])),
            "unknown critical"
        );
        // Unknown ancillary is ignored; reserved-bit violation
        // (third letter lowercase) is not a legal chunk type.
        assert!(
            png_ok(&mk(&[(b"abCD", vec![1]), idat(), iend()])),
            "unknown ancillary"
        );
        assert!(
            !png_ok(&mk(&[(b"abcD", vec![1]), idat(), iend()])),
            "reserved bit"
        );
        // Singleton ancillary chunks may not repeat, must carry
        // their spec length/values, and colour chunks precede
        // PLTE/IDAT.
        let gama = (b"gAMA", 45455u32.to_be_bytes().to_vec());
        assert!(png_ok(&mk(&[gama.clone(), idat(), iend()])));
        assert!(
            !png_ok(&mk(&[gama.clone(), gama.clone(), idat(), iend()])),
            "dup gAMA"
        );
        assert!(
            !png_ok(&mk(&[(b"gAMA", vec![0, 1]), idat(), iend()])),
            "gAMA length"
        );
        assert!(
            !png_ok(&mk(&[(b"sRGB", vec![4]), idat(), iend()])),
            "sRGB value"
        );
        assert!(png_ok(&mk(&[
            (b"sRGB", vec![0]),
            gama.clone(),
            idat(),
            iend()
        ])));
        assert!(
            !png_ok(&mk(&[(b"cHRM", vec![0; 31]), idat(), iend()])),
            "cHRM length"
        );
        assert!(
            !png_ok(&mk(&[(b"sBIT", vec![8, 8, 8]), idat(), iend()])),
            "sBIT RGBA needs 4"
        );
        assert!(
            !png_ok(&mk(&[(b"sBIT", vec![9, 8, 8, 8]), idat(), iend()])),
            "sBIT over depth"
        );
        assert!(png_ok(&mk(&[(b"sBIT", vec![8, 8, 8, 8]), idat(), iend()])));
        // tRNS is forbidden with an alpha channel; pHYs must
        // precede IDAT and carry a legal unit; tIME fields are
        // calendar-checked.
        assert!(
            !png_ok(&mk(&[(b"tRNS", vec![0; 6]), idat(), iend()])),
            "tRNS on RGBA"
        );
        let phys = vec![0, 0, 0x0e, 0xc2, 0, 0, 0x0e, 0xc2, 1];
        assert!(png_ok(&mk(&[(b"pHYs", phys.clone()), idat(), iend()])));
        assert!(
            !png_ok(&mk(&[idat(), (b"pHYs", phys.clone()), iend()])),
            "pHYs after IDAT"
        );
        let mut bad_unit = phys.clone();
        bad_unit[8] = 2;
        assert!(
            !png_ok(&mk(&[(b"pHYs", bad_unit), idat(), iend()])),
            "pHYs unit"
        );
        let time = |m: u8| vec![0x07, 0xe8, m, 19, 12, 0, 0];
        assert!(png_ok(&mk(&[(b"tIME", time(12)), idat(), iend()])));
        assert!(
            !png_ok(&mk(&[(b"tIME", time(13)), idat(), iend()])),
            "tIME month"
        );
        // Text/profile chunk structure.
        assert!(png_ok(&mk(&[
            (b"tEXt", b"Comment\0hello".to_vec()),
            idat(),
            iend()
        ])));
        assert!(
            !png_ok(&mk(&[(b"tEXt", b"no separator".to_vec()), idat(), iend()])),
            "tEXt null"
        );
        assert!(
            !png_ok(&mk(&[(b"tEXt", b" lead\0x".to_vec()), idat(), iend()])),
            "tEXt keyword"
        );
        assert!(
            !png_ok(&mk(&[
                (b"zTXt", b"Comment\0\x01abc".to_vec()),
                idat(),
                iend()
            ])),
            "zTXt method"
        );
        assert!(
            !png_ok(&mk(&[
                (b"iCCP", b"profile\0\x01abc".to_vec()),
                idat(),
                iend()
            ])),
            "iCCP method"
        );
        let mut iccp = b"profile\0\0".to_vec();
        iccp.extend_from_slice(&stored_zlib(&[0u8; 132]));
        assert!(png_ok(&mk(&[(b"iCCP", iccp), idat(), iend()])));
        // Indexed-image ancillary rules: bKGD/hIST/tRNS are
        // bounded by the palette and follow PLTE.
        let plte = (b"PLTE", vec![0, 0, 0, 255, 255, 255]);
        let iidat = || (b"IDAT", stored_zlib(&[0, 0]));
        let imk = |chunks: &[(&[u8; 4], Vec<u8>)]| png_from_chunks(1, 1, 8, 3, 0, chunks);
        assert!(png_ok(&imk(&[
            plte.clone(),
            (b"bKGD", vec![1]),
            iidat(),
            iend()
        ])));
        assert!(
            !png_ok(&imk(&[plte.clone(), (b"bKGD", vec![2]), iidat(), iend()])),
            "bKGD index"
        );
        assert!(
            !png_ok(&imk(&[(b"bKGD", vec![0]), plte.clone(), iidat(), iend()])),
            "bKGD before PLTE"
        );
        assert!(png_ok(&imk(&[
            plte.clone(),
            (b"hIST", vec![0, 1, 0, 2]),
            iidat(),
            iend()
        ])));
        assert!(
            !png_ok(&imk(&[
                plte.clone(),
                (b"hIST", vec![0, 1]),
                iidat(),
                iend()
            ])),
            "hIST length"
        );
        assert!(png_ok(&imk(&[
            plte.clone(),
            (b"tRNS", vec![0, 128]),
            iidat(),
            iend()
        ])));
        assert!(
            !png_ok(&imk(&[
                plte.clone(),
                (b"tRNS", vec![0, 1, 2]),
                iidat(),
                iend()
            ])),
            "tRNS over palette"
        );
        // Colour chunk after PLTE (suggested palette on RGB).
        let rmk = |chunks: &[(&[u8; 4], Vec<u8>)]| png_from_chunks(1, 1, 8, 2, 0, chunks);
        let ridat = || (b"IDAT", stored_zlib(&[0, 0, 0, 0]));
        assert!(
            !png_ok(&rmk(&[plte.clone(), gama.clone(), ridat(), iend()])),
            "gAMA after PLTE"
        );
        assert!(png_ok(&rmk(&[gama, plte, ridat(), iend()])));
    }

    #[test]
    fn review_notes_hardening() {
        // Drag names: ADS, reserved, trailing dot/space refused.
        for bad in [
            "a.txt:evil",
            "CON",
            "con.txt",
            "COM1",
            "lpt9.log",
            "name.",
            "name ",
        ] {
            assert!(check_drag_name(bad).is_err(), "{bad}");
        }
        for good in ["report.pdf", "COM10.txt", "console.log"] {
            assert!(check_drag_name(good).is_ok(), "{good}");
        }
        // Bidi/format chars in titles refused.
        assert!(check_text("window title", "safe\u{202e}txt.exe", MAX_TITLE_BYTES).is_err());
        // Clipboard payloads validated by format.
        assert!(check_clipboard_payload(ClipboardFormat::Text, b"hi\nthere").is_ok());
        assert!(check_clipboard_payload(ClipboardFormat::Text, b"\x1b[31mred").is_err());
        assert!(check_clipboard_payload(ClipboardFormat::Text, &[0xff, 0xfe]).is_err());
        assert!(check_clipboard_payload(ClipboardFormat::FileList, b"a.txt\nb.pdf").is_ok());
        assert!(check_clipboard_payload(ClipboardFormat::FileList, b"/etc/passwd").is_err());
        assert!(check_clipboard_payload(ClipboardFormat::FileList, b"").is_err());
        let png = test_png(2, 3);
        assert!(check_clipboard_payload(ClipboardFormat::Png, &png).is_ok());
        // Header-only (no IDAT/IEND), bad CRC, trailing bytes,
        // illegal IHDR fields, and a decoded-size bomb refuse.
        assert!(check_clipboard_payload(ClipboardFormat::Png, &png[..33]).is_err());
        let mut bad_crc = png.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xff;
        assert!(check_clipboard_payload(ClipboardFormat::Png, &bad_crc).is_err());
        let mut trailing = png.clone();
        trailing.extend_from_slice(b"junk");
        assert!(check_clipboard_payload(ClipboardFormat::Png, &trailing).is_err());
        let mut bad_depth = test_png(2, 3);
        bad_depth[24] = 3;
        assert!(check_clipboard_payload(ClipboardFormat::Png, &bad_depth).is_err());
        assert!(check_clipboard_payload(ClipboardFormat::Png, &test_png(16384, 16384)).is_err());
        assert!(check_clipboard_payload(ClipboardFormat::Png, b"not a png").is_err());
        // Signature-only and absurd dimensions refused.
        assert!(check_clipboard_payload(ClipboardFormat::Png, b"\x89PNG\r\n\x1a\nrest").is_err());
        let mut huge = png.clone();
        huge[16..20].copy_from_slice(&99999u32.to_be_bytes());
        assert!(check_clipboard_payload(ClipboardFormat::Png, &huge).is_err());
        // Clipboard text is user content: bidi marks allowed
        // (documented decision), control chars still refused.
        assert!(check_clipboard_payload(ClipboardFormat::Text, "a\u{202e}b".as_bytes()).is_ok());
        assert!(check_clipboard_payload(ClipboardFormat::Text, b"a\x1b[31mb").is_err());
        // COM0/LPT0 and stem-with-trailing-space reserved forms.
        for bad in ["COM0", "lpt0.txt", "con .txt", "aux .log"] {
            assert!(check_drag_name(bad).is_err(), "{bad}");
        }
        // Encode refuses what decode would.
        let bad = AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: b"\x1b]8;;http://evil\x07".to_vec(),
        };
        assert!(encode_message(&bad).is_err());
        // HelloAck advertises 0 when guest->host cannot flow.
        let mut session = AgentSession::new();
        let mut pol = policy();
        pol.guest_to_host = false;
        let ack = session
            .accept(
                &hello(caps::CLIPBOARD),
                &pol,
                &FileTransferPolicy::disabled(),
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack,
            AgentMessage::HelloAck {
                clipboard_max_bytes: 0,
                ..
            }
        ));
    }

    fn offer(id: u32, size: u64) -> AgentMessage {
        AgentMessage::FileOffer {
            transfer_id: id,
            guest_to_host: true,
            name: "a.bin".into(),
            size,
            sha256: if size == 0 {
                crate::file_transfer::sha256(b"")
            } else {
                [1u8; 32]
            },
        }
    }

    #[test]
    fn file_offer_hostile_forms_refused_at_codec() {
        // Path instead of a base name, oversize, empty chunk,
        // oversize chunk, chunk ending past the protocol cap.
        let mut bad = offer(1, 5);
        if let AgentMessage::FileOffer { name, .. } = &mut bad {
            *name = "../evil".into();
        }
        assert!(encode_message(&bad).is_err());
        assert!(encode_message(&offer(1, MAX_FILE_BYTES + 1)).is_err());
        assert!(encode_message(&AgentMessage::FileChunk {
            transfer_id: 1,
            offset: 0,
            data: Vec::new(),
        })
        .is_err());
        assert!(encode_message(&AgentMessage::FileChunk {
            transfer_id: 1,
            offset: 0,
            data: vec![0u8; MAX_CHUNK_BYTES + 1],
        })
        .is_err());
        assert!(encode_message(&AgentMessage::FileChunk {
            transfer_id: 1,
            offset: MAX_FILE_BYTES,
            data: vec![0u8; 1],
        })
        .is_err());
        // Hostile wire form: offer size over the cap on decode.
        let mut body = vec![12u8];
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&(MAX_FILE_BYTES + 1).to_le_bytes());
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&5u16.to_le_bytes());
        body.extend_from_slice(b"a.bin");
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        assert!(decode_frame(&frame).unwrap_err().contains("protocol cap"));
    }

    #[test]
    fn session_file_transfer_lifecycle() {
        let pol = policy();
        let files = FileTransferPolicy::permissive();
        let mut session = AgentSession::new();
        session
            .accept(&hello(caps::FILE_TRANSFER), &pol, &files)
            .unwrap();
        // Chunk before offer, and before host accept: refused.
        let chunk = |offset: u64, data: &[u8]| AgentMessage::FileChunk {
            transfer_id: 1,
            offset,
            data: data.to_vec(),
        };
        assert!(session.accept(&chunk(0, b"hi"), &pol, &files).is_err());
        session.accept(&offer(1, 5), &pol, &files).unwrap();
        assert!(session.accept(&chunk(0, b"hi"), &pol, &files).is_err());
        // Duplicate id refused while active.
        assert!(session.accept(&offer(1, 5), &pol, &files).is_err());
        session.accept_file_transfer(1).unwrap();
        assert!(session.accept_file_transfer(1).is_err());
        // Out-of-order and overrun chunks refused; in-order ok.
        assert!(session.accept(&chunk(2, b"llo"), &pol, &files).is_err());
        session.accept(&chunk(0, b"he"), &pol, &files).unwrap();
        assert!(session.accept(&chunk(2, b"llo!"), &pol, &files).is_err());
        // Complete before all bytes: refused, transfer survives.
        assert!(session
            .accept(&AgentMessage::FileComplete { transfer_id: 1 }, &pol, &files)
            .is_err());
        session.accept(&chunk(2, b"llo"), &pol, &files).unwrap();
        session
            .accept(&AgentMessage::FileComplete { transfer_id: 1 }, &pol, &files)
            .unwrap();
        assert_eq!(session.active_transfers(), 0);
        // Abort of an unknown id is a protocol error.
        assert!(session
            .accept(
                &AgentMessage::FileAbort {
                    transfer_id: 99,
                    reason: "x".into()
                },
                &pol,
                &files
            )
            .is_err());
        // Zero-length file: offer, accept, complete, no chunks.
        session.accept(&offer(2, 0), &pol, &files).unwrap();
        session.accept_file_transfer(2).unwrap();
        session
            .accept(&AgentMessage::FileComplete { transfer_id: 2 }, &pol, &files)
            .unwrap();
    }

    #[test]
    fn session_file_policy_and_outbound_replies() {
        let pol = policy();
        // Cap not negotiated.
        let mut session = AgentSession::new();
        session
            .accept(
                &hello(caps::HEARTBEAT),
                &pol,
                &FileTransferPolicy::permissive(),
            )
            .unwrap();
        assert!(session
            .accept(&offer(1, 5), &pol, &FileTransferPolicy::permissive())
            .unwrap_err()
            .contains("not negotiated"));
        // Policy disabled / direction off / oversize / concurrent.
        let mut session = AgentSession::new();
        session
            .accept(
                &hello(caps::FILE_TRANSFER),
                &pol,
                &FileTransferPolicy::disabled(),
            )
            .unwrap();
        assert!(session
            .accept(&offer(1, 5), &pol, &FileTransferPolicy::disabled())
            .unwrap_err()
            .contains("disabled by policy"));
        let mut narrow = FileTransferPolicy::permissive();
        narrow.max_file_bytes = 4;
        narrow.max_concurrent = 1;
        assert!(session.accept(&offer(1, 5), &pol, &narrow).is_err());
        session.accept(&offer(1, 4), &pol, &narrow).unwrap();
        assert!(session
            .accept(&offer(2, 4), &pol, &narrow)
            .unwrap_err()
            .contains("concurrent"));
        // Host->guest offer arriving inbound is host-originated.
        let mut host_offer = offer(3, 4);
        if let AgentMessage::FileOffer { guest_to_host, .. } = &mut host_offer {
            *guest_to_host = false;
        }
        session.abort_file_transfer(1);
        assert!(session.accept(&host_offer, &pol, &narrow).is_err());

        // Outbound (host -> guest) reply validation.
        let files = FileTransferPolicy::permissive();
        session.note_file_offer_sent(7, 3, &files).unwrap();
        // Id collision with the outbound transfer.
        assert!(session.accept(&offer(7, 3), &pol, &files).is_err());
        // Stored before accept/complete refused.
        assert!(session
            .accept(&AgentMessage::FileStored { transfer_id: 7 }, &pol, &files)
            .is_err());
        session
            .accept(&AgentMessage::FileAccept { transfer_id: 7 }, &pol, &files)
            .unwrap();
        assert!(session
            .accept(&AgentMessage::FileAccept { transfer_id: 7 }, &pol, &files)
            .is_err());
        session.note_file_chunk_sent(7, 3).unwrap();
        session.note_file_complete_sent(7).unwrap();
        session
            .accept(&AgentMessage::FileStored { transfer_id: 7 }, &pol, &files)
            .unwrap();
        assert_eq!(session.active_transfers(), 0);
        // Guest abort kills an outbound transfer.
        session.note_file_offer_sent(8, 3, &files).unwrap();
        session
            .accept(
                &AgentMessage::FileAbort {
                    transfer_id: 8,
                    reason: "no room".into(),
                },
                &pol,
                &files,
            )
            .unwrap();
        assert_eq!(session.active_transfers(), 0);
    }

    #[test]
    fn file_resume_codec_round_trip_and_refusals() {
        let msg = AgentMessage::FileResume {
            transfer_id: 9,
            offset: 3,
        };
        let frame = encode_message(&msg).unwrap();
        assert_eq!(frame[4], 18, "file-resume is kind 18");
        assert_eq!(msg.describe(), "file-resume id=9 offset=3");
        assert_eq!(decode_frame(&frame).unwrap().0, msg);
        // Offset == the protocol cap encodes; 0 and past-cap
        // refuse on encode (0 is FileAccept's job).
        assert!(encode_message(&AgentMessage::FileResume {
            transfer_id: 9,
            offset: MAX_FILE_BYTES,
        })
        .is_ok());
        for bad in [0, MAX_FILE_BYTES + 1] {
            assert!(encode_message(&AgentMessage::FileResume {
                transfer_id: 9,
                offset: bad,
            })
            .is_err());
            // Hostile wire form refused on decode too.
            let mut body = vec![18u8];
            body.extend_from_slice(&9u32.to_le_bytes());
            body.extend_from_slice(&bad.to_le_bytes());
            let mut frame = (body.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(&body);
            assert!(decode_frame(&frame).is_err(), "offset {bad}");
        }
        // Trailing and short bodies refused like siblings.
        let mut body = vec![18u8];
        body.extend_from_slice(&9u32.to_le_bytes());
        body.extend_from_slice(&3u64.to_le_bytes());
        body.push(0);
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        assert!(decode_frame(&frame).unwrap_err().contains("trailing"));
        let frame = encode_message(&msg).unwrap();
        assert!(decode_frame(&frame[..frame.len() - 1]).is_err());
    }

    fn resume_session(caps: u32) -> AgentSession {
        let mut session = AgentSession::new();
        session
            .accept(&hello(caps), &policy(), &FileTransferPolicy::permissive())
            .unwrap();
        session
    }

    #[test]
    fn session_file_resume_host_receiver() {
        let pol = policy();
        let files = FileTransferPolicy::permissive();
        // Without FILE_RESUME negotiated, resume is refused and
        // plain accept still works.
        let mut session = resume_session(caps::FILE_TRANSFER);
        session.accept(&offer(1, 5), &pol, &files).unwrap();
        assert!(session
            .resume_file_transfer(1, 3)
            .unwrap_err()
            .contains("not negotiated"));
        session.accept_file_transfer(1).unwrap();

        let mut session = resume_session(caps::FILE_TRANSFER | caps::FILE_RESUME);
        // Unknown id, offset 0, and offset past size refused;
        // the offer survives each refusal.
        assert!(session.resume_file_transfer(99, 1).is_err());
        session.accept(&offer(1, 5), &pol, &files).unwrap();
        assert!(session.resume_file_transfer(1, 0).is_err());
        assert!(session.resume_file_transfer(1, 6).is_err());
        session.resume_file_transfer(1, 3).unwrap();
        // Duplicate resume / accept after resume refused.
        assert!(session.resume_file_transfer(1, 3).is_err());
        assert!(session.accept_file_transfer(1).is_err());
        let chunk = |offset: u64, data: &[u8]| AgentMessage::FileChunk {
            transfer_id: 1,
            offset,
            data: data.to_vec(),
        };
        // Chunks continue from the resume offset, not 0.
        assert!(session.accept(&chunk(0, b"hel"), &pol, &files).is_err());
        // Complete short of the full size refused.
        assert!(session
            .accept(&AgentMessage::FileComplete { transfer_id: 1 }, &pol, &files)
            .is_err());
        session.accept(&chunk(3, b"lo"), &pol, &files).unwrap();
        session
            .accept(&AgentMessage::FileComplete { transfer_id: 1 }, &pol, &files)
            .unwrap();
        assert_eq!(session.active_transfers(), 0);
        // Resume at exactly size: complete with no chunks.
        session.accept(&offer(2, 5), &pol, &files).unwrap();
        session.resume_file_transfer(2, 5).unwrap();
        session
            .accept(&AgentMessage::FileComplete { transfer_id: 2 }, &pol, &files)
            .unwrap();
        // Resume after plain accept refused.
        session.accept(&offer(3, 5), &pol, &files).unwrap();
        session.accept_file_transfer(3).unwrap();
        assert!(session.resume_file_transfer(3, 2).is_err());
    }

    #[test]
    fn session_file_resume_guest_receiver() {
        let pol = policy();
        let files = FileTransferPolicy::permissive();
        let resume = |id: u32, offset: u64| AgentMessage::FileResume {
            transfer_id: id,
            offset,
        };
        // Without FILE_RESUME negotiated, an inbound resume is
        // refused even for a live outbound offer.
        let mut session = resume_session(caps::FILE_TRANSFER);
        session.note_file_offer_sent(7, 5, &files).unwrap();
        assert!(session
            .accept(&resume(7, 2), &pol, &files)
            .unwrap_err()
            .contains("not negotiated"));

        let mut session = resume_session(caps::FILE_TRANSFER | caps::FILE_RESUME);
        // Unknown id refused; wrong direction (the id is an
        // inbound offer, guest is the sender) refused and the
        // inbound transfer is untouched.
        assert!(session.accept(&resume(99, 1), &pol, &files).is_err());
        session.accept(&offer(1, 5), &pol, &files).unwrap();
        assert!(session.accept(&resume(1, 2), &pol, &files).is_err());
        session.resume_file_transfer(1, 2).unwrap();
        session.abort_file_transfer(1);
        // Offset 0 and past size refused; offer survives.
        session.note_file_offer_sent(7, 5, &files).unwrap();
        assert!(session.accept(&resume(7, 0), &pol, &files).is_err());
        assert!(session.accept(&resume(7, 6), &pol, &files).is_err());
        session.accept(&resume(7, 2), &pol, &files).unwrap();
        // Duplicate resume / accept after resume refused.
        assert!(session.accept(&resume(7, 2), &pol, &files).is_err());
        assert!(session
            .accept(&AgentMessage::FileAccept { transfer_id: 7 }, &pol, &files)
            .is_err());
        // Complete before the suffix is sent refused; chunk
        // bookkeeping continues from the resume offset.
        assert!(session.note_file_complete_sent(7).is_err());
        session.note_file_chunk_sent(7, 3).unwrap();
        session.note_file_complete_sent(7).unwrap();
        session
            .accept(&AgentMessage::FileStored { transfer_id: 7 }, &pol, &files)
            .unwrap();
        assert_eq!(session.active_transfers(), 0);
        // Resume at exactly size: complete with no chunks.
        session.note_file_offer_sent(8, 5, &files).unwrap();
        session.accept(&resume(8, 5), &pol, &files).unwrap();
        session.note_file_complete_sent(8).unwrap();
        session
            .accept(&AgentMessage::FileStored { transfer_id: 8 }, &pol, &files)
            .unwrap();
    }

    #[test]
    fn window_control_codec_and_validator() {
        // Kinds 19/20 round-trip and describe stably.
        for (msg, kind, described) in [
            (
                AgentMessage::WindowFocusRequest { id: 7 },
                19u8,
                "window-focus-request id=7",
            ),
            (
                AgentMessage::WindowCloseRequest { id: 7 },
                20u8,
                "window-close-request id=7",
            ),
        ] {
            let frame = encode_message(&msg).unwrap();
            assert_eq!(frame[4], kind);
            assert_eq!(msg.describe(), described);
            assert_eq!(decode_frame(&frame).unwrap().0, msg);
        }
        // Id 0 refused on encode and on the wire.
        for msg in [
            AgentMessage::WindowFocusRequest { id: 0 },
            AgentMessage::WindowCloseRequest { id: 0 },
        ] {
            assert!(encode_message(&msg).unwrap_err().contains("id 0"));
        }
        for kind in [19u8, 20] {
            let mut body = vec![kind];
            body.extend_from_slice(&0u32.to_le_bytes());
            let mut frame = (body.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(&body);
            assert!(decode_frame(&frame).unwrap_err().contains("id 0"));
            // Trailing bytes after a valid id refused too.
            let mut body = vec![kind];
            body.extend_from_slice(&7u32.to_le_bytes());
            body.push(0);
            let mut frame = (body.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(&body);
            assert!(decode_frame(&frame).unwrap_err().contains("trailing"));
        }

        let pol = policy();
        let files = FileTransferPolicy::disabled();
        let focus = AgentMessage::WindowFocusRequest { id: 1 };
        let close = AgentMessage::WindowCloseRequest { id: 1 };
        // Not ready: before hello, and after shutdown.
        let mut session = AgentSession::new();
        assert!(session
            .check_window_control_request(&focus)
            .unwrap_err()
            .contains("ready"));
        session
            .accept(&hello(caps::WINDOWS | caps::WINDOW_CONTROL), &pol, &files)
            .unwrap();
        // Negotiated but the window is not known open yet.
        assert!(session
            .check_window_control_request(&focus)
            .unwrap_err()
            .contains("unknown window id 1"));
        session
            .accept(
                &AgentMessage::WindowOpened {
                    id: 1,
                    title: "App".into(),
                },
                &pol,
                &files,
            )
            .unwrap();
        session.check_window_control_request(&focus).unwrap();
        session.check_window_control_request(&close).unwrap();
        // A request changes no state: still known open, and a
        // non-request kind is refused by this validator.
        assert_eq!(session.open_windows(), 1);
        assert!(session
            .check_window_control_request(&AgentMessage::WindowFocused { id: 1 })
            .is_err());
        // Constructed id 0 refused even in a ready session.
        assert!(session
            .check_window_control_request(&AgentMessage::WindowFocusRequest { id: 0 })
            .unwrap_err()
            .contains("id 0"));
        // Once the guest closes it, requests are unknown again.
        session
            .accept(&AgentMessage::WindowClosed { id: 1 }, &pol, &files)
            .unwrap();
        assert!(session.check_window_control_request(&close).is_err());
        // Inbound requests are host-originated: refused even
        // with the cap negotiated and the window open.
        session
            .accept(
                &AgentMessage::WindowOpened {
                    id: 2,
                    title: "App".into(),
                },
                &pol,
                &files,
            )
            .unwrap();
        assert!(session
            .accept(&AgentMessage::WindowFocusRequest { id: 2 }, &pol, &files)
            .unwrap_err()
            .contains("host-originated"));
        session
            .accept(
                &AgentMessage::Shutdown {
                    reason: "done".into(),
                },
                &pol,
                &files,
            )
            .unwrap();
        assert!(session
            .check_window_control_request(&AgentMessage::WindowFocusRequest { id: 2 })
            .unwrap_err()
            .contains("ready"));

        // WINDOWS alone does not negotiate window control.
        let mut bare = AgentSession::new();
        bare.accept(&hello(caps::WINDOWS), &pol, &files).unwrap();
        bare.accept(
            &AgentMessage::WindowOpened {
                id: 1,
                title: "App".into(),
            },
            &pol,
            &files,
        )
        .unwrap();
        assert!(bare
            .check_window_control_request(&focus)
            .unwrap_err()
            .contains("not negotiated"));
    }
}

#[cfg(test)]
mod proof_kc_tests {
    use super::*;

    fn stored_zlib(raw: &[u8]) -> Vec<u8> {
        let mut a = 1u64;
        let mut b = 0u64;
        for &byte in raw {
            a = (a + u64::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        let mut out = vec![0x78, 0x01, 1];
        out.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        out.extend_from_slice(raw);
        out.extend_from_slice(&(((b as u32) << 16) | a as u32).to_be_bytes());
        out
    }

    fn png(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut all: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
        all.extend_from_slice(chunks);
        for (kind, body) in &all {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(*kind);
            out.extend_from_slice(body);
            let mut crc_input = kind.to_vec();
            crc_input.extend_from_slice(body);
            out.extend_from_slice(&png_crc32(&crc_input).to_be_bytes());
        }
        out
    }

    fn idat_iend() -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![
            (b"IDAT", stored_zlib(&[0, 0, 0, 0, 0])),
            (b"IEND", Vec::new()),
        ]
    }

    #[test]
    fn png_exif_order_and_splt_uniqueness() {
        let exif = (b"eXIf", b"II*\0\x08\0\0\0\0\0\0\0".to_vec());
        let mut chunks = vec![exif.clone()];
        chunks.extend(idat_iend());
        assert!(check_png_payload(&png(&chunks)).is_ok(), "eXIf before IDAT");
        let mut chunks = idat_iend();
        chunks.insert(1, exif);
        assert!(check_png_payload(&png(&chunks)).is_err(), "eXIf after IDAT");
        // sPLT: palette names are unique, and a palette with
        // no entries is not a palette.
        let splt = |name: &[u8]| {
            let mut body = name.to_vec();
            body.push(0);
            body.push(8);
            body.extend_from_slice(&[1, 2, 3, 255, 0, 1]);
            (b"sPLT", body)
        };
        let mut chunks = vec![splt(b"one"), splt(b"two")];
        chunks.extend(idat_iend());
        assert!(check_png_payload(&png(&chunks)).is_ok(), "distinct sPLT");
        let mut chunks = vec![splt(b"one"), splt(b"one")];
        chunks.extend(idat_iend());
        assert!(
            check_png_payload(&png(&chunks)).is_err(),
            "duplicate sPLT name"
        );
        let mut chunks = vec![(b"sPLT", b"empty\0\x08".to_vec())];
        chunks.extend(idat_iend());
        assert!(check_png_payload(&png(&chunks)).is_err(), "empty sPLT");
    }

    #[test]
    fn png_compressed_ancillary_streams_validated() {
        // iCCP / zTXt / compressed iTXt carry zlib streams; a
        // corrupt one is not a validated clipboard image.
        let good_profile = {
            let mut body = b"profile\0\0".to_vec();
            body.extend_from_slice(&stored_zlib(&[0u8; 132]));
            body
        };
        let bad_profile = b"profile\0\0not-a-zlib-stream".to_vec();
        for (body, ok, what) in [
            (good_profile, true, "iCCP valid zlib"),
            (bad_profile, false, "iCCP corrupt zlib"),
        ] {
            let mut chunks = vec![(b"iCCP", body)];
            chunks.extend(idat_iend());
            assert_eq!(check_png_payload(&png(&chunks)).is_ok(), ok, "{what}");
        }
        let ztxt = |payload: &[u8]| {
            let mut body = b"Comment\0\0".to_vec();
            body.extend_from_slice(payload);
            body
        };
        let mut chunks = vec![(b"zTXt", ztxt(&stored_zlib(b"hello")))];
        chunks.extend(idat_iend());
        assert!(check_png_payload(&png(&chunks)).is_ok(), "zTXt valid");
        let mut chunks = vec![(b"zTXt", ztxt(b"garbage!!"))];
        chunks.extend(idat_iend());
        assert!(check_png_payload(&png(&chunks)).is_err(), "zTXt corrupt");
        // zTXt text is Latin-1 printable like tEXt.
        let mut chunks = vec![(b"zTXt", ztxt(&stored_zlib(b"bad\x1b[31m")))];
        chunks.extend(idat_iend());
        assert!(check_png_payload(&png(&chunks)).is_err(), "zTXt escapes");
        let itxt = |payload: &[u8]| {
            let mut body = b"Comment\0\x01\0en\0\0".to_vec();
            body.extend_from_slice(payload);
            body
        };
        let mut chunks = vec![(b"iTXt", itxt(&stored_zlib("héllo".as_bytes())))];
        chunks.extend(idat_iend());
        assert!(
            check_png_payload(&png(&chunks)).is_ok(),
            "iTXt compressed valid"
        );
        let mut chunks = vec![(b"iTXt", itxt(&stored_zlib(&[0xff, 0xfe])))];
        chunks.extend(idat_iend());
        assert!(
            check_png_payload(&png(&chunks)).is_err(),
            "iTXt compressed not UTF-8"
        );
        let mut chunks = vec![(b"iTXt", itxt(b"garbage!!"))];
        chunks.extend(idat_iend());
        assert!(
            check_png_payload(&png(&chunks)).is_err(),
            "iTXt compressed corrupt"
        );
    }

    #[test]
    fn duplicate_drag_and_file_list_names_refused() {
        for names in [
            vec!["a.txt".to_string(), "a.txt".to_string()],
            vec!["Report.pdf".to_string(), "report.PDF".to_string()],
        ] {
            assert!(validate_drag_names(&names).is_err(), "{names:?}");
            assert!(encode_message(&AgentMessage::DragDropOffer {
                guest_to_host: true,
                names,
            })
            .is_err());
        }
        assert!(
            check_clipboard_payload(ClipboardFormat::FileList, b"a.txt\nA.TXT").is_err(),
            "file-list case duplicate"
        );
        assert!(check_clipboard_payload(ClipboardFormat::FileList, b"a.txt\nb.txt").is_ok());
    }

    #[test]
    fn outbound_chunk_bookkeeping_bounds_and_ack_ceiling() {
        let pol = ClipboardPolicy {
            enabled: true,
            host_to_guest: true,
            guest_to_host: true,
            max_bytes: usize::MAX,
        };
        let files = FileTransferPolicy::permissive();
        let mut session = AgentSession::new();
        let ack = session
            .accept(
                &AgentMessage::Hello {
                    version: PROTOCOL_VERSION,
                    agent_name: "agent".into(),
                    caps: caps::FILE_TRANSFER | caps::CLIPBOARD,
                },
                &pol,
                &files,
            )
            .unwrap()
            .unwrap();
        // The advertised ceiling can never exceed a frame.
        assert!(matches!(
            ack,
            AgentMessage::HelloAck { clipboard_max_bytes, .. }
                if (clipboard_max_bytes as usize) <= MAX_FRAME_BYTES
        ));
        assert!(encode_message(&AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::CLIPBOARD,
            clipboard_max_bytes: (MAX_FRAME_BYTES + 1) as u32,
        })
        .is_err());
        // Chunk bookkeeping: empty and over-cap chunks cannot
        // advance an outbound transfer toward complete.
        session.note_file_offer_sent(7, 600_000, &files).unwrap();
        session
            .accept(&AgentMessage::FileAccept { transfer_id: 7 }, &pol, &files)
            .unwrap();
        assert!(session.note_file_chunk_sent(7, 0).is_err(), "empty chunk");
        assert!(
            session
                .note_file_chunk_sent(7, (MAX_CHUNK_BYTES + 1) as u64)
                .is_err(),
            "over-cap chunk"
        );
        assert!(session
            .note_file_chunk_sent(7, MAX_CHUNK_BYTES as u64)
            .is_ok());
    }

    #[test]
    fn proof7_transfer_id_zero_and_forged_hash_refused() {
        // Transfer id 0 is the allocator's skipped sentinel
        // (daemon starts at 1 and wraps past 0); every frame
        // naming it is malformed, like window id 0.
        for msg in [
            AgentMessage::FileOffer {
                transfer_id: 0,
                guest_to_host: true,
                name: "a.bin".into(),
                size: 5,
                sha256: [7u8; 32],
            },
            AgentMessage::FileAccept { transfer_id: 0 },
            AgentMessage::FileChunk {
                transfer_id: 0,
                offset: 0,
                data: b"x".to_vec(),
            },
            AgentMessage::FileComplete { transfer_id: 0 },
            AgentMessage::FileResume {
                transfer_id: 0,
                offset: 1,
            },
        ] {
            assert!(encode_message(&msg).is_err(), "id 0: {}", msg.describe());
        }
        // An all-zero digest is no file's SHA-256, and an empty
        // file's digest is known exactly: both are forged offers
        // that can only fail at store time.
        let offer = |size: u64, sha256: [u8; 32]| AgentMessage::FileOffer {
            transfer_id: 9,
            guest_to_host: true,
            name: "a.bin".into(),
            size,
            sha256,
        };
        assert!(encode_message(&offer(5, [0u8; 32])).is_err(), "zero hash");
        assert!(
            encode_message(&offer(0, [1u8; 32])).is_err(),
            "empty wrong hash"
        );
        assert!(
            encode_message(&offer(0, crate::file_transfer::sha256(b""))).is_ok(),
            "empty correct hash"
        );
        // The host-side note API holds the same id rule.
        let mut session = AgentSession::new();
        let hello = AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "agent".into(),
            caps: caps::KNOWN,
        };
        session
            .accept(
                &hello,
                &ClipboardPolicy {
                    enabled: true,
                    host_to_guest: true,
                    guest_to_host: true,
                    max_bytes: 1024,
                },
                &FileTransferPolicy::permissive(),
            )
            .unwrap();
        assert!(session
            .note_file_offer_sent(0, 5, &FileTransferPolicy::permissive())
            .is_err());
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_cap_dependencies_and_text_spoof_refused() {
        // FILE_RESUME without FILE_TRANSFER and WINDOW_CONTROL
        // without WINDOWS are unusable capabilities: the ack
        // must not advertise them as negotiated.
        let policy = crate::vm::ClipboardPolicy {
            enabled: true,
            host_to_guest: true,
            guest_to_host: true,
            max_bytes: 1024,
        };
        for caps_in in [caps::FILE_RESUME, caps::WINDOW_CONTROL] {
            let mut session = AgentSession::new();
            let hello = AgentMessage::Hello {
                version: PROTOCOL_VERSION,
                agent_name: "agent".into(),
                caps: caps_in,
            };
            let ack = session
                .accept(&hello, &policy, &FileTransferPolicy::disabled())
                .unwrap()
                .unwrap();
            match ack {
                AgentMessage::HelloAck { caps, .. } => {
                    assert_eq!(caps & caps_in, 0, "dependent cap advertised alone")
                }
                other => panic!("expected hello-ack, got {other:?}"),
            }
            assert_eq!(session.negotiated_caps() & caps_in, 0);
        }
        // Zero-width / word-joiner / Arabic letter mark spoof
        // titles like bidi controls do.
        for evil in ["App\u{200b}", "App\u{2060}", "App\u{61c}", "App\u{00ad}"] {
            let bad = AgentMessage::WindowOpened {
                id: 1,
                title: evil.into(),
            };
            assert!(encode_message(&bad).is_err(), "spoof title {evil:?}");
        }
        // Empty agent name and reserved superscript device
        // names (COM¹/LPT² are reserved on modern Win32).
        let bad = AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: String::new(),
            caps: 0,
        };
        assert!(encode_message(&bad).is_err(), "empty agent name");
        for name in ["COM\u{b9}.txt", "lpt\u{b2}", "CONIN$.txt"] {
            assert!(validate_drag_names(&[name.to_string()]).is_err(), "{name}");
        }
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_drag_names_extended_format_and_windows_invalid() {
        for name in [
            "a\u{2028}b.txt",
            "a\u{2029}b.txt",
            "a\u{034f}b.txt",
            "a\u{2061}b.txt",
            "a\u{fe0f}b.txt",
            "a\u{2800}b.txt",
            "a<b>.txt",
            "a|b.txt",
            "a?b.txt",
            "a*b.txt",
            "a\"b.txt",
        ] {
            assert!(
                validate_drag_names(&[name.to_string()]).is_err(),
                "{name:?} accepted"
            );
        }
        assert!(validate_drag_names(&["plain name.txt".to_string()]).is_ok());
    }
}
