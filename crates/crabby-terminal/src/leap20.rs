//! Leap-20: six more terminal subsystems the crate did not have.
//!
//! Leap-15..19 covered copy mode, hints, rectangular ops, HTML
//! export, Win32 input, text sizing, tab stops, query answering,
//! resize/colour-scheme reports, legacy keys, soft fonts, user
//! keys, the locator, media copy, line attributes, VT52, ReGIS,
//! Tektronix, kitty OSC 21, iTerm2 host commands, legacy
//! recordings, DEC hardware, mux passthrough, termcap,
//! DECREQTPARM, DECTST, DECRQUPSS and DECRQDE. What remained is
//! the file-transfer and stored-program ring — the protocols a
//! program (or a `cat`ed log file) can still use to move bytes
//! and stored sequences through the terminal:
//!
//! - [`zmodem`] — ZMODEM framing: hex/binary/CRC-32 headers,
//!   ZDLE escaping, data subpackets with ZCRCx terminators,
//!   ZRINIT capability flags, ZFILE offers, a session state
//!   machine and an accept policy. Nothing is written anywhere;
//!   a file offer is data until a caller with a policy says so.
//! - [`kermit`] — Kermit packets: the three check types
//!   (6-bit, 12-bit, CRC-16), control/8th-bit/repeat quoting,
//!   long packets, `S`-packet parameter negotiation and a
//!   generic-command (`G`) policy gate.
//! - [`dec_macro`] — DECDMAC macro definition
//!   (`DCS Pid ; Pdt ; Penc ! z … ST`) and DECINVM invocation
//!   (`CSI Pid * z`) behind a bounded store and a default-deny
//!   expansion policy: a macro is stored input, the same
//!   injection class as DECUDK user keys (Leap-17).
//! - [`page_format`] — DECSNLS / DECSCPP / DECSLPP page
//!   geometry and the DECCOLM 80/132-column switch, as a
//!   validated state machine with resize/clear plans.
//!   `vt_geometry.rs` owns cursor/margin geometry; page format
//!   is the separate "how big is a page" contract.
//! - [`legacy_osc`] — the xterm/rxvt OSC numbers nothing spoke:
//!   OSC 3 X properties, 13–16/18 mouse/Tektronix colours and
//!   font, 20 background pixmap, 50 font selection (with a real
//!   XLFD parser/matcher) and 51 Emacs shell integration, all
//!   behind a default-deny policy. `host_osc.rs` is
//!   4/9/10/11/12/17/19/22/99/104/777.
//! - [`legacy_encoding`] — in-band file encodings terminals
//!   still meet in logs and mail: uuencode, xxencode, yEnc and
//!   BinHex 4.0 (RLE + fork CRCs), decoded into bounded buffers
//!   with name/mode validation. Decoded bytes are never
//!   executed or written by this module.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is length- and count-capped *before* allocation
//! (pre-allocation is `min(claimed, cap)`, never a claimed
//! length), parameters outside their documented ranges are
//! refused rather than clamped into a different request, forged
//! public-field structs are re-validated at every entry point,
//! products are capped as products, arithmetic is checked or
//! saturating, scans are linear, nothing panics on arbitrary
//! bytes, retained state is bounded, and every `summary` is
//! counts/shape only — file names, macro text, font names and
//! payloads never appear in one.

/// Strict CSI parameter parser with an optional single
pub(crate) fn parse_csi_intermediate(
    bytes: &[u8],
    intermediate: Option<u8>,
    final_byte: u8,
    max_params: usize,
    max_value: u32,
) -> Option<Vec<Option<u32>>> {
    if bytes.len() < 3 || bytes.len() > 128 || max_params > 32 {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'[' || bytes[bytes.len() - 1] != final_byte {
        return None;
    }
    let mut body = &bytes[2..bytes.len() - 1];
    match intermediate {
        Some(mark) => {
            if body.last() != Some(&mark) {
                return None;
            }
            body = &body[..body.len() - 1];
        }
        None => {
            if body.last().is_some_and(|b| (0x20..=0x2f).contains(b)) {
                return None;
            }
        }
    }
    if body
        .first()
        .is_some_and(|b| matches!(b, b'?' | b'>' | b'=' | b'<' | b'!'))
    {
        return None;
    }
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut params: Vec<Option<u32>> = Vec::new();
    for slot in body.split(|b| *b == b';') {
        if params.len() >= max_params {
            return None;
        }
        if slot.is_empty() {
            params.push(None);
            continue;
        }
        if slot.len() > 10 {
            return None;
        }
        let mut value: u32 = 0;
        for digit in slot {
            if !digit.is_ascii_digit() {
                return None;
            }
            value = value
                .checked_mul(10)?
                .checked_add(u32::from(digit - b'0'))?;
            if value > max_value {
                return None;
            }
        }
        params.push(Some(value));
    }
    Some(params)
}

/// Fetch parameter `index`, substituting `default` for a
pub(crate) fn param_or(params: &[Option<u32>], index: usize, default: u32) -> u32 {
    params.get(index).copied().flatten().unwrap_or(default)
}

/// Strip `ESC P … ESC \` (DCS … ST) framing, returning the
pub(crate) fn dcs_payload(bytes: &[u8], max_bytes: usize) -> Option<&[u8]> {
    if bytes.len() < 4 || bytes.len() > max_bytes {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b'P' {
        return None;
    }
    if bytes[bytes.len() - 2] != 0x1b || bytes[bytes.len() - 1] != b'\\' {
        return None;
    }
    Some(&bytes[2..bytes.len() - 2])
}

/// Strip `ESC ] …` OSC framing terminated by BEL or ST,
pub(crate) fn osc_payload(bytes: &[u8], max_bytes: usize) -> Option<&[u8]> {
    if bytes.len() < 3 || bytes.len() > max_bytes {
        return None;
    }
    if bytes[0] != 0x1b || bytes[1] != b']' {
        return None;
    }
    if bytes[bytes.len() - 1] == 0x07 {
        return Some(&bytes[2..bytes.len() - 1]);
    }
    if bytes.len() >= 4 && bytes[bytes.len() - 2] == 0x1b && bytes[bytes.len() - 1] == b'\\' {
        return Some(&bytes[2..bytes.len() - 2]);
    }
    None
}

/// Value of one hex digit, either case.
pub(crate) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// CRC-16/CCITT (poly 0x1021, init 0, no reflection, no final
pub(crate) fn crc16_ccitt(data: &[u8], mut crc: u16) -> u16 {
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// CRC-32 (IEEE 802.3, reflected poly 0xEDB88320, init/xorout
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xffff_ffff
}

/// Validate a peer-supplied file name for *display/offer*
pub(crate) fn valid_offer_name(name: &[u8], max_len: usize) -> bool {
    if name.is_empty() || name.len() > max_len {
        return false;
    }
    if name[0] == b'.' || name[0] == b'-' {
        return false;
    }
    if name.windows(2).any(|w| w == b"..") {
        return false;
    }
    name.iter()
        .all(|&b| (0x21..=0x7e).contains(&b) && b != b'/' && b != b'\\' && b != b':')
}

pub mod zmodem {
    //! ZMODEM framing and session model.
    //!
    //! ZMODEM is how `rz`/`sz` still move files through SSH
    //! sessions and serial consoles, and its initiation string
    //! (`**` ZDLE `B` + hex header) is exactly what a hostile
    //! log file prints to make a terminal offer to receive a
    //! file. This module models the wire format and the
    //! session state machine; it never opens a file. A
    //! [`FileOffer`] becomes bytes on disk only if a caller
    //! outside this module applies an [`AcceptPolicy`] and
    //! writes them itself.
    //!
    //! Wire facts implemented here: `ZPAD` `*`, `ZDLE` CAN
    use super::{crc16_ccitt, crc32_ieee, hex_val, valid_offer_name};

    /// `ZPAD`: header pad byte (`*`).
    pub const ZPAD: u8 = 0x2a;
    /// `ZDLE`: escape byte (CAN, 0x18).
    pub const ZDLE: u8 = 0x18;
    /// Largest header accepted, framing included.
    pub const MAX_HEADER_BYTES: usize = 64;
    /// Largest data subpacket accepted (escaped form). Real
    pub const MAX_SUBPACKET_BYTES: usize = 32 * 1024;
    /// Largest decoded subpacket data retained.
    pub const MAX_SUBPACKET_DATA: usize = 16 * 1024;
    /// Longest file name in a ZFILE offer.
    pub const MAX_NAME_LEN: usize = 255;
    /// Largest stream chunk the initiation scanner examines.
    pub const MAX_SCAN_BYTES: usize = 256 * 1024;
    /// Initiation hits retained per scan.
    pub const MAX_SCAN_HITS: usize = 64;
    /// Consecutive errors before the session plan aborts.
    pub const MAX_ERRORS: u32 = 10;

    /// ZMODEM frame types (the header's first body byte).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum FrameType {
        /// 0: request receive init (sender → receiver).
        Zrqinit,
        /// 1: receive init + capabilities.
        Zrinit,
        /// 2: send init (attn string follows).
        Zsinit,
        /// 3: acknowledge.
        Zack,
        /// 4: file offer (info subpacket follows).
        Zfile,
        /// 5: skip this file.
        Zskip,
        /// 6: last packet was garbled.
        Znak,
        /// 7: abort batch.
        Zabort,
        /// 8: finish session.
        Zfin,
        /// 9: resume from position.
        Zrpos,
        /// 10: data subpackets follow from position.
        Zdata,
        /// 11: end of file at position.
        Zeof,
        /// 12: fatal file error.
        Zferr,
        /// 13: request file CRC.
        Zcrc,
        /// 14: challenge (echo position).
        Zchallenge,
        /// 15: complete.
        Zcompl,
        /// 16: cancel.
        Zcan,
        /// 17: free byte count on receiver.
        Zfreecnt,
        /// 18: command (subpacket follows).
        Zcommand,
        /// 19: data to stderr.
        Zstderr,
    }

    impl FrameType {
        /// Decode a wire type byte; values above 19 refuse.
        pub fn from_byte(b: u8) -> Option<Self> {
            Some(match b {
                0 => Self::Zrqinit,
                1 => Self::Zrinit,
                2 => Self::Zsinit,
                3 => Self::Zack,
                4 => Self::Zfile,
                5 => Self::Zskip,
                6 => Self::Znak,
                7 => Self::Zabort,
                8 => Self::Zfin,
                9 => Self::Zrpos,
                10 => Self::Zdata,
                11 => Self::Zeof,
                12 => Self::Zferr,
                13 => Self::Zcrc,
                14 => Self::Zchallenge,
                15 => Self::Zcompl,
                16 => Self::Zcan,
                17 => Self::Zfreecnt,
                18 => Self::Zcommand,
                19 => Self::Zstderr,
                _ => return None,
            })
        }

        /// The wire type byte.
        pub fn to_byte(self) -> u8 {
            self as u8
        }
    }

    /// How a header was framed on the wire.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum HeaderKind {
        /// `ZBIN`: binary body, CRC-16.
        Binary,
        /// `ZHEX`: hex body, CRC-16, CR LF trailer.
        Hex,
        /// `ZBIN32`: binary body, CRC-32.
        Binary32,
    }

    /// One decoded header: frame type + four flag/position
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Header {
        /// Frame type.
        pub frame: FrameType,
        /// Flag/position bytes P0..P3 (position is
        pub flags: [u8; 4],
        /// Framing the header arrived in.
        pub kind: HeaderKind,
    }

    impl Header {
        /// The 32-bit position field (ZRPOS/ZDATA/ZEOF/ZACK).
        pub fn position(&self) -> u32 {
            u32::from_le_bytes(self.flags)
        }

        /// Build a header carrying a position.
        pub fn with_position(frame: FrameType, position: u32, kind: HeaderKind) -> Self {
            Self {
                frame,
                flags: position.to_le_bytes(),
                kind,
            }
        }
    }

    /// True for bytes ZDLE escaping must encode: CAN itself,
    fn needs_escape(b: u8) -> bool {
        matches!(b, 0x10 | 0x11 | 0x13 | 0x18 | 0x90 | 0x91 | 0x93)
    }

    /// ZDLE-escape `data` for the wire. Output is at most
    pub fn zdle_escape(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len().saturating_mul(2).min(64 * 1024));
        for &b in data {
            match b {
                0x7f => out.extend_from_slice(&[ZDLE, b'l']), // ZRUB0
                0xff => out.extend_from_slice(&[ZDLE, b'm']), // ZRUB1
                _ if needs_escape(b) => out.extend_from_slice(&[ZDLE, b ^ 0x40]),
                _ => out.push(b),
            }
        }
        out
    }

    /// Outcome of unescaping a run of wire bytes.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Unescape {
        /// Clean data, no subpacket terminator seen.
        Data(Vec<u8>),
        /// Data ended at a `ZCRCx` terminator; the bytes after
        Terminated {
            /// Decoded data before the terminator.
            data: Vec<u8>,
            /// Which terminator ended the subpacket.
            end: SubpacketEnd,
            /// Wire bytes consumed, terminator included.
            consumed: usize,
        },
    }

    /// Data-subpacket terminators (`ZDLE` + this byte).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SubpacketEnd {
        /// `ZCRCE` `h`: end of frame, no ACK needed.
        EndFrame,
        /// `ZCRCG` `i`: frame continues, no ACK.
        ContinueNoAck,
        /// `ZCRCQ` `j`: frame continues, ACK requested.
        ContinueAck,
        /// `ZCRCW` `k`: end of frame, ACK requested.
        EndFrameAck,
    }

    impl SubpacketEnd {
        fn from_byte(b: u8) -> Option<Self> {
            Some(match b {
                b'h' => Self::EndFrame,
                b'i' => Self::ContinueNoAck,
                b'j' => Self::ContinueAck,
                b'k' => Self::EndFrameAck,
                _ => return None,
            })
        }

        fn to_byte(self) -> u8 {
            match self {
                Self::EndFrame => b'h',
                Self::ContinueNoAck => b'i',
                Self::ContinueAck => b'j',
                Self::EndFrameAck => b'k',
            }
        }

        /// Whether the sender expects a ZACK after this
        pub fn wants_ack(self) -> bool {
            matches!(self, Self::ContinueAck | Self::EndFrameAck)
        }

        /// Whether more subpackets follow in this frame.
        pub fn continues(self) -> bool {
            matches!(self, Self::ContinueNoAck | Self::ContinueAck)
        }
    }

    /// Unescape wire bytes, stopping at a subpacket terminator
    pub fn zdle_unescape(wire: &[u8]) -> Option<Unescape> {
        if wire.len() > MAX_SUBPACKET_BYTES {
            return None;
        }
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < wire.len() {
            let b = wire[i];
            if b != ZDLE {
                if needs_escape(b) {
                    return None;
                }
                if out.len() >= MAX_SUBPACKET_DATA {
                    return None;
                }
                out.push(b);
                i += 1;
                continue;
            }
            let esc = *wire.get(i + 1)?;
            match esc {
                b'l' | b'm' => {
                    if out.len() >= MAX_SUBPACKET_DATA {
                        return None;
                    }
                    out.push(if esc == b'l' { 0x7f } else { 0xff });
                    i += 2;
                }
                _ => {
                    if let Some(end) = SubpacketEnd::from_byte(esc) {
                        return Some(Unescape::Terminated {
                            data: out,
                            end,
                            consumed: i + 2,
                        });
                    }
                    let raw = esc ^ 0x40;
                    if !needs_escape(raw) && raw != 0x0d && raw != 0x8d {
                        return None;
                    }
                    if out.len() >= MAX_SUBPACKET_DATA {
                        return None;
                    }
                    out.push(raw);
                    i += 2;
                }
            }
        }
        Some(Unescape::Data(out))
    }

    /// Parse one complete header (exact framing, nothing
    pub fn parse_header(bytes: &[u8]) -> Option<Header> {
        if bytes.len() < 4 || bytes.len() > MAX_HEADER_BYTES {
            return None;
        }
        // ZPAD [ZPAD] ZDLE kind …
        let mut i = 0usize;
        if bytes[i] != ZPAD {
            return None;
        }
        while i < bytes.len() && bytes[i] == ZPAD {
            i += 1;
            if i > 2 {
                return None;
            }
        }
        if bytes.get(i) != Some(&ZDLE) {
            return None;
        }
        let kind_byte = *bytes.get(i + 1)?;
        let rest = &bytes[i + 2..];
        match kind_byte {
            b'B' => parse_hex_header(rest),
            b'A' => parse_binary_header(rest, HeaderKind::Binary),
            b'C' => parse_binary_header(rest, HeaderKind::Binary32),
            _ => None,
        }
    }

    fn parse_hex_header(rest: &[u8]) -> Option<Header> {
        // 14 hex chars (type, 4 flags, CRC-16 hi/lo) + CR LF [XON]
        if rest.len() != 16 && rest.len() != 17 {
            return None;
        }
        if rest[14] != b'\r' || rest[15] != b'\n' {
            return None;
        }
        if rest.len() == 17 && rest[16] != 0x11 {
            return None;
        }
        let mut body = [0u8; 7];
        for (n, slot) in body.iter_mut().enumerate() {
            *slot = (hex_val(rest[2 * n])? << 4) | hex_val(rest[2 * n + 1])?;
        }
        let crc = crc16_ccitt(&body[..5], 0);
        if body[5] != (crc >> 8) as u8 || body[6] != crc as u8 {
            return None;
        }
        Some(Header {
            frame: FrameType::from_byte(body[0])?,
            flags: [body[1], body[2], body[3], body[4]],
            kind: HeaderKind::Hex,
        })
    }

    fn parse_binary_header(rest: &[u8], kind: HeaderKind) -> Option<Header> {
        let data = match zdle_unescape(rest)? {
            Unescape::Data(d) => d,
            Unescape::Terminated { .. } => return None,
        };
        match kind {
            HeaderKind::Binary => {
                if data.len() != 7 {
                    return None;
                }
                let crc = crc16_ccitt(&data[..5], 0);
                if data[5] != (crc >> 8) as u8 || data[6] != crc as u8 {
                    return None;
                }
            }
            HeaderKind::Binary32 => {
                if data.len() != 9 {
                    return None;
                }
                let crc = crc32_ieee(&data[..5]);
                if data[5..9] != crc.to_le_bytes() {
                    return None;
                }
            }
            HeaderKind::Hex => return None,
        }
        Some(Header {
            frame: FrameType::from_byte(data[0])?,
            flags: [data[1], data[2], data[3], data[4]],
            kind,
        })
    }

    /// Encode a header in the requested framing. Hex form is
    pub fn encode_header(header: &Header) -> Vec<u8> {
        let mut body = [0u8; 5];
        body[0] = header.frame.to_byte();
        body[1..5].copy_from_slice(&header.flags);
        match header.kind {
            HeaderKind::Hex => {
                let crc = crc16_ccitt(&body, 0);
                let mut full = [0u8; 7];
                full[..5].copy_from_slice(&body);
                full[5] = (crc >> 8) as u8;
                full[6] = crc as u8;
                let mut out = vec![ZPAD, ZPAD, ZDLE, b'B'];
                for b in full {
                    out.push(b"0123456789abcdef"[usize::from(b >> 4)]);
                    out.push(b"0123456789abcdef"[usize::from(b & 0x0f)]);
                }
                out.extend_from_slice(b"\r\n\x11");
                out
            }
            HeaderKind::Binary => {
                let crc = crc16_ccitt(&body, 0);
                let mut full = Vec::with_capacity(7);
                full.extend_from_slice(&body);
                full.push((crc >> 8) as u8);
                full.push(crc as u8);
                let mut out = vec![ZPAD, ZDLE, b'A'];
                out.extend_from_slice(&zdle_escape(&full));
                out
            }
            HeaderKind::Binary32 => {
                let crc = crc32_ieee(&body);
                let mut full = Vec::with_capacity(9);
                full.extend_from_slice(&body);
                full.extend_from_slice(&crc.to_le_bytes());
                let mut out = vec![ZPAD, ZDLE, b'C'];
                out.extend_from_slice(&zdle_escape(&full));
                out
            }
        }
    }

    /// The cancel sequence: eight CANs and eight backspaces.
    pub fn cancel_sequence() -> [u8; 16] {
        [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 8, 8, 8, 8, 8, 8, 8, 8,
        ]
    }

    /// True when `bytes` contains a cancel run (≥5 CANs in a
    pub fn contains_cancel(bytes: &[u8]) -> bool {
        let mut run = 0usize;
        for &b in bytes.iter().take(MAX_SCAN_BYTES) {
            if b == ZDLE {
                run += 1;
                if run >= 5 {
                    return true;
                }
            } else {
                run = 0;
            }
        }
        false
    }

    /// One decoded data subpacket.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Subpacket {
        /// Decoded data.
        pub data: Vec<u8>,
        /// Terminator that ended it.
        pub end: SubpacketEnd,
        /// Whether a CRC-32 (vs CRC-16) protected it.
        pub crc32: bool,
    }

    /// Parse one complete data subpacket: escaped data,
    pub fn parse_subpacket(wire: &[u8], crc32: bool) -> Option<Subpacket> {
        let (data, end, consumed) = match zdle_unescape(wire)? {
            Unescape::Terminated {
                data,
                end,
                consumed,
            } => (data, end, consumed),
            Unescape::Data(_) => return None,
        };
        let crc_wire = &wire[consumed..];
        let crc_bytes = match zdle_unescape(crc_wire)? {
            Unescape::Data(d) => d,
            Unescape::Terminated { .. } => return None,
        };
        if crc32 {
            if crc_bytes.len() != 4 || crc_bytes[..] != crc32_ieee(&data).to_le_bytes() {
                return None;
            }
        } else {
            // CRC-16 covers data plus the terminator byte.
            let mut crc = crc16_ccitt(&data, 0);
            crc = crc16_ccitt(&[end.to_byte()], crc);
            if crc_bytes.len() != 2 || crc_bytes[0] != (crc >> 8) as u8 || crc_bytes[1] != crc as u8
            {
                return None;
            }
        }
        Some(Subpacket { data, end, crc32 })
    }

    /// Encode one data subpacket. Refuses data past
    pub fn encode_subpacket(data: &[u8], end: SubpacketEnd, crc32: bool) -> Option<Vec<u8>> {
        if data.len() > MAX_SUBPACKET_DATA {
            return None;
        }
        let mut out = zdle_escape(data);
        out.extend_from_slice(&[ZDLE, end.to_byte()]);
        if crc32 {
            out.extend_from_slice(&zdle_escape(&crc32_ieee(data).to_le_bytes()));
        } else {
            let mut crc = crc16_ccitt(data, 0);
            crc = crc16_ccitt(&[end.to_byte()], crc);
            out.extend_from_slice(&zdle_escape(&[(crc >> 8) as u8, crc as u8]));
        }
        Some(out)
    }

    /// ZRINIT capability flags (ZF0, the last flag byte).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ReceiverCaps {
        /// CANFDX: full duplex.
        pub full_duplex: bool,
        /// CANOVIO: can overlap disk I/O.
        pub overlap_io: bool,
        /// CANBRK: can send break.
        pub can_break: bool,
        /// CANCRY: encryption available (never honoured here).
        pub encryption: bool,
        /// CANLZW: compression available (never honoured here).
        pub compression: bool,
        /// CANFC32: CRC-32 frames supported.
        pub crc32: bool,
        /// ESCCTL: sender must escape all control chars.
        pub escape_controls: bool,
        /// ESC8: sender must escape 8th-bit chars.
        pub escape_8bit: bool,
        /// Receiver buffer size (first two flag bytes, LE);
        pub buffer_size: u16,
    }

    impl ReceiverCaps {
        /// Decode from a ZRINIT header; other frames refuse.
        pub fn from_header(header: &Header) -> Option<Self> {
            if header.frame != FrameType::Zrinit {
                return None;
            }
            let zf0 = header.flags[3];
            Some(Self {
                full_duplex: zf0 & 0x01 != 0,
                overlap_io: zf0 & 0x02 != 0,
                can_break: zf0 & 0x04 != 0,
                encryption: zf0 & 0x08 != 0,
                compression: zf0 & 0x10 != 0,
                crc32: zf0 & 0x20 != 0,
                escape_controls: zf0 & 0x40 != 0,
                escape_8bit: zf0 & 0x80 != 0,
                buffer_size: u16::from_le_bytes([header.flags[0], header.flags[1]]),
            })
        }

        /// Encode as a ZRINIT header in the given framing.
        pub fn to_header(&self, kind: HeaderKind) -> Header {
            let mut zf0 = 0u8;
            for (bit, on) in [
                (0x01, self.full_duplex),
                (0x02, self.overlap_io),
                (0x04, self.can_break),
                (0x08, self.encryption),
                (0x10, self.compression),
                (0x20, self.crc32),
                (0x40, self.escape_controls),
                (0x80, self.escape_8bit),
            ] {
                if on {
                    zf0 |= bit;
                }
            }
            let buf = self.buffer_size.to_le_bytes();
            Header {
                frame: FrameType::Zrinit,
                flags: [buf[0], buf[1], 0, zf0],
                kind,
            }
        }
    }

    /// A parsed ZFILE offer: the info subpacket's name and
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FileOffer {
        /// Base name only — separators refuse the whole offer.
        pub name: String,
        /// Declared size in bytes, if sent.
        pub size: Option<u64>,
        /// Modification time (seconds since epoch, octal on
        pub mtime: Option<u64>,
        /// Unix mode (octal on the wire), if sent. Setuid /
        pub mode: Option<u32>,
        /// Files remaining in the batch, if sent.
        pub files_remaining: Option<u32>,
        /// Bytes remaining in the batch, if sent.
        pub bytes_remaining: Option<u64>,
    }

    /// Parse a ZFILE info subpacket payload:
    pub fn parse_file_offer(data: &[u8]) -> Option<FileOffer> {
        if data.len() > MAX_SUBPACKET_DATA {
            return None;
        }
        let nul = data.iter().position(|&b| b == 0)?;
        let name_bytes = &data[..nul];
        if !valid_offer_name(name_bytes, MAX_NAME_LEN) {
            return None;
        }
        let name = std::str::from_utf8(name_bytes).ok()?.to_string();
        let rest = &data[nul + 1..];
        let mut fields = rest.split(|&b| b == b' ').filter(|f| !f.is_empty());
        let mut next_num = |radix: u32| -> Option<Option<u64>> {
            match fields.next() {
                None => Some(None),
                Some(f) => {
                    if f.len() > 20 {
                        return None;
                    }
                    let text = std::str::from_utf8(f).ok()?;
                    u64::from_str_radix(text, radix).ok().map(Some)
                }
            }
        };
        let size = next_num(10)?;
        let mtime = next_num(8)?;
        let mode_raw = next_num(8)?;
        let _serial = next_num(10)?;
        let files = next_num(10)?;
        let bytes = next_num(10)?;
        if fields.next().is_some() {
            return None;
        }
        let mode = match mode_raw {
            None => None,
            Some(m) => {
                if m > 0o177777 {
                    return None;
                }
                Some((m as u32) & 0o777)
            }
        };
        let files_remaining = match files {
            None => None,
            Some(f) => Some(u32::try_from(f).ok()?),
        };
        Some(FileOffer {
            name,
            size,
            mtime,
            mode,
            files_remaining,
            bytes_remaining: bytes,
        })
    }

    /// Whether a receiver should accept a file offer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OfferDecision {
        /// Accept; reply ZRPOS with the resume offset.
        Accept {
            /// Byte offset to resume from (0 = fresh).
            resume_from: u32,
        },
        /// Skip this file (ZSKIP); batch continues.
        Skip,
        /// Refuse the batch (ZABORT / cancel sequence).
        Abort,
    }

    /// Receiver accept policy. Default refuses everything:
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AcceptPolicy {
        /// Master switch; false refuses every offer.
        pub allow_receive: bool,
        /// Largest declared size accepted; unknown size is
        pub max_file_bytes: Option<u64>,
        /// Whether an existing file may be resumed/overwritten.
        pub allow_existing: bool,
    }

    impl Default for AcceptPolicy {
        fn default() -> Self {
            Self {
                allow_receive: false,
                max_file_bytes: None,
                allow_existing: false,
            }
        }
    }

    impl AcceptPolicy {
        /// Decide one offer. `existing_len` is the length of a
        pub fn decide(&self, offer: &FileOffer, existing_len: Option<u64>) -> OfferDecision {
            if !valid_offer_name(offer.name.as_bytes(), MAX_NAME_LEN) {
                return OfferDecision::Abort;
            }
            if offer.mode.is_some_and(|m| m & !0o777 != 0) {
                return OfferDecision::Abort;
            }
            if !self.allow_receive {
                return OfferDecision::Skip;
            }
            if let Some(cap) = self.max_file_bytes {
                match offer.size {
                    Some(size) if size <= cap => {}
                    _ => return OfferDecision::Skip,
                }
            }
            match existing_len {
                None => OfferDecision::Accept { resume_from: 0 },
                Some(_) if !self.allow_existing => OfferDecision::Skip,
                Some(len) => {
                    let resume = match offer.size {
                        Some(size) if len < size => len,
                        _ => 0,
                    };
                    match u32::try_from(resume) {
                        Ok(resume_from) => OfferDecision::Accept { resume_from },
                        Err(_) => OfferDecision::Skip,
                    }
                }
            }
        }
    }

    /// One initiation hit in a scanned stream.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct InitiationHit {
        /// Byte offset of the hit in the scanned chunk.
        pub offset: usize,
        /// The header that was found, if it decoded.
        pub header: Option<Header>,
        /// True for the bare `rz\r` receiver prompt shape.
        pub rz_prompt: bool,
    }

    /// Scan a stream chunk for ZMODEM initiation: hex headers
    pub fn scan_initiation(bytes: &[u8]) -> Vec<InitiationHit> {
        let bytes = &bytes[..bytes.len().min(MAX_SCAN_BYTES)];
        let mut hits = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() && hits.len() < MAX_SCAN_HITS {
            if bytes[i] == ZPAD
                && bytes.get(i + 1) == Some(&ZPAD)
                && bytes.get(i + 2) == Some(&ZDLE)
                && bytes.get(i + 3) == Some(&b'B')
            {
                // Hex header is 4 + 14 + CR LF [+ XON] bytes.
                let mut header = None;
                for len in [21usize, 20] {
                    if let Some(slice) = bytes.get(i..i + len) {
                        if let Some(h) = parse_header(slice) {
                            header = Some(h);
                            break;
                        }
                    }
                }
                hits.push(InitiationHit {
                    offset: i,
                    header,
                    rz_prompt: false,
                });
                i += 4;
                continue;
            }
            if bytes[i] == b'r'
                && bytes.get(i + 1) == Some(&b'z')
                && matches!(bytes.get(i + 2), Some(b'\r') | Some(b'\n'))
                && (i == 0 || matches!(bytes[i - 1], b'\n' | b'\r'))
            {
                hits.push(InitiationHit {
                    offset: i,
                    header: None,
                    rz_prompt: true,
                });
                i += 2;
                continue;
            }
            i += 1;
        }
        hits
    }

    /// Session phase for the receiver-side state machine.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Phase {
        /// No session.
        Idle,
        /// ZRQINIT seen; ZRINIT sent, awaiting ZFILE/ZFIN.
        AwaitFile,
        /// Offer accepted; data subpackets expected.
        Receiving,
        /// ZEOF seen; awaiting next ZFILE or ZFIN.
        AwaitNext,
        /// ZFIN exchanged; session over.
        Finished,
        /// Aborted (error cap, ZABORT, cancel).
        Aborted,
    }

    /// What the session layer should do next.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Action {
        /// Send this header.
        Send(Header),
        /// Send the cancel sequence and stop.
        Cancel,
        /// Nothing to send; keep reading.
        Wait,
        /// Session complete; return to terminal mode.
        Done,
    }

    /// Receiver session state. Pure: feed headers and
    #[derive(Clone, Debug)]
    pub struct ReceiverSession {
        phase: Phase,
        policy: AcceptPolicy,
        caps: ReceiverCaps,
        expected_pos: u64,
        declared_size: Option<u64>,
        errors: u32,
        files_done: u32,
        bytes_done: u64,
    }

    impl ReceiverSession {
        /// New idle session with the given policy and caps.
        pub fn new(policy: AcceptPolicy, caps: ReceiverCaps) -> Self {
            Self {
                phase: Phase::Idle,
                policy,
                caps,
                expected_pos: 0,
                declared_size: None,
                errors: 0,
                files_done: 0,
                bytes_done: 0,
            }
        }

        /// Current phase.
        pub fn phase(&self) -> Phase {
            self.phase
        }

        /// Files completed this session.
        pub fn files_done(&self) -> u32 {
            self.files_done
        }

        /// Payload bytes accepted this session.
        pub fn bytes_done(&self) -> u64 {
            self.bytes_done
        }

        fn fail(&mut self) -> Action {
            self.errors = self.errors.saturating_add(1);
            if self.errors >= MAX_ERRORS {
                self.phase = Phase::Aborted;
                Action::Cancel
            } else {
                Action::Send(Header::with_position(FrameType::Znak, 0, HeaderKind::Hex))
            }
        }

        /// Feed one header. `offer`/`existing_len` are consulted
        pub fn on_header(
            &mut self,
            header: &Header,
            offer: Option<&FileOffer>,
            existing_len: Option<u64>,
        ) -> Action {
            match header.frame {
                FrameType::Zcan | FrameType::Zabort => {
                    self.phase = Phase::Aborted;
                    Action::Done
                }
                FrameType::Zrqinit if matches!(self.phase, Phase::Idle | Phase::AwaitNext) => {
                    self.phase = Phase::AwaitFile;
                    Action::Send(self.caps.to_header(HeaderKind::Hex))
                }
                FrameType::Zfile if self.phase == Phase::AwaitFile => {
                    let Some(offer) = offer else {
                        return self.fail();
                    };
                    match self.policy.decide(offer, existing_len) {
                        OfferDecision::Accept { resume_from } => {
                            self.phase = Phase::Receiving;
                            self.expected_pos = u64::from(resume_from);
                            self.declared_size = offer.size;
                            Action::Send(Header::with_position(
                                FrameType::Zrpos,
                                resume_from,
                                HeaderKind::Hex,
                            ))
                        }
                        OfferDecision::Skip => Action::Send(Header::with_position(
                            FrameType::Zskip,
                            0,
                            HeaderKind::Hex,
                        )),
                        OfferDecision::Abort => {
                            self.phase = Phase::Aborted;
                            Action::Cancel
                        }
                    }
                }
                FrameType::Zdata if self.phase == Phase::Receiving => {
                    if u64::from(header.position()) != self.expected_pos {
                        // Out-of-sync sender: ask for our position.
                        let pos = u32::try_from(self.expected_pos).unwrap_or(u32::MAX);
                        Action::Send(Header::with_position(
                            FrameType::Zrpos,
                            pos,
                            HeaderKind::Hex,
                        ))
                    } else {
                        Action::Wait
                    }
                }
                FrameType::Zeof if self.phase == Phase::Receiving => {
                    if u64::from(header.position()) != self.expected_pos {
                        return self.fail();
                    }
                    if let Some(size) = self.declared_size {
                        if self.expected_pos != size {
                            return self.fail();
                        }
                    }
                    self.files_done = self.files_done.saturating_add(1);
                    self.phase = Phase::AwaitNext;
                    Action::Send(self.caps.to_header(HeaderKind::Hex))
                }
                FrameType::Zfin if matches!(self.phase, Phase::AwaitFile | Phase::AwaitNext) => {
                    self.phase = Phase::Finished;
                    Action::Send(Header::with_position(FrameType::Zfin, 0, HeaderKind::Hex))
                }
                FrameType::Zcommand | FrameType::Zstderr => {
                    // Remote command execution / stderr diversion
                    // are never honoured from program output.
                    self.phase = Phase::Aborted;
                    Action::Cancel
                }
                _ => self.fail(),
            }
        }

        /// Feed one decoded data subpacket while receiving.
        pub fn on_subpacket(&mut self, sub: &Subpacket) -> Action {
            if self.phase != Phase::Receiving {
                return self.fail();
            }
            if sub.data.len() > MAX_SUBPACKET_DATA {
                return self.fail();
            }
            let new_pos = match self.expected_pos.checked_add(sub.data.len() as u64) {
                Some(p) => p,
                None => return self.fail(),
            };
            if let Some(size) = self.declared_size {
                if new_pos > size {
                    return self.fail();
                }
            }
            self.expected_pos = new_pos;
            self.bytes_done = self.bytes_done.saturating_add(sub.data.len() as u64);
            if sub.end.wants_ack() {
                let pos = u32::try_from(self.expected_pos).unwrap_or(u32::MAX);
                Action::Send(Header::with_position(FrameType::Zack, pos, HeaderKind::Hex))
            } else {
                Action::Wait
            }
        }

        /// Counts/shape-only summary; no names or payloads.
        pub fn summary(&self) -> String {
            format!(
                "zmodem phase={:?} files={} bytes={} errors={}",
                self.phase, self.files_done, self.bytes_done, self.errors
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn hex_header(frame: FrameType, flags: [u8; 4]) -> Header {
            Header {
                frame,
                flags,
                kind: HeaderKind::Hex,
            }
        }
        #[test]
        fn frame_types_round_trip_and_refuse() {
            for b in 0..=19u8 {
                assert_eq!(FrameType::from_byte(b).unwrap().to_byte(), b);
            }
            assert_eq!(FrameType::from_byte(20), None);
            assert_eq!(FrameType::from_byte(0xff), None);
        }
        #[test]
        fn hex_header_round_trip() {
            let h = hex_header(FrameType::Zrqinit, [0, 0, 0, 0]);
            let wire = encode_header(&h);
            assert_eq!(&wire[..4], &[ZPAD, ZPAD, ZDLE, b'B']);
            assert_eq!(parse_header(&wire), Some(h));
            // Without the trailing XON also parses.
            assert_eq!(parse_header(&wire[..wire.len() - 1]), Some(h));
        }
        #[test]
        fn binary_and_crc32_headers_round_trip() {
            for kind in [HeaderKind::Binary, HeaderKind::Binary32] {
                let h = Header::with_position(FrameType::Zrpos, 0x0011_1810, kind);
                let wire = encode_header(&h);
                assert_eq!(parse_header(&wire), Some(h), "{kind:?}");
            }
        }
        #[test]
        fn header_crc_corruption_refused() {
            let h = hex_header(FrameType::Zrinit, [0, 4, 0, 0x23]);
            let mut wire = encode_header(&h);
            wire[5] = if wire[5] == b'0' { b'1' } else { b'0' };
            assert_eq!(parse_header(&wire), None);
            let mut bin = encode_header(&Header {
                kind: HeaderKind::Binary,
                ..h
            });
            let last = bin.len() - 1;
            bin[last] ^= 0x01;
            assert_eq!(parse_header(&bin), None);
        }
        #[test]
        fn zdle_escape_unescape_round_trip() {
            let data: Vec<u8> = (0u8..=255).collect();
            let wire = zdle_escape(&data);
            // Escaped form contains no raw flow-control bytes.
            assert!(!wire
                .windows(2)
                .any(|w| w[0] != ZDLE && needs_escape(w[1]) && w[1] != ZDLE));
            match zdle_unescape(&wire) {
                Some(Unescape::Data(back)) => assert_eq!(back, data),
                other => panic!("{other:?}"),
            }
        }
        #[test]
        fn subpacket_round_trips_both_crcs() {
            for crc32 in [false, true] {
                for end in [
                    SubpacketEnd::EndFrame,
                    SubpacketEnd::ContinueNoAck,
                    SubpacketEnd::ContinueAck,
                    SubpacketEnd::EndFrameAck,
                ] {
                    let wire = encode_subpacket(b"hello\x18\x11\x7f\xff", end, crc32).unwrap();
                    let sub = parse_subpacket(&wire, crc32).unwrap();
                    assert_eq!(sub.data, b"hello\x18\x11\x7f\xff");
                    assert_eq!(sub.end, end);
                    assert_eq!(sub.crc32, crc32);
                    // Wrong CRC width refuses.
                    assert_eq!(parse_subpacket(&wire, !crc32), None);
                }
            }
            assert!(encode_subpacket(
                &vec![0u8; MAX_SUBPACKET_DATA + 1],
                SubpacketEnd::EndFrame,
                false
            )
            .is_none());
        }
        #[test]
        fn subpacket_crc_corruption_and_trailing_refused() {
            let mut wire = encode_subpacket(b"abc", SubpacketEnd::EndFrame, false).unwrap();
            let last = wire.len() - 1;
            wire[last] ^= 0x02;
            assert_eq!(parse_subpacket(&wire, false), None);
            let mut wire = encode_subpacket(b"abc", SubpacketEnd::EndFrame, true).unwrap();
            wire.push(b'x');
            assert_eq!(parse_subpacket(&wire, true), None);
        }
        #[test]
        fn zrinit_caps_round_trip() {
            let caps = ReceiverCaps {
                full_duplex: true,
                overlap_io: true,
                crc32: true,
                escape_controls: true,
                buffer_size: 1024,
                ..Default::default()
            };
            let header = caps.to_header(HeaderKind::Hex);
            assert_eq!(ReceiverCaps::from_header(&header), Some(caps));
            let wire = encode_header(&header);
            let parsed = parse_header(&wire).unwrap();
            assert_eq!(ReceiverCaps::from_header(&parsed), Some(caps));
            assert_eq!(
                ReceiverCaps::from_header(&hex_header(FrameType::Zfin, [0; 4])),
                None
            );
        }
        #[test]
        fn file_offer_parse_full_and_minimal() {
            let offer = parse_file_offer(b"report.txt\0 1234 77777777777 100644 0 3 9999").unwrap();
            assert_eq!(offer.name, "report.txt");
            assert_eq!(offer.size, Some(1234));
            assert_eq!(offer.mode, Some(0o644));
            assert_eq!(offer.files_remaining, Some(3));
            assert_eq!(offer.bytes_remaining, Some(9999));
            let bare = parse_file_offer(b"a.bin\0").unwrap();
            assert_eq!(bare.size, None);
            assert_eq!(bare.mode, None);
        }
        #[test]
        fn file_offer_refusals() {
            assert_eq!(parse_file_offer(b"../etc/passwd\0 1"), None);
            assert_eq!(parse_file_offer(b"/etc/passwd\0 1"), None);
            assert_eq!(parse_file_offer(b".hidden\0 1"), None);
            assert_eq!(parse_file_offer(b"-rf\0 1"), None);
            assert_eq!(parse_file_offer(b"no-nul-here"), None);
            assert_eq!(parse_file_offer(b"a\0 notanumber"), None);
            assert_eq!(parse_file_offer(b"a\0 1 2 3 4 5 6 7"), None); // extra field
            assert_eq!(parse_file_offer(b"a\0 999999999999999999999"), None);
            // Setuid bits are stripped, not honoured.
            let offer = parse_file_offer(b"a\0 1 0 104755").unwrap();
            assert_eq!(offer.mode, Some(0o755));
        }
        #[test]
        fn accept_policy_default_denies() {
            let offer = parse_file_offer(b"a.txt\0 10").unwrap();
            assert_eq!(
                AcceptPolicy::default().decide(&offer, None),
                OfferDecision::Skip
            );
            let allow = AcceptPolicy {
                allow_receive: true,
                max_file_bytes: Some(100),
                allow_existing: false,
            };
            assert_eq!(
                allow.decide(&offer, None),
                OfferDecision::Accept { resume_from: 0 }
            );
            assert_eq!(allow.decide(&offer, Some(4)), OfferDecision::Skip);
            let big = parse_file_offer(b"a.txt\0 101").unwrap();
            assert_eq!(allow.decide(&big, None), OfferDecision::Skip);
            let unknown = parse_file_offer(b"a.txt\0").unwrap();
            assert_eq!(allow.decide(&unknown, None), OfferDecision::Skip);
            let resume = AcceptPolicy {
                allow_existing: true,
                ..allow
            };
            assert_eq!(
                resume.decide(&offer, Some(4)),
                OfferDecision::Accept { resume_from: 4 }
            );
            // Forged offer re-validated at the gate.
            let forged = FileOffer {
                name: "../x".into(),
                size: Some(1),
                mtime: None,
                mode: Some(0o4755),
                files_remaining: None,
                bytes_remaining: None,
            };
            assert_eq!(resume.decide(&forged, None), OfferDecision::Abort);
        }
        #[test]
        fn scan_finds_initiation_and_rz_prompt() {
            let wire = encode_header(&hex_header(FrameType::Zrqinit, [0; 4]));
            let mut stream = b"some log line\n".to_vec();
            stream.extend_from_slice(&wire);
            stream.extend_from_slice(b"more\nrz\r\n");
            let hits = scan_initiation(&stream);
            assert_eq!(hits.len(), 2);
            assert_eq!(hits[0].header.unwrap().frame, FrameType::Zrqinit);
            assert!(hits[1].rz_prompt);
            assert!(scan_initiation(b"nothing here").is_empty());
            assert!(scan_initiation(&vec![b'*'; MAX_SCAN_BYTES + 10]).len() <= MAX_SCAN_HITS);
        }
        #[test]
        fn session_happy_path() {
            let policy = AcceptPolicy {
                allow_receive: true,
                max_file_bytes: Some(1000),
                allow_existing: false,
            };
            let mut s = ReceiverSession::new(policy, ReceiverCaps::default());
            let action = s.on_header(&hex_header(FrameType::Zrqinit, [0; 4]), None, None);
            assert!(matches!(action, Action::Send(h) if h.frame == FrameType::Zrinit));
            let offer = parse_file_offer(b"a.txt\0 5").unwrap();
            let action = s.on_header(&hex_header(FrameType::Zfile, [0; 4]), Some(&offer), None);
            assert!(matches!(action, Action::Send(h) if h.frame == FrameType::Zrpos));
            let action = s.on_header(
                &Header::with_position(FrameType::Zdata, 0, HeaderKind::Binary),
                None,
                None,
            );
            assert_eq!(action, Action::Wait);
            let sub = Subpacket {
                data: b"hello".to_vec(),
                end: SubpacketEnd::EndFrameAck,
                crc32: false,
            };
            let action = s.on_subpacket(&sub);
            assert!(
                matches!(action, Action::Send(h) if h.frame == FrameType::Zack && h.position() == 5)
            );
            let action = s.on_header(
                &Header::with_position(FrameType::Zeof, 5, HeaderKind::Binary),
                None,
                None,
            );
            assert!(matches!(action, Action::Send(h) if h.frame == FrameType::Zrinit));
            assert_eq!(s.files_done(), 1);
            assert_eq!(s.bytes_done(), 5);
            let action = s.on_header(&hex_header(FrameType::Zfin, [0; 4]), None, None);
            assert!(matches!(action, Action::Send(h) if h.frame == FrameType::Zfin));
            assert_eq!(s.phase(), Phase::Finished);
            assert!(s.summary().contains("files=1"));
            assert!(!s.summary().contains("a.txt"));
        }
        #[test]
        fn session_refuses_command_and_overrun() {
            let policy = AcceptPolicy {
                allow_receive: true,
                ..Default::default()
            };
            let mut s = ReceiverSession::new(policy, ReceiverCaps::default());
            assert_eq!(
                s.on_header(&hex_header(FrameType::Zcommand, [0; 4]), None, None),
                Action::Cancel
            );
            assert_eq!(s.phase(), Phase::Aborted);
            let mut s = ReceiverSession::new(policy, ReceiverCaps::default());
            s.on_header(&hex_header(FrameType::Zrqinit, [0; 4]), None, None);
            let offer = parse_file_offer(b"a\0 2").unwrap();
            s.on_header(&hex_header(FrameType::Zfile, [0; 4]), Some(&offer), None);
            let sub = Subpacket {
                data: b"toolong".to_vec(),
                end: SubpacketEnd::EndFrame,
                crc32: false,
            };
            // Overrun of declared size: ZNAK, position unchanged.
            let action = s.on_subpacket(&sub);
            assert!(matches!(action, Action::Send(h) if h.frame == FrameType::Znak));
            assert_eq!(s.bytes_done(), 0);
        }
        #[test]
        fn hostile_bytes_never_panic() {
            let mut state = 0x1234_5678u32;
            for _ in 0..2000 {
                let len = (state % 80) as usize;
                let mut buf = vec![0u8; len];
                for b in &mut buf {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *b = (state >> 24) as u8;
                }
                let _ = parse_header(&buf);
                let _ = parse_subpacket(&buf, false);
                let _ = parse_subpacket(&buf, true);
                let _ = parse_file_offer(&buf);
                let _ = scan_initiation(&buf);
                let _ = zdle_unescape(&buf);
            }
        }
    }
}

pub mod kermit {
    //! Kermit packet protocol model.
    //!
    //! Kermit's niche now is embedded/serial consoles and
    //! mainframe file transfer, but its packets still appear
    //! on terminal streams, and its generic commands (`G`)
    //! include remote directory/erase/rename requests — the
    //! same "program output asks the host to act" class as
    //! ZMODEM's ZCOMMAND. This module is the wire model:
    //! packet build/parse for all three check types, the
    //! quoting layers, long packets, `S`-packet parameter
    //! negotiation, and a default-deny generic-command policy.
    //! It never opens a file or runs a command.
    //!
    use super::valid_offer_name;

    /// Start-of-header byte.
    pub const SOH: u8 = 0x01;
    /// Largest packet accepted, framing included. Long
    pub const MAX_PACKET_BYTES: usize = 16 * 1024;
    /// Largest decoded data field retained.
    pub const MAX_DATA_BYTES: usize = 12 * 1024;
    /// Classic (pre-long-packet) maximum data length.
    pub const CLASSIC_MAX_DATA: usize = 91;
    /// Longest file name in an `F` packet.
    pub const MAX_NAME_LEN: usize = 255;

    /// Packet check type, negotiated in the `S` packet.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CheckType {
        /// 1: single-char folded checksum.
        One,
        /// 2: two-char 12-bit checksum.
        Two,
        /// 3: three-char CRC-16.
        Three,
    }

    impl CheckType {
        /// Wire char (`1`/`2`/`3`).
        pub fn to_char(self) -> u8 {
            match self {
                Self::One => b'1',
                Self::Two => b'2',
                Self::Three => b'3',
            }
        }

        /// Decode a wire char.
        pub fn from_char(b: u8) -> Option<Self> {
            Some(match b {
                b'1' => Self::One,
                b'2' => Self::Two,
                b'3' => Self::Three,
                _ => return None,
            })
        }

        /// Number of check chars on the wire.
        pub fn check_len(self) -> usize {
            match self {
                Self::One => 1,
                Self::Two => 2,
                Self::Three => 3,
            }
        }
    }

    /// Kermit packet types.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum PacketType {
        /// `S`: send-init (parameters).
        SendInit,
        /// `I`: init (like S, from receiver).
        Init,
        /// `F`: file header (name follows).
        FileHeader,
        /// `A`: file attributes.
        Attributes,
        /// `D`: data.
        Data,
        /// `Z`: end of file.
        EndOfFile,
        /// `B`: break transmission (end of batch).
        Break,
        /// `Y`: acknowledge.
        Ack,
        /// `N`: negative acknowledge.
        Nak,
        /// `E`: error.
        Error,
        /// `G`: generic command.
        Generic,
        /// `R`: receive-init / get file.
        ReceiveInit,
        /// `T`: timeout (synthetic, never sent).
        Timeout,
        /// `X`: text header.
        TextHeader,
        /// `C`: host command.
        HostCommand,
        /// `K`: Kermit command.
        KermitCommand,
    }

    impl PacketType {
        /// Decode a wire type byte.
        pub fn from_byte(b: u8) -> Option<Self> {
            Some(match b {
                b'S' => Self::SendInit,
                b'I' => Self::Init,
                b'F' => Self::FileHeader,
                b'A' => Self::Attributes,
                b'D' => Self::Data,
                b'Z' => Self::EndOfFile,
                b'B' => Self::Break,
                b'Y' => Self::Ack,
                b'N' => Self::Nak,
                b'E' => Self::Error,
                b'G' => Self::Generic,
                b'R' => Self::ReceiveInit,
                b'T' => Self::Timeout,
                b'X' => Self::TextHeader,
                b'C' => Self::HostCommand,
                b'K' => Self::KermitCommand,
                _ => return None,
            })
        }

        /// The wire type byte.
        pub fn to_byte(self) -> u8 {
            match self {
                Self::SendInit => b'S',
                Self::Init => b'I',
                Self::FileHeader => b'F',
                Self::Attributes => b'A',
                Self::Data => b'D',
                Self::EndOfFile => b'Z',
                Self::Break => b'B',
                Self::Ack => b'Y',
                Self::Nak => b'N',
                Self::Error => b'E',
                Self::Generic => b'G',
                Self::ReceiveInit => b'R',
                Self::Timeout => b'T',
                Self::TextHeader => b'X',
                Self::HostCommand => b'C',
                Self::KermitCommand => b'K',
            }
        }
    }

    /// One packet. `data` is the wire data field *as quoted*;
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Packet {
        /// Sequence number, 0..=63.
        pub seq: u8,
        /// Packet type.
        pub kind: PacketType,
        /// Quoted data field.
        pub data: Vec<u8>,
        /// True when the long-packet header was used.
        pub long: bool,
    }

    fn tochar(v: u8) -> u8 {
        v.wrapping_add(32)
    }

    fn unchar(b: u8) -> Option<u8> {
        if (32..=126).contains(&b) {
            Some(b - 32)
        } else {
            None
        }
    }

    /// Type-1 folded checksum char over `bytes` (LEN..DATA).
    fn check1(bytes: &[u8]) -> u8 {
        let sum: u32 = bytes.iter().map(|&b| u32::from(b)).sum();
        tochar(((sum + ((sum >> 6) & 0x03)) & 0x3f) as u8)
    }

    /// Kermit CRC-16 (reflected poly 0x8408, init 0).
    fn crc16_kermit(bytes: &[u8]) -> u16 {
        let mut crc: u16 = 0;
        for &byte in bytes {
            let mut v = u16::from(byte);
            for _ in 0..8 {
                let mix = (crc ^ v) & 0x0001;
                crc >>= 1;
                if mix != 0 {
                    crc ^= 0x8408;
                }
                v >>= 1;
            }
        }
        crc
    }

    fn check_chars(body: &[u8], check: CheckType) -> Vec<u8> {
        match check {
            CheckType::One => vec![check1(body)],
            CheckType::Two => {
                let sum: u32 = body.iter().map(|&b| u32::from(b)).sum();
                vec![
                    tochar(((sum >> 6) & 0x3f) as u8),
                    tochar((sum & 0x3f) as u8),
                ]
            }
            CheckType::Three => {
                let crc = crc16_kermit(body);
                vec![
                    tochar(((crc >> 12) & 0x0f) as u8),
                    tochar(((crc >> 6) & 0x3f) as u8),
                    tochar((crc & 0x3f) as u8),
                ]
            }
        }
    }

    fn verify_check(body: &[u8], check: CheckType, wire: &[u8]) -> bool {
        wire == check_chars(body, check).as_slice()
    }

    /// Build a packet. `data` must already be quoted (see
    pub fn build_packet(
        seq: u8,
        kind: PacketType,
        data: &[u8],
        check: CheckType,
        eol: u8,
    ) -> Option<Vec<u8>> {
        if seq > 63 || data.len() > MAX_DATA_BYTES {
            return None;
        }
        if !data.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        let check_len = check.check_len();
        // LEN counts SEQ + TYPE + DATA + CHECK.
        let classic_len = 2usize.checked_add(data.len())?.checked_add(check_len)?;
        let mut out = Vec::with_capacity(data.len() + 16);
        out.push(SOH);
        if classic_len <= 94 {
            out.push(tochar(classic_len as u8));
            out.push(tochar(seq));
            out.push(kind.to_byte());
            out.extend_from_slice(data);
            let body = out[1..].to_vec();
            out.extend_from_slice(&check_chars(&body, check));
        } else {
            // Long: LEN=0, SEQ, TYPE, LENX1, LENX2, HCHECK,
            // DATA, CHECK. Length counts HCHECK..CHECK.
            let long_len = 1usize.checked_add(data.len())?.checked_add(check_len)?;
            if long_len > 95 * 95 - 1 {
                return None;
            }
            out.push(tochar(0));
            out.push(tochar(seq));
            out.push(kind.to_byte());
            out.push(tochar((long_len / 95) as u8));
            out.push(tochar((long_len % 95) as u8));
            let hcheck = check1(&out[1..]);
            out.push(hcheck);
            out.extend_from_slice(data);
            let body = out[1..].to_vec();
            out.extend_from_slice(&check_chars(&body, check));
        }
        if eol != 0 {
            out.push(eol);
        }
        if out.len() > MAX_PACKET_BYTES {
            return None;
        }
        Some(out)
    }

    /// Parse one complete packet (exact framing; one optional
    pub fn parse_packet(bytes: &[u8], check: CheckType) -> Option<Packet> {
        if bytes.len() < 5 || bytes.len() > MAX_PACKET_BYTES {
            return None;
        }
        let bytes = match bytes.last() {
            Some(b'\r') | Some(b'\n') => &bytes[..bytes.len() - 1],
            _ => bytes,
        };
        if bytes.len() < 5 || bytes[0] != SOH {
            return None;
        }
        let len_field = unchar(bytes[1])?;
        let seq = unchar(bytes[2])?;
        if seq > 63 {
            return None;
        }
        let kind = PacketType::from_byte(bytes[3])?;
        let check_len = check.check_len();
        if len_field > 0 {
            // Total = SOH + LEN + len_field.
            if bytes.len() != 2 + usize::from(len_field) {
                return None;
            }
            if usize::from(len_field) < 2 + check_len {
                return None;
            }
            let data_end = bytes.len() - check_len;
            if !verify_check(&bytes[1..data_end], check, &bytes[data_end..]) {
                return None;
            }
            let data = &bytes[4..data_end];
            if data.len() > MAX_DATA_BYTES || !data.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                return None;
            }
            Some(Packet {
                seq,
                kind,
                data: data.to_vec(),
                long: false,
            })
        } else {
            // Long packet: LENX1 LENX2 HCHECK DATA CHECK.
            if bytes.len() < 7 + check_len {
                return None;
            }
            let hi = usize::from(unchar(bytes[4])?);
            let lo = usize::from(unchar(bytes[5])?);
            if hi > 94 || lo > 94 {
                return None;
            }
            let long_len = hi * 95 + lo;
            // long_len counts HCHECK..CHECK; header before
            // HCHECK is SOH LEN SEQ TYPE LENX1 LENX2 = 6.
            if bytes.len() != 6 + long_len {
                return None;
            }
            if bytes[6] != check1(&bytes[1..6]) {
                return None;
            }
            let data_end = bytes.len() - check_len;
            if data_end < 7 {
                return None;
            }
            if !verify_check(&bytes[1..data_end], check, &bytes[data_end..]) {
                return None;
            }
            let data = &bytes[7..data_end];
            if data.len() > MAX_DATA_BYTES || !data.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                return None;
            }
            Some(Packet {
                seq,
                kind,
                data: data.to_vec(),
                long: true,
            })
        }
    }

    /// Negotiated quoting characters.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Quoting {
        /// Control-quote char (usually `#`).
        pub qctl: u8,
        /// 8th-bit quote char (usually `&`); `None` = 8-bit
        pub qbin: Option<u8>,
        /// Repeat-prefix char (usually `~`); `None` disables.
        pub repeat: Option<u8>,
    }

    impl Default for Quoting {
        fn default() -> Self {
            Self {
                qctl: b'#',
                qbin: Some(b'&'),
                repeat: Some(b'~'),
            }
        }
    }

    impl Quoting {
        fn valid(&self) -> bool {
            let printable = |b: u8| (0x21..=0x7e).contains(&b);
            printable(self.qctl)
                && self.qbin.is_none_or(printable)
                && self.repeat.is_none_or(printable)
                && self.qbin != Some(self.qctl)
                && self.repeat != Some(self.qctl)
                && (self.qbin.is_none() || self.repeat.is_none() || self.qbin != self.repeat)
        }
    }

    fn quote_one(out: &mut Vec<u8>, b: u8, q: &Quoting) {
        let mut v = b;
        if v & 0x80 != 0 {
            if let Some(qbin) = q.qbin {
                out.push(qbin);
                v &= 0x7f;
            }
        }
        if v < 0x20 || v == 0x7f || v == q.qctl || Some(v) == q.qbin || Some(v) == q.repeat {
            out.push(q.qctl);
            out.push(v ^ 0x40);
        } else {
            out.push(v);
        }
    }

    /// Quote payload bytes for the data field. Repeat
    pub fn quote(data: &[u8], q: &Quoting) -> Option<Vec<u8>> {
        if data.len() > MAX_DATA_BYTES || !q.valid() {
            return None;
        }
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < data.len() {
            if let Some(repeat) = q.repeat {
                let mut run = 1usize;
                while i + run < data.len() && data[i + run] == data[i] && run < 94 {
                    run += 1;
                }
                if run >= 3 {
                    out.push(repeat);
                    out.push(tochar(run as u8));
                    quote_one(&mut out, data[i], q);
                    i += run;
                    continue;
                }
            }
            quote_one(&mut out, data[i], q);
            i += 1;
            if out.len() > MAX_PACKET_BYTES {
                return None;
            }
        }
        Some(out)
    }

    /// Unquote a data field. Refuses dangling quotes, repeat
    pub fn unquote(data: &[u8], q: &Quoting) -> Option<Vec<u8>> {
        if data.len() > MAX_PACKET_BYTES || !q.valid() {
            return None;
        }
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < data.len() {
            let mut count = 1usize;
            if Some(data[i]) == q.repeat {
                count = usize::from(unchar(*data.get(i + 1)?)?);
                if count == 0 || count > 94 {
                    return None;
                }
                i += 2;
            }
            let mut high = false;
            if Some(*data.get(i)?) == q.qbin {
                high = true;
                i += 1;
            }
            let b = *data.get(i)?;
            let value = if b == q.qctl {
                let esc = *data.get(i + 1)?;
                if !(0x20..=0x7e).contains(&esc) {
                    return None;
                }
                i += 2;
                esc ^ 0x40
            } else {
                if !(0x20..=0x7e).contains(&b) {
                    return None;
                }
                i += 1;
                b
            };
            let value = if high { value | 0x80 } else { value };
            if out.len().checked_add(count)? > MAX_DATA_BYTES {
                return None;
            }
            out.extend(std::iter::repeat_n(value, count));
        }
        Some(out)
    }

    /// `S`/`I` packet parameters, positional fields:
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Params {
        /// Maximum packet length the sender can receive
        pub max_len: u8,
        /// Timeout seconds.
        pub timeout: u8,
        /// Padding chars needed before packets.
        pub pad_count: u8,
        /// Padding char.
        pub pad_char: u8,
        /// End-of-line char.
        pub eol: u8,
        /// Control-quote char.
        pub qctl: u8,
        /// 8th-bit quote char; `Y` means "I can take 8 bits
        pub qbin: u8,
        /// Check type char.
        pub check: CheckType,
        /// Repeat-prefix char; space = not used.
        pub repeat: u8,
        /// Capability bytes (raw values, already unchar'd):
        pub capas: Vec<u8>,
    }

    impl Default for Params {
        fn default() -> Self {
            Self {
                max_len: 94,
                timeout: 10,
                pad_count: 0,
                pad_char: 0,
                eol: b'\r',
                qctl: b'#',
                qbin: b'&',
                check: CheckType::One,
                repeat: b'~',
                capas: vec![0x02],
            }
        }
    }

    impl Params {
        /// Whether long packets are advertised.
        pub fn long_packets(&self) -> bool {
            self.capas.first().is_some_and(|c| c & 0x02 != 0)
        }

        /// Advertised sliding-window size (1 = stop-and-wait).
        pub fn window(&self) -> u8 {
            if self.capas.first().is_some_and(|c| c & 0x04 != 0) {
                self.capas.get(1).copied().unwrap_or(1).clamp(1, 31)
            } else {
                1
            }
        }

        /// The quoting this parameter set implies. `qbin` of
        pub fn quoting(&self) -> Quoting {
            Quoting {
                qctl: self.qctl,
                qbin: if self.qbin == b'Y' || self.qbin == b'N' {
                    None
                } else {
                    Some(self.qbin)
                },
                repeat: if self.repeat == b' ' {
                    None
                } else {
                    Some(self.repeat)
                },
            }
        }

        /// Encode the positional parameter field.
        pub fn encode(&self) -> Option<Vec<u8>> {
            if !(10..=94).contains(&self.max_len) || self.capas.len() > 8 {
                return None;
            }
            let mut out = vec![
                tochar(self.max_len),
                tochar(self.timeout),
                tochar(self.pad_count),
                tochar(self.pad_char),
                tochar(self.eol),
                self.qctl,
                self.qbin,
                self.check.to_char(),
                self.repeat,
            ];
            for &c in &self.capas {
                if c > 94 {
                    return None;
                }
                out.push(tochar(c));
            }
            Some(out)
        }

        /// Parse a parameter field; missing trailing fields
        pub fn parse(data: &[u8]) -> Option<Self> {
            if data.len() > 24 {
                return None;
            }
            let mut p = Params::default();
            let get = |i: usize| data.get(i).copied();
            if let Some(b) = get(0) {
                p.max_len = unchar(b)?;
                if !(10..=94).contains(&p.max_len) {
                    return None;
                }
            }
            if let Some(b) = get(1) {
                p.timeout = unchar(b)?;
            }
            if let Some(b) = get(2) {
                p.pad_count = unchar(b)?;
            }
            if let Some(b) = get(3) {
                p.pad_char = unchar(b)?;
            }
            if let Some(b) = get(4) {
                p.eol = unchar(b)?;
                if p.eol > 0x7f {
                    return None;
                }
            }
            if let Some(b) = get(5) {
                if !(0x21..=0x7e).contains(&b) {
                    return None;
                }
                p.qctl = b;
            }
            if let Some(b) = get(6) {
                if !(0x21..=0x7e).contains(&b) {
                    return None;
                }
                p.qbin = b;
            }
            if let Some(b) = get(7) {
                p.check = CheckType::from_char(b)?;
            }
            if let Some(b) = get(8) {
                if b != b' ' && !(0x21..=0x7e).contains(&b) {
                    return None;
                }
                p.repeat = b;
            }
            p.capas = Vec::new();
            for &b in data.iter().skip(9) {
                p.capas.push(unchar(b)?);
            }
            if p.capas.len() > 8 {
                return None;
            }
            Some(p)
        }
    }

    /// The negotiated intersection of two parameter sets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Negotiated {
        /// Usable maximum classic packet length.
        pub max_len: u8,
        /// Check type both sides agreed (the weaker of the
        pub check: CheckType,
        /// Long packets usable.
        pub long_packets: bool,
        /// Sliding-window size usable.
        pub window: u8,
        /// Quoting to use when sending to the peer.
        pub quoting: Quoting,
    }

    /// Intersect our parameters with the peer's `S` packet.
    pub fn negotiate(ours: &Params, theirs: &Params) -> Negotiated {
        let check = match (ours.check, theirs.check) {
            (CheckType::Three, CheckType::Three) => CheckType::Three,
            (CheckType::One, _) | (_, CheckType::One) => CheckType::One,
            _ => CheckType::Two,
        };
        Negotiated {
            max_len: ours.max_len.min(theirs.max_len),
            check,
            long_packets: ours.long_packets() && theirs.long_packets(),
            window: ours.window().min(theirs.window()),
            quoting: theirs.quoting(),
        }
    }

    /// A `G` generic command request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum GenericCommand {
        /// `GF`: finish (shut down server).
        Finish,
        /// `GL`: logout.
        Logout,
        /// `GC`: change directory (argument follows).
        ChangeDir(String),
        /// `GD`: directory listing.
        Directory(Option<String>),
        /// `GE`: erase file.
        Erase(String),
        /// `GR`: rename (old, new).
        Rename(String, String),
        /// `GK`: copy (source, dest).
        Copy(String, String),
        /// `GW`: who is logged in.
        Who,
        /// `GM`: message to user.
        Message(String),
        /// `GU`: disk usage.
        Usage(Option<String>),
        /// `GP`: space available.
        Space(Option<String>),
        /// `GJ`: journal / print file.
        Print(String),
        /// `GV`: variable / system info query.
        Variable(String),
    }

    fn counted_arg(data: &[u8], pos: &mut usize) -> Option<String> {
        let len = usize::from(unchar(*data.get(*pos)?)?);
        *pos += 1;
        let arg = data.get(*pos..*pos + len)?;
        *pos += len;
        if arg.len() > MAX_NAME_LEN || !arg.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        Some(std::str::from_utf8(arg).ok()?.to_string())
    }

    /// Parse a `G` packet's data field: command char plus
    pub fn parse_generic(data: &[u8]) -> Option<GenericCommand> {
        if data.is_empty() || data.len() > 1024 {
            return None;
        }
        let mut pos = 1usize;
        let cmd = match data[0] {
            b'F' => GenericCommand::Finish,
            b'L' => GenericCommand::Logout,
            b'C' => GenericCommand::ChangeDir(counted_arg(data, &mut pos)?),
            b'D' => GenericCommand::Directory(if pos < data.len() {
                Some(counted_arg(data, &mut pos)?)
            } else {
                None
            }),
            b'E' => GenericCommand::Erase(counted_arg(data, &mut pos)?),
            b'R' => {
                let old = counted_arg(data, &mut pos)?;
                let new = counted_arg(data, &mut pos)?;
                GenericCommand::Rename(old, new)
            }
            b'K' => {
                let src = counted_arg(data, &mut pos)?;
                let dst = counted_arg(data, &mut pos)?;
                GenericCommand::Copy(src, dst)
            }
            b'W' => GenericCommand::Who,
            b'M' => GenericCommand::Message(counted_arg(data, &mut pos)?),
            b'U' => GenericCommand::Usage(if pos < data.len() {
                Some(counted_arg(data, &mut pos)?)
            } else {
                None
            }),
            b'P' => GenericCommand::Space(if pos < data.len() {
                Some(counted_arg(data, &mut pos)?)
            } else {
                None
            }),
            b'J' => GenericCommand::Print(counted_arg(data, &mut pos)?),
            b'V' => GenericCommand::Variable(counted_arg(data, &mut pos)?),
            _ => return None,
        };
        if pos != data.len() {
            return None;
        }
        Some(cmd)
    }

    /// Generic-command policy. Default denies everything:
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct GenericPolicy {
        /// Allow read-only queries (directory, who, usage,
        pub allow_readonly: bool,
        /// Allow finish/logout.
        pub allow_session: bool,
        /// Allow mutating commands (erase/rename/copy/cd/
        pub allow_mutating: bool,
    }

    impl GenericPolicy {
        /// Whether the policy permits this command class.
        pub fn permits(&self, cmd: &GenericCommand) -> bool {
            match cmd {
                GenericCommand::Finish | GenericCommand::Logout => self.allow_session,
                GenericCommand::Directory(_)
                | GenericCommand::Who
                | GenericCommand::Usage(_)
                | GenericCommand::Space(_)
                | GenericCommand::Variable(_) => self.allow_readonly,
                GenericCommand::Erase(name) | GenericCommand::Print(name) => {
                    self.allow_mutating && valid_offer_name(name.as_bytes(), MAX_NAME_LEN)
                }
                GenericCommand::Rename(a, b) | GenericCommand::Copy(a, b) => {
                    self.allow_mutating
                        && valid_offer_name(a.as_bytes(), MAX_NAME_LEN)
                        && valid_offer_name(b.as_bytes(), MAX_NAME_LEN)
                }
                GenericCommand::ChangeDir(_) | GenericCommand::Message(_) => self.allow_mutating,
            }
        }
    }

    /// Validate an `F` packet's file name (unquoted payload).
    pub fn valid_file_name(payload: &[u8]) -> bool {
        valid_offer_name(payload, MAX_NAME_LEN)
    }

    /// Sequence-number arithmetic: next expected, and whether
    pub fn seq_next(seq: u8) -> u8 {
        (seq.wrapping_add(1)) & 0x3f
    }

    /// True when `seq` lies in `[base, base+window)` modulo 64.
    pub fn seq_in_window(seq: u8, base: u8, window: u8) -> bool {
        if seq > 63 || base > 63 || window == 0 || window > 31 {
            return false;
        }
        let offset = seq.wrapping_sub(base) & 0x3f;
        offset < window
    }

    /// Counts/shape-only summary of a packet; no payload.
    pub fn summary(packet: &Packet) -> String {
        format!(
            "kermit type={:?} seq={} data={} long={}",
            packet.kind,
            packet.seq,
            packet.data.len(),
            packet.long
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn known_type1_packet_vector() {
            // SOH '#' ' ' 'Y' '>' CR: LEN=3, SEQ=0, ACK,
            // checksum folds to '>' (hand-computed).
            let wire = build_packet(0, PacketType::Ack, b"", CheckType::One, b'\r').unwrap();
            assert_eq!(wire, vec![SOH, b'#', b' ', b'Y', b'>', b'\r']);
            let parsed = parse_packet(&wire, CheckType::One).unwrap();
            assert_eq!(parsed.kind, PacketType::Ack);
            assert_eq!(parsed.seq, 0);
            assert!(parsed.data.is_empty());
        }
        #[test]
        fn all_check_types_round_trip() {
            for check in [CheckType::One, CheckType::Two, CheckType::Three] {
                let wire =
                    build_packet(63, PacketType::Data, b"hello world", check, b'\r').unwrap();
                let parsed = parse_packet(&wire, check).unwrap();
                assert_eq!(parsed.seq, 63);
                assert_eq!(parsed.data, b"hello world");
                assert!(!parsed.long);
            }
        }
        #[test]
        fn long_packet_round_trip() {
            let data = vec![b'x'; 500];
            for check in [CheckType::One, CheckType::Three] {
                let wire = build_packet(7, PacketType::Data, &data, check, b'\r').unwrap();
                assert_eq!(wire[1], b' '); // LEN = 0 marker
                let parsed = parse_packet(&wire, check).unwrap();
                assert!(parsed.long);
                assert_eq!(parsed.data, data);
            }
            // Classic boundary: 91 data bytes + type1 check
            // still fits LEN<=94; 92 goes long.
            let classic =
                build_packet(0, PacketType::Data, &[b'a'; 91], CheckType::One, 0).unwrap();
            assert!(!parse_packet(&classic, CheckType::One).unwrap().long);
            let long = build_packet(0, PacketType::Data, &[b'a'; 92], CheckType::One, 0).unwrap();
            assert!(parse_packet(&long, CheckType::One).unwrap().long);
        }
        #[test]
        fn quoting_round_trips_all_bytes() {
            let q = Quoting::default();
            let data: Vec<u8> = (0u8..=255).collect();
            let quoted = quote(&data, &q).unwrap();
            assert!(quoted.iter().all(|&b| (0x20..=0x7e).contains(&b)));
            assert_eq!(unquote(&quoted, &q), Some(data));
        }
        #[test]
        fn quoting_specific_forms() {
            let q = Quoting::default();
            assert_eq!(quote(b"\x01", &q).unwrap(), b"#A".to_vec());
            assert_eq!(quote(b"#", &q).unwrap(), b"#c".to_vec());
            assert_eq!(quote(b"&", &q).unwrap(), b"#f".to_vec());
            assert_eq!(quote(&[0xc1], &q).unwrap(), b"&A".to_vec());
            assert_eq!(quote(b"aaaaa", &q).unwrap(), b"~%a".to_vec());
            assert_eq!(unquote(b"~%a", &q), Some(b"aaaaa".to_vec()));
            assert_eq!(unquote(b"#", &q), None);
            assert_eq!(unquote(b"~ a", &q), None); // count 0
            assert_eq!(unquote(b"a\x01b", &q), None);
            // Repeat bomb: charged before expansion.
            let bomb = vec![b'~', tochar(94), b'a'];
            let mut many = Vec::new();
            for _ in 0..200 {
                many.extend_from_slice(&bomb);
            }
            assert_eq!(unquote(&many, &q), None);
        }
        #[test]
        fn params_round_trip_and_defaults() {
            let p = Params::default();
            let wire = p.encode().unwrap();
            assert_eq!(Params::parse(&wire), Some(p));
            // Truncated field takes defaults for the rest.
            let short = Params::parse(&wire[..3]).unwrap();
            assert_eq!(short.max_len, 94);
            assert_eq!(short.check, CheckType::One);
            assert!(Params::parse(&[tochar(5)]).is_none()); // max_len < 10
            assert!(Params::parse(&[b'~'; 25]).is_none());
        }
        #[test]
        fn negotiation_intersects() {
            let ours = Params {
                check: CheckType::Three,
                capas: vec![0x06, 8],
                ..Default::default()
            };
            let theirs = Params {
                max_len: 80,
                check: CheckType::Two,
                capas: vec![0x06, 4],
                ..Default::default()
            };
            let n = negotiate(&ours, &theirs);
            assert_eq!(n.max_len, 80);
            assert_eq!(n.check, CheckType::Two);
            assert!(n.long_packets);
            assert_eq!(n.window, 4);
            let weak = Params {
                check: CheckType::One,
                capas: vec![],
                ..Default::default()
            };
            let n = negotiate(&ours, &weak);
            assert_eq!(n.check, CheckType::One);
            assert!(!n.long_packets);
            assert_eq!(n.window, 1);
        }
        #[test]
        fn generic_commands_parse_and_policy() {
            assert_eq!(parse_generic(b"F"), Some(GenericCommand::Finish));
            let mut erase = vec![b'E', tochar(5)];
            erase.extend_from_slice(b"a.txt");
            assert_eq!(
                parse_generic(&erase),
                Some(GenericCommand::Erase("a.txt".into()))
            );
            assert_eq!(parse_generic(b"Q"), None);
            assert_eq!(parse_generic(b"Fjunk"), None);
            assert_eq!(parse_generic(b"E\x23ab"), None); // truncated arg
            let deny = GenericPolicy::default();
            assert!(!deny.permits(&GenericCommand::Finish));
            assert!(!deny.permits(&GenericCommand::Who));
            let ro = GenericPolicy {
                allow_readonly: true,
                ..Default::default()
            };
            assert!(ro.permits(&GenericCommand::Who));
            assert!(!ro.permits(&GenericCommand::Erase("a.txt".into())));
            let mutating = GenericPolicy {
                allow_mutating: true,
                ..Default::default()
            };
            assert!(mutating.permits(&GenericCommand::Erase("a.txt".into())));
            assert!(!mutating.permits(&GenericCommand::Erase("../a".into())));
        }
        #[test]
        fn hostile_bytes_never_panic() {
            let mut state = 0x9e37_79b9u32;
            for _ in 0..2000 {
                let len = (state % 120) as usize;
                let mut buf = vec![0u8; len];
                for b in &mut buf {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *b = (state >> 24) as u8;
                }
                for check in [CheckType::One, CheckType::Two, CheckType::Three] {
                    let _ = parse_packet(&buf, check);
                }
                let _ = unquote(&buf, &Quoting::default());
                let _ = Params::parse(&buf);
                let _ = parse_generic(&buf);
            }
        }
    }
}

pub mod dec_macro {
    //! DEC macros: DECDMAC definition, DECINVM invocation.
    //!
    //! A macro is stored terminal input: define once with
    //! `DCS Pid ; Pdt ; Penc ! z … ST`, replay later with
    //! `CSI Pid * z`. That is the same stored-program-output
    //! injection class as DECUDK user keys (Leap-17) and mux
    //! passthrough (Leap-19), with an extra twist — macro text
    //! can itself contain DECINVM, so invocation is a small
    //! recursive expansion that must be depth- and size-capped
    //! and cycle-checked. This module is the bounded store,
    //! the wire parsers/encoders, content classification and a
    //! default-deny expansion planner. It never feeds expanded
    //! bytes anywhere; the caller decides.
    use super::{dcs_payload, hex_val, param_or, parse_csi_intermediate};
    use std::collections::BTreeMap;

    /// Highest macro id (VT420+ space is 0..=63).
    pub const MAX_MACRO_ID: u8 = 63;
    /// Largest single macro definition retained.
    pub const MAX_MACRO_BYTES: usize = 1024;
    /// Total macro space retained across all ids.
    pub const MAX_TOTAL_BYTES: usize = 16 * 1024;
    /// Largest DECDMAC string accepted, framing included.
    pub const MAX_DEFINE_BYTES: usize = 4 * 1024;
    /// Deepest nested DECINVM expansion.
    pub const MAX_EXPANSION_DEPTH: usize = 4;
    /// Largest expanded invocation produced.
    pub const MAX_EXPANSION_BYTES: usize = 8 * 1024;

    /// What a DECDMAC string asks for (`Pdt`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DefineKind {
        /// `Pdt` 0: delete all macro definitions.
        DeleteAll,
        /// `Pdt` 1: delete this id's definition.
        DeleteOne,
        /// `Pdt` 2: define this id (payload present).
        Define,
    }

    /// One parsed DECDMAC request. `text` is the decoded
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DefineRequest {
        /// Macro id.
        pub id: u8,
        /// Delete-all / delete-one / define.
        pub kind: DefineKind,
        /// Decoded macro text.
        pub text: Vec<u8>,
    }

    /// Macro text must be printable ASCII plus ESC (escape
    fn valid_macro_text(text: &[u8]) -> bool {
        !text.is_empty()
            && text.len() <= MAX_MACRO_BYTES
            && text
                .iter()
                .all(|&b| b == 0x1b || b == 0x07 || (0x20..=0x7e).contains(&b))
    }

    /// Parse `DCS Pid ; Pdt ; Penc ! z … ST`. `Penc` 0 is
    pub fn parse_define(bytes: &[u8]) -> Option<DefineRequest> {
        let payload = dcs_payload(bytes, MAX_DEFINE_BYTES)?;
        // Header: params, then "!z", then body.
        let bang = payload.iter().position(|&b| b == b'!')?;
        if payload.get(bang + 1) != Some(&b'z') {
            return None;
        }
        let header = &payload[..bang];
        let body = &payload[bang + 2..];
        let mut params = [None; 3];
        let mut count = 0usize;
        if !header.is_empty() {
            for slot in header.split(|&b| b == b';') {
                if count >= 3 || slot.len() > 3 {
                    return None;
                }
                if !slot.is_empty() {
                    let mut value: u32 = 0;
                    for &d in slot {
                        if !d.is_ascii_digit() {
                            return None;
                        }
                        value = value.checked_mul(10)?.checked_add(u32::from(d - b'0'))?;
                    }
                    params[count] = Some(value);
                }
                count += 1;
            }
        }
        let id_raw = params[0].unwrap_or(0);
        if id_raw > u32::from(MAX_MACRO_ID) {
            return None;
        }
        let id = id_raw as u8;
        let kind = match params[1].unwrap_or(0) {
            0 => DefineKind::DeleteAll,
            1 => DefineKind::DeleteOne,
            2 => DefineKind::Define,
            _ => return None,
        };
        let penc = params[2].unwrap_or(0);
        if penc > 1 {
            return None;
        }
        match kind {
            DefineKind::DeleteAll | DefineKind::DeleteOne => {
                if !body.is_empty() {
                    return None;
                }
                Some(DefineRequest {
                    id,
                    kind,
                    text: Vec::new(),
                })
            }
            DefineKind::Define => {
                let text = if penc == 0 {
                    body.to_vec()
                } else {
                    if body.len() % 2 != 0 || body.len() / 2 > MAX_MACRO_BYTES {
                        return None;
                    }
                    let mut out = Vec::with_capacity(body.len() / 2);
                    for pair in body.chunks_exact(2) {
                        out.push((hex_val(pair[0])? << 4) | hex_val(pair[1])?);
                    }
                    out
                };
                if !valid_macro_text(&text) {
                    return None;
                }
                Some(DefineRequest { id, kind, text })
            }
        }
    }

    /// Encode a define/delete request. Hex encoding (`Penc`
    pub fn encode_define(request: &DefineRequest) -> Option<Vec<u8>> {
        if request.id > MAX_MACRO_ID {
            return None;
        }
        let pdt = match request.kind {
            DefineKind::DeleteAll => 0,
            DefineKind::DeleteOne => 1,
            DefineKind::Define => 2,
        };
        let mut out = Vec::new();
        match request.kind {
            DefineKind::DeleteAll | DefineKind::DeleteOne => {
                if !request.text.is_empty() {
                    return None;
                }
                out.extend_from_slice(format!("\x1bP{};{};0!z\x1b\\", request.id, pdt).as_bytes());
            }
            DefineKind::Define => {
                if !valid_macro_text(&request.text) {
                    return None;
                }
                if request.text.contains(&0x1b) {
                    out.extend_from_slice(format!("\x1bP{};2;1!z", request.id).as_bytes());
                    for &b in &request.text {
                        out.push(b"0123456789ABCDEF"[usize::from(b >> 4)]);
                        out.push(b"0123456789ABCDEF"[usize::from(b & 0x0f)]);
                    }
                    out.extend_from_slice(b"\x1b\\");
                } else {
                    out.extend_from_slice(format!("\x1bP{};2;0!z", request.id).as_bytes());
                    out.extend_from_slice(&request.text);
                    out.extend_from_slice(b"\x1b\\");
                }
            }
        }
        Some(out)
    }

    /// Parse DECINVM `CSI Pid * z`; returns the macro id.
    pub fn parse_invoke(bytes: &[u8]) -> Option<u8> {
        let params = parse_csi_intermediate(bytes, Some(b'*'), b'z', 1, 10_000)?;
        let id = param_or(&params, 0, 0);
        if id > u32::from(MAX_MACRO_ID) {
            return None;
        }
        Some(id as u8)
    }

    /// Encode DECINVM for `id`.
    pub fn encode_invoke(id: u8) -> Option<Vec<u8>> {
        if id > MAX_MACRO_ID {
            return None;
        }
        Some(format!("\x1b[{id}*z").into_bytes())
    }

    /// Content classification of a macro body: what replaying
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct MacroRisk {
        /// CSI sequences present.
        pub csi: u32,
        /// OSC sequences present.
        pub osc: u32,
        /// DCS sequences present (includes nested DECDMAC).
        pub dcs: u32,
        /// Nested DECINVM invocations present.
        pub nested_invokes: u32,
        /// OSC 52 (clipboard) present — host-state risk.
        pub clipboard: bool,
        /// Plain printable bytes.
        pub plain: u32,
    }

    /// Classify macro text with a linear scan. Unterminated
    pub fn classify(text: &[u8]) -> MacroRisk {
        let mut risk = MacroRisk::default();
        let mut i = 0usize;
        while i < text.len().min(MAX_MACRO_BYTES) {
            if text[i] != 0x1b {
                risk.plain = risk.plain.saturating_add(1);
                i += 1;
                continue;
            }
            match text.get(i + 1) {
                Some(b'[') => {
                    // CSI: params/intermediates then final.
                    let start = i;
                    i += 2;
                    while i < text.len() && (0x20..=0x3f).contains(&text[i]) {
                        i += 1;
                    }
                    if i < text.len() && (0x40..=0x7e).contains(&text[i]) {
                        if text[i] == b'z'
                            && text[start..i].windows(2).any(|w| w == b"*")
                            && parse_invoke(&text[start..=i]).is_some()
                        {
                            risk.nested_invokes = risk.nested_invokes.saturating_add(1);
                        }
                        risk.csi = risk.csi.saturating_add(1);
                        i += 1;
                    } else {
                        break;
                    }
                }
                Some(b']') => {
                    risk.osc = risk.osc.saturating_add(1);
                    // Numeric command, padded spellings included.
                    let payload = &text[i + 2..];
                    let end = payload
                        .iter()
                        .position(|&b| b == 0x07 || b == 0x1b)
                        .unwrap_or(payload.len());
                    if crate::vt::classify_osc_payload(&payload[..end]).0
                        == crate::vt::SequenceKind::Clipboard
                    {
                        risk.clipboard = true;
                    }
                    i += 2;
                    while i < text.len() && text[i] != 0x07 && text[i] != 0x1b {
                        i += 1;
                    }
                    if i < text.len() && text[i] == 0x07 {
                        i += 1;
                    } else if i + 1 < text.len() {
                        i += 2; // ST
                    } else {
                        break;
                    }
                }
                Some(b'P') => {
                    risk.dcs = risk.dcs.saturating_add(1);
                    i += 2;
                    while i < text.len() && text[i] != 0x1b {
                        i += 1;
                    }
                    if i + 1 < text.len() {
                        i += 2;
                    } else {
                        break;
                    }
                }
                Some(_) => {
                    i += 2;
                }
                None => break,
            }
        }
        risk
    }

    /// Outcome of applying a define request to the store.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ApplyOutcome {
        /// Definition stored (replacing any previous one).
        Stored,
        /// One definition deleted (existed or not).
        Deleted,
        /// All definitions deleted; count removed.
        DeletedAll(u32),
        /// Refused: total macro space would be exceeded.
        SpaceExceeded,
        /// Refused: forged/invalid request re-validation.
        Invalid,
    }

    /// Bounded macro store.
    #[derive(Clone, Debug, Default)]
    pub struct MacroStore {
        macros: BTreeMap<u8, Vec<u8>>,
        total_bytes: usize,
    }

    impl MacroStore {
        /// Empty store.
        pub fn new() -> Self {
            Self::default()
        }

        /// Number of definitions held.
        pub fn len(&self) -> usize {
            self.macros.len()
        }

        /// True when no definitions are held.
        pub fn is_empty(&self) -> bool {
            self.macros.is_empty()
        }

        /// Total bytes of macro text held.
        pub fn total_bytes(&self) -> usize {
            self.total_bytes
        }

        /// Apply a define/delete request. Forged requests are
        pub fn apply(&mut self, request: &DefineRequest) -> ApplyOutcome {
            if request.id > MAX_MACRO_ID {
                return ApplyOutcome::Invalid;
            }
            match request.kind {
                DefineKind::DeleteAll => {
                    let removed = self.macros.len() as u32;
                    self.macros.clear();
                    self.total_bytes = 0;
                    ApplyOutcome::DeletedAll(removed)
                }
                DefineKind::DeleteOne => {
                    if let Some(old) = self.macros.remove(&request.id) {
                        self.total_bytes -= old.len();
                    }
                    ApplyOutcome::Deleted
                }
                DefineKind::Define => {
                    if !valid_macro_text(&request.text) {
                        return ApplyOutcome::Invalid;
                    }
                    let old_len = self.macros.get(&request.id).map_or(0, Vec::len);
                    let new_total = self.total_bytes - old_len + request.text.len();
                    if new_total > MAX_TOTAL_BYTES {
                        return ApplyOutcome::SpaceExceeded;
                    }
                    self.total_bytes = new_total;
                    self.macros.insert(request.id, request.text.clone());
                    ApplyOutcome::Stored
                }
            }
        }

        /// Risk classification of a stored macro, if present.
        pub fn risk(&self, id: u8) -> Option<MacroRisk> {
            self.macros.get(&id).map(|text| classify(text))
        }

        /// Counts/shape-only summary; no macro text.
        pub fn summary(&self) -> String {
            format!(
                "dec-macro definitions={} bytes={}",
                self.macros.len(),
                self.total_bytes
            )
        }
    }

    /// Invocation policy. Default denies: replaying stored
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct InvokePolicy {
        /// Master switch for expansion.
        pub allow_invoke: bool,
        /// Allow macros whose text touches the clipboard
        pub allow_host_state: bool,
    }

    /// Why an expansion was refused.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ExpandError {
        /// Policy denies invocation.
        Denied,
        /// No such macro id.
        Undefined,
        /// Nested invocation cycle detected.
        Cycle,
        /// Depth or size cap exceeded.
        TooLarge,
        /// Host-state content present but not allowed.
        HostState,
    }

    /// Expand macro `id`, recursively expanding nested
    pub fn expand(
        store: &MacroStore,
        id: u8,
        policy: &InvokePolicy,
    ) -> Result<Vec<u8>, ExpandError> {
        if !policy.allow_invoke {
            return Err(ExpandError::Denied);
        }
        let mut out = Vec::new();
        let mut stack = Vec::new();
        expand_into(store, id, policy, 0, &mut stack, &mut out)?;
        Ok(out)
    }

    fn expand_into(
        store: &MacroStore,
        id: u8,
        policy: &InvokePolicy,
        depth: usize,
        stack: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> Result<(), ExpandError> {
        if depth > MAX_EXPANSION_DEPTH {
            return Err(ExpandError::TooLarge);
        }
        if stack.contains(&id) {
            return Err(ExpandError::Cycle);
        }
        let text = store.macros.get(&id).ok_or(ExpandError::Undefined)?;
        // Host-state gate via the shared VT classification:
        // a literal OSC-52 prefix check missed padded
        // `OSC 052`, APC and every other OSC family
        // (proof 12). Nested DECINVM is the expansion
        // mechanism itself and is exempt; plain text, SGR,
        // cursor/edit and charset designation are not host
        // state. Everything stateful-or-worse is.
        if !policy.allow_host_state {
            let report = crate::vt::scan(text);
            let host_state = report.truncated_input
                || report.sequences.iter().any(|seq| {
                    if parse_invoke(seq.bytes(text)).is_some() {
                        return false;
                    }
                    !matches!(
                        seq.kind,
                        crate::vt::SequenceKind::Text
                            | crate::vt::SequenceKind::Control
                            | crate::vt::SequenceKind::Sgr
                            | crate::vt::SequenceKind::Cursor
                            | crate::vt::SequenceKind::Edit
                            | crate::vt::SequenceKind::Charset
                    )
                });
            if host_state {
                return Err(ExpandError::HostState);
            }
        }
        stack.push(id);
        let mut i = 0usize;
        let result = (|| {
            while i < text.len() {
                // Nested DECINVM? CSI Pid * z
                if text[i] == 0x1b && text.get(i + 1) == Some(&b'[') {
                    let mut j = i + 2;
                    while j < text.len() && (0x20..=0x3f).contains(&text[j]) {
                        j += 1;
                    }
                    if j < text.len() && text[j] == b'z' {
                        if let Some(nested) = parse_invoke(&text[i..=j]) {
                            expand_into(store, nested, policy, depth + 1, stack, out)?;
                            i = j + 1;
                            continue;
                        }
                    }
                }
                if out.len() >= MAX_EXPANSION_BYTES {
                    return Err(ExpandError::TooLarge);
                }
                out.push(text[i]);
                i += 1;
            }
            Ok(())
        })();
        stack.pop();
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn define(id: u8, text: &[u8]) -> DefineRequest {
            DefineRequest {
                id,
                kind: DefineKind::Define,
                text: text.to_vec(),
            }
        }
        #[test]
        fn parse_ascii_and_hex_defines() {
            let req = parse_define(b"\x1bP3;2;0!zhello\x1b\\").unwrap();
            assert_eq!(req, define(3, b"hello"));
            let req = parse_define(b"\x1bP3;2;1!z1B5B327A\x1b\\").unwrap();
            assert_eq!(req.text, b"\x1b[2z".to_vec());
            let del = parse_define(b"\x1bP3;1;0!z\x1b\\").unwrap();
            assert_eq!(del.kind, DefineKind::DeleteOne);
            let all = parse_define(b"\x1bP0;0;0!z\x1b\\").unwrap();
            assert_eq!(all.kind, DefineKind::DeleteAll);
        }
        #[test]
        fn parse_define_refusals() {
            assert_eq!(parse_define(b"\x1bP64;2;0!zhello\x1b\\"), None); // id
            assert_eq!(parse_define(b"\x1bP3;9;0!zhello\x1b\\"), None); // pdt
            assert_eq!(parse_define(b"\x1bP3;2;9!zhello\x1b\\"), None); // penc
            assert_eq!(parse_define(b"\x1bP3;1;0!zpayload\x1b\\"), None); // delete w/ body
            assert_eq!(parse_define(b"\x1bP3;2;0!z\x1b\\"), None); // empty define
            assert_eq!(parse_define(b"\x1bP3;2;1!zabc\x1b\\"), None); // odd hex
            assert_eq!(parse_define(b"\x1bP3;2;0!zhas\x01ctl\x1b\\"), None);
            assert_eq!(parse_define(b"not a dcs"), None);
        }
        #[test]
        fn encode_define_round_trips() {
            for req in [
                define(0, b"plain text"),
                define(63, b"\x1b[31mred\x1b[0m"),
                DefineRequest {
                    id: 5,
                    kind: DefineKind::DeleteOne,
                    text: Vec::new(),
                },
            ] {
                let wire = encode_define(&req).unwrap();
                assert_eq!(parse_define(&wire), Some(req));
            }
            assert!(encode_define(&define(64, b"x")).is_none());
        }
        #[test]
        fn invoke_parse_encode() {
            assert_eq!(parse_invoke(b"\x1b[12*z"), Some(12));
            assert_eq!(parse_invoke(b"\x1b[*z"), Some(0));
            assert_eq!(parse_invoke(b"\x1b[64*z"), None);
            assert_eq!(parse_invoke(b"\x1b[12z"), None);
            assert_eq!(encode_invoke(12).unwrap(), b"\x1b[12*z".to_vec());
            assert!(encode_invoke(64).is_none());
        }
        #[test]
        fn expand_policy_cycle_and_nesting() {
            let mut store = MacroStore::new();
            store.apply(&define(1, b"inner"));
            store.apply(&define(2, b"a\x1b[1*zb"));
            store.apply(&define(3, b"\x1b[3*z")); // self-cycle
            store.apply(&define(4, b"\x1b]52;c;AAAA\x07"));
            let deny = InvokePolicy::default();
            assert_eq!(expand(&store, 2, &deny), Err(ExpandError::Denied));
            let allow = InvokePolicy {
                allow_invoke: true,
                allow_host_state: false,
            };
            assert_eq!(expand(&store, 2, &allow).unwrap(), b"ainnerb".to_vec());
            assert_eq!(expand(&store, 3, &allow), Err(ExpandError::Cycle));
            assert_eq!(expand(&store, 9, &allow), Err(ExpandError::Undefined));
            assert_eq!(expand(&store, 4, &allow), Err(ExpandError::HostState));
            let host = InvokePolicy {
                allow_host_state: true,
                ..allow
            };
            assert!(expand(&store, 4, &host).is_ok());
        }
    }
}

pub mod page_format {
    //! Page-format geometry: DECSNLS, DECSCPP, DECSLPP,
    //! DECCOLM.
    //!
    //! `vt_geometry.rs` owns where the cursor is; this module
    //! owns how big a *page* is — the contract full-screen
    //! programs on VT420-class sessions negotiate before they
    //! lay out: lines per screen (DECSNLS `CSI Ps * |`),
    //! columns per page (DECSCPP `CSI Ps $ |`), lines per
    //! page (DECSLPP `CSI Ps t`, which shares its final byte
    //! with XTWINOPS and so is flagged ambiguous), and the
    //! DECCOLM 80/132-column switch (DECSET/DECRST 3), which
    //! historically clears the screen and homes the cursor.
    //! Requests are validated against documented ranges and
    use super::{param_or, parse_csi_intermediate};

    /// Most lines per screen accepted (VT420 offered
    pub const MAX_LINES_PER_SCREEN: u32 = 200;
    /// Most columns per page accepted.
    pub const MAX_COLUMNS_PER_PAGE: u32 = 512;
    /// Most lines per page accepted.
    pub const MAX_LINES_PER_PAGE: u32 = 200;
    /// Largest page cell count (product cap).
    pub const MAX_PAGE_CELLS: u64 = 512 * 200;

    /// One page-format request.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Request {
        /// DECSNLS: set lines per screen.
        LinesPerScreen(u32),
        /// DECSCPP: set columns per page.
        ColumnsPerPage(u32),
        /// DECSLPP: set lines per page. Shares `CSI Ps t`
        LinesPerPage(u32),
        /// DECCOLM set (132 columns) / reset (80 columns).
        ColumnMode132(bool),
    }

    impl Request {
        /// True when the wire form is ambiguous with another
        pub fn ambiguous(&self) -> bool {
            matches!(self, Self::LinesPerPage(_))
        }
    }

    /// Parse DECSNLS `CSI Ps * |`.
    pub fn parse_lines_per_screen(bytes: &[u8]) -> Option<Request> {
        let params = parse_csi_intermediate(bytes, Some(b'*'), b'|', 1, 10_000)?;
        let lines = param_or(&params, 0, 24);
        if lines == 0 || lines > MAX_LINES_PER_SCREEN {
            return None;
        }
        Some(Request::LinesPerScreen(lines))
    }

    /// Parse DECSCPP `CSI Ps $ |`.
    pub fn parse_columns_per_page(bytes: &[u8]) -> Option<Request> {
        let params = parse_csi_intermediate(bytes, Some(b'$'), b'|', 1, 10_000)?;
        let cols = param_or(&params, 0, 80);
        if cols == 0 || cols > MAX_COLUMNS_PER_PAGE {
            return None;
        }
        Some(Request::ColumnsPerPage(cols))
    }

    /// Parse DECSLPP `CSI Ps t`. Ambiguous with XTWINOPS —
    pub fn parse_lines_per_page(bytes: &[u8]) -> Option<Request> {
        let params = parse_csi_intermediate(bytes, None, b't', 1, 10_000)?;
        if params.len() != 1 {
            return None;
        }
        let lines = param_or(&params, 0, 24);
        if lines == 0 || lines > MAX_LINES_PER_PAGE {
            return None;
        }
        Some(Request::LinesPerPage(lines))
    }

    /// Parse DECCOLM as DECSET/DECRST of mode 3:
    pub fn parse_column_mode(bytes: &[u8]) -> Option<Request> {
        match bytes {
            b"\x1b[?3h" => Some(Request::ColumnMode132(true)),
            b"\x1b[?3l" => Some(Request::ColumnMode132(false)),
            _ => None,
        }
    }

    /// Encode a request in its wire form. Forged requests
    pub fn encode(request: &Request) -> Option<Vec<u8>> {
        Some(match *request {
            Request::LinesPerScreen(n) => {
                if n == 0 || n > MAX_LINES_PER_SCREEN {
                    return None;
                }
                format!("\x1b[{n}*|").into_bytes()
            }
            Request::ColumnsPerPage(n) => {
                if n == 0 || n > MAX_COLUMNS_PER_PAGE {
                    return None;
                }
                format!("\x1b[{n}$|").into_bytes()
            }
            Request::LinesPerPage(n) => {
                if n == 0 || n > MAX_LINES_PER_PAGE {
                    return None;
                }
                format!("\x1b[{n}t").into_bytes()
            }
            Request::ColumnMode132(on) => {
                if on {
                    b"\x1b[?3h".to_vec()
                } else {
                    b"\x1b[?3l".to_vec()
                }
            }
        })
    }

    /// What applying a request asks the grid/window to do.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Plan {
        /// Request matched current state; do nothing.
        NoChange,
        /// Resize the page/screen to these dimensions.
        Resize {
            /// New column count.
            cols: u32,
            /// New row count.
            rows: u32,
            /// Clear the screen and home the cursor
            clear: bool,
        },
        /// Refused: forged/out-of-range request, or the
        Refused,
    }

    /// Page-format state. Defaults are the classic 80×24
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PageFormat {
        lines_per_screen: u32,
        columns_per_page: u32,
        lines_per_page: u32,
        colm132: bool,
    }

    impl Default for PageFormat {
        fn default() -> Self {
            Self {
                lines_per_screen: 24,
                columns_per_page: 80,
                lines_per_page: 24,
                colm132: false,
            }
        }
    }

    impl PageFormat {
        /// Power-on defaults (80×24).
        pub fn new() -> Self {
            Self::default()
        }

        /// Lines per screen.
        pub fn lines_per_screen(&self) -> u32 {
            self.lines_per_screen
        }

        /// Columns per page.
        pub fn columns_per_page(&self) -> u32 {
            self.columns_per_page
        }

        /// Lines per page.
        pub fn lines_per_page(&self) -> u32 {
            self.lines_per_page
        }

        /// Whether DECCOLM 132-column mode is set.
        pub fn colm132(&self) -> bool {
            self.colm132
        }

        /// Visible columns: DECCOLM wins over DECSCPP for the
        pub fn screen_cols(&self) -> u32 {
            if self.colm132 {
                132
            } else {
                self.columns_per_page.min(80)
            }
        }

        /// Cells in one page (checked product).
        pub fn page_cells(&self) -> u64 {
            u64::from(self.columns_per_page) * u64::from(self.lines_per_page)
        }

        /// Cells on screen (checked product).
        pub fn screen_cells(&self) -> u64 {
            u64::from(self.screen_cols()) * u64::from(self.lines_per_screen)
        }

        /// Whole pages needed to hold `lines` lines at the
        pub fn pages_for_lines(&self, lines: u32) -> Option<u32> {
            if self.lines_per_page == 0 {
                return None;
            }
            lines
                .checked_add(self.lines_per_page - 1)
                .map(|n| n / self.lines_per_page)
        }

        /// Cell pixel size for a viewport, or `None` when the
        pub fn cell_pixels(&self, viewport_w: u32, viewport_h: u32) -> Option<(u32, u32)> {
            let cols = self.screen_cols();
            let rows = self.lines_per_screen;
            if cols == 0 || rows == 0 || viewport_w < cols || viewport_h < rows {
                return None;
            }
            Some((viewport_w / cols, viewport_h / rows))
        }

        /// Apply one request, returning the plan. State only
        pub fn apply(&mut self, request: &Request) -> Plan {
            match *request {
                Request::LinesPerScreen(n) => {
                    if n == 0 || n > MAX_LINES_PER_SCREEN {
                        return Plan::Refused;
                    }
                    if n == self.lines_per_screen {
                        return Plan::NoChange;
                    }
                    self.lines_per_screen = n;
                    Plan::Resize {
                        cols: self.screen_cols(),
                        rows: n,
                        clear: false,
                    }
                }
                Request::ColumnsPerPage(n) => {
                    if n == 0 || n > MAX_COLUMNS_PER_PAGE {
                        return Plan::Refused;
                    }
                    if u64::from(n) * u64::from(self.lines_per_page) > MAX_PAGE_CELLS {
                        return Plan::Refused;
                    }
                    if n == self.columns_per_page {
                        return Plan::NoChange;
                    }
                    self.columns_per_page = n;
                    Plan::Resize {
                        cols: self.screen_cols(),
                        rows: self.lines_per_screen,
                        clear: false,
                    }
                }
                Request::LinesPerPage(n) => {
                    if n == 0 || n > MAX_LINES_PER_PAGE {
                        return Plan::Refused;
                    }
                    if u64::from(self.columns_per_page) * u64::from(n) > MAX_PAGE_CELLS {
                        return Plan::Refused;
                    }
                    if n == self.lines_per_page {
                        return Plan::NoChange;
                    }
                    self.lines_per_page = n;
                    Plan::Resize {
                        cols: self.screen_cols(),
                        rows: self.lines_per_screen,
                        clear: false,
                    }
                }
                Request::ColumnMode132(on) => {
                    if on == self.colm132 {
                        return Plan::NoChange;
                    }
                    self.colm132 = on;
                    Plan::Resize {
                        cols: self.screen_cols(),
                        rows: self.lines_per_screen,
                        clear: true,
                    }
                }
            }
        }

        /// Counts/geometry-only summary.
        pub fn summary(&self) -> String {
            format!(
                "page-format screen={}x{} page={}x{} colm132={}",
                self.screen_cols(),
                self.lines_per_screen,
                self.columns_per_page,
                self.lines_per_page,
                self.colm132
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn parse_and_encode_round_trip() {
            for (wire, req) in [
                (&b"\x1b[36*|"[..], Request::LinesPerScreen(36)),
                (&b"\x1b[132$|"[..], Request::ColumnsPerPage(132)),
                (&b"\x1b[48t"[..], Request::LinesPerPage(48)),
                (&b"\x1b[?3h"[..], Request::ColumnMode132(true)),
                (&b"\x1b[?3l"[..], Request::ColumnMode132(false)),
            ] {
                assert_eq!(encode(&req).unwrap(), wire.to_vec());
            }
            assert_eq!(
                parse_lines_per_screen(b"\x1b[36*|"),
                Some(Request::LinesPerScreen(36))
            );
            assert_eq!(
                parse_columns_per_page(b"\x1b[132$|"),
                Some(Request::ColumnsPerPage(132))
            );
            assert_eq!(
                parse_lines_per_page(b"\x1b[48t"),
                Some(Request::LinesPerPage(48))
            );
            assert_eq!(
                parse_column_mode(b"\x1b[?3h"),
                Some(Request::ColumnMode132(true))
            );
            assert!(Request::LinesPerPage(48).ambiguous());
            assert!(!Request::LinesPerScreen(48).ambiguous());
        }
        #[test]
        fn apply_plans_and_deccolm_clear() {
            let mut pf = PageFormat::new();
            assert_eq!(pf.screen_cols(), 80);
            assert_eq!(pf.apply(&Request::LinesPerScreen(24)), Plan::NoChange);
            assert_eq!(
                pf.apply(&Request::LinesPerScreen(36)),
                Plan::Resize {
                    cols: 80,
                    rows: 36,
                    clear: false
                }
            );
            assert_eq!(
                pf.apply(&Request::ColumnMode132(true)),
                Plan::Resize {
                    cols: 132,
                    rows: 36,
                    clear: true
                }
            );
            assert!(pf.colm132());
            assert_eq!(pf.screen_cells(), 132 * 36);
            assert_eq!(
                pf.apply(&Request::ColumnMode132(false)),
                Plan::Resize {
                    cols: 80,
                    rows: 36,
                    clear: true
                }
            );
        }
    }
}

pub mod legacy_osc {
    //! Legacy xterm/rxvt OSC numbers + XLFD font names.
    //!
    //! `host_osc.rs` covers OSC 4/9/10/11/12/17/19/22/99/777.
    //! The numbers nothing spoke are the older host-state
    //! ones: OSC 3 (set X property), 13/14 (mouse colours),
    //! 15/16/18 (Tektronix colours/font), 20 (background
    //! pixmap — a file path from program output), 50 (font
    //! selection/query, whose payload is an XLFD name) and 51
    //! (Emacs shell integration). All parse strictly, all are
    //! denied by the default policy, and values never appear
    //! in summaries. XLFD parsing/matching is the real
    //! 14-field grammar with wildcard patterns.
    use super::osc_payload;

    /// Largest OSC string accepted, framing included.
    pub const MAX_OSC_BYTES: usize = 2 * 1024;
    /// Longest value retained (property, pixmap, font name).
    pub const MAX_VALUE_LEN: usize = 512;

    /// One parsed legacy OSC request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Request {
        /// OSC 3: set X property `name=value`.
        XProperty { name: String, value: String },
        /// OSC 13/14/15/16: mouse/Tektronix colour spec, or
        Colour { slot: u16, spec: String },
        /// OSC 18: Tektronix font name.
        TekFont(String),
        /// OSC 20: background pixmap name (+ optional tiling
        Pixmap {
            name: String,
            geometry: Option<String>,
        },
        /// OSC 50: set font (XLFD or alias), `#n` menu font,
        Font(FontRequest),
        /// OSC 51: Emacs shell integration payload
        Emacs(String),
    }

    /// OSC 50 payload shapes.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FontRequest {
        /// `?`: report current font.
        Query,
        /// `#n`: font-menu entry n.
        Menu(u8),
        /// A font name/pattern to set.
        Set(String),
    }

    fn clean_value(bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() || bytes.len() > MAX_VALUE_LEN {
            return None;
        }
        if !bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        Some(std::str::from_utf8(bytes).ok()?.to_string())
    }

    /// Parse one complete OSC string (BEL or ST terminated).
    pub fn parse(bytes: &[u8]) -> Option<Request> {
        let payload = osc_payload(bytes, MAX_OSC_BYTES)?;
        let semi = payload.iter().position(|&b| b == b';')?;
        let number: u32 = std::str::from_utf8(&payload[..semi]).ok()?.parse().ok()?;
        let rest = &payload[semi + 1..];
        Some(match number {
            3 => {
                let eq = rest.iter().position(|&b| b == b'=')?;
                let name = clean_value(&rest[..eq])?;
                if name.contains(char::is_whitespace) {
                    return None;
                }
                Request::XProperty {
                    name,
                    value: clean_value(&rest[eq + 1..])?,
                }
            }
            13 | 14 | 15 | 16 => Request::Colour {
                slot: number as u16,
                spec: clean_value(rest)?,
            },
            18 => Request::TekFont(clean_value(rest)?),
            20 => {
                let (name, geometry) = match rest.iter().position(|&b| b == b';') {
                    Some(p) => (&rest[..p], Some(clean_value(&rest[p + 1..])?)),
                    None => (rest, None),
                };
                let name = clean_value(name)?;
                // A pixmap name is a path from program output:
                // no traversal, no absolute paths, no options.
                if name.starts_with(['/', '-', '.']) || name.contains("..") || name.contains('\\') {
                    return None;
                }
                Request::Pixmap { name, geometry }
            }
            50 => Request::Font(if rest == b"?" {
                FontRequest::Query
            } else if rest.first() == Some(&b'#') {
                let n: u8 = std::str::from_utf8(&rest[1..]).ok()?.parse().ok()?;
                FontRequest::Menu(n)
            } else {
                FontRequest::Set(clean_value(rest)?)
            }),
            51 => {
                if !rest.starts_with(b"e;") && !rest.starts_with(b"a;") {
                    return None;
                }
                Request::Emacs(clean_value(rest)?)
            }
            _ => return None,
        })
    }

    /// Legacy-OSC policy. Default denies all host-state
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Policy {
        /// Allow OSC 50 `?` font query replies.
        pub allow_font_query: bool,
        /// Allow colour/font *setting* (13–16, 18, 50 set).
        pub allow_appearance: bool,
        /// Allow X properties, pixmaps and Emacs payloads.
        pub allow_host_state: bool,
    }

    impl Policy {
        /// Whether the policy permits this request class.
        pub fn permits(&self, request: &Request) -> bool {
            match request {
                Request::Font(FontRequest::Query) => self.allow_font_query,
                Request::Colour { spec, .. } => {
                    self.allow_appearance || (spec == "?" && self.allow_font_query)
                }
                Request::TekFont(_) | Request::Font(_) => self.allow_appearance,
                Request::XProperty { .. } | Request::Pixmap { .. } | Request::Emacs(_) => {
                    self.allow_host_state
                }
            }
        }
    }

    /// Encode an OSC 50 font-query reply with a sanitised
    pub fn font_query_reply(font_name: &str) -> Option<Vec<u8>> {
        let name = clean_value(font_name.as_bytes())?;
        Some(format!("\x1b]50;{name}\x1b\\").into_bytes())
    }

    /// Counts/shape-only summary; no values.
    pub fn summary(request: &Request) -> String {
        let kind = match request {
            Request::XProperty { .. } => "x-property",
            Request::Colour { .. } => "colour",
            Request::TekFont(_) => "tek-font",
            Request::Pixmap { .. } => "pixmap",
            Request::Font(FontRequest::Query) => "font-query",
            Request::Font(FontRequest::Menu(_)) => "font-menu",
            Request::Font(FontRequest::Set(_)) => "font-set",
            Request::Emacs(_) => "emacs",
        };
        format!("legacy-osc {kind}")
    }

    /// An XLFD font name: the 14 dash-separated fields
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Xlfd {
        /// The 14 fields, lowercased (XLFD is case-insensitive).
        pub fields: [String; 14],
    }

    /// Field names in XLFD order, for diagnostics.
    pub const XLFD_FIELDS: [&str; 14] = [
        "foundry",
        "family",
        "weight",
        "slant",
        "setwidth",
        "addstyle",
        "pixelsize",
        "pointsize",
        "xres",
        "yres",
        "spacing",
        "avgwidth",
        "registry",
        "encoding",
    ];

    impl Xlfd {
        /// Parse an XLFD name/pattern. Must start with `-`,
        pub fn parse(name: &str) -> Option<Self> {
            if name.len() > MAX_VALUE_LEN || !name.starts_with('-') {
                return None;
            }
            let parts: Vec<&str> = name[1..].split('-').collect();
            if parts.len() != 14 {
                return None;
            }
            let mut fields: [String; 14] = Default::default();
            for (i, part) in parts.iter().enumerate() {
                if part.is_empty()
                    || part.len() > 64
                    || !part.bytes().all(|b| (0x21..=0x7e).contains(&b))
                {
                    return None;
                }
                let lower = part.to_ascii_lowercase();
                if lower != "*" {
                    match i {
                        3 if !matches!(lower.as_str(), "r" | "i" | "o" | "ri" | "ro" | "ot") => {
                            return None
                        }
                        6..=9 | 11 if lower.parse::<u32>().is_err() => return None,
                        10 if !matches!(lower.as_str(), "c" | "m" | "p") => return None,
                        _ => {}
                    }
                }
                fields[i] = lower;
            }
            Some(Self { fields })
        }

        /// Canonical re-encode (`-f1-f2-…-f14`).
        pub fn encode(&self) -> String {
            let mut out = String::new();
            for field in &self.fields {
                out.push('-');
                out.push_str(field);
            }
            out
        }

        /// True when this pattern matches `candidate`:
        pub fn matches(&self, candidate: &Xlfd) -> bool {
            self.fields
                .iter()
                .zip(&candidate.fields)
                .all(|(pat, got)| pat == "*" || pat == got)
        }

        /// Match score: number of concrete fields that match,
        pub fn score(&self, candidate: &Xlfd) -> Option<u32> {
            let mut score = 0u32;
            for (pat, got) in self.fields.iter().zip(&candidate.fields) {
                if pat == "*" {
                    continue;
                }
                if pat != got {
                    return None;
                }
                score += 1;
            }
            Some(score)
        }

        /// Pixel size field, when concrete.
        pub fn pixel_size(&self) -> Option<u32> {
            self.fields[6].parse().ok()
        }

        /// True for monospace (`spacing` = `c` or `m`).
        pub fn is_monospace(&self) -> bool {
            matches!(self.fields[10].as_str(), "c" | "m")
        }
    }

    /// Pick the best-scoring candidate for a pattern; ties
    pub fn best_match<'a>(pattern: &Xlfd, candidates: &'a [Xlfd]) -> Option<&'a Xlfd> {
        let mut best: Option<(&Xlfd, u32)> = None;
        for candidate in candidates.iter().take(1024) {
            if let Some(score) = pattern.score(candidate) {
                if best.is_none_or(|(_, s)| score > s) {
                    best = Some((candidate, score));
                }
            }
        }
        best.map(|(c, _)| c)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn parse_legacy_numbers() {
            assert_eq!(
                parse(b"\x1b]3;foreground=red\x07"),
                Some(Request::XProperty {
                    name: "foreground".into(),
                    value: "red".into()
                })
            );
            assert_eq!(
                parse(b"\x1b]13;?\x1b\\"),
                Some(Request::Colour {
                    slot: 13,
                    spec: "?".into()
                })
            );
            assert_eq!(
                parse(b"\x1b]50;?\x07"),
                Some(Request::Font(FontRequest::Query))
            );
            assert_eq!(
                parse(b"\x1b]50;#2\x07"),
                Some(Request::Font(FontRequest::Menu(2)))
            );
            assert!(matches!(
                parse(b"\x1b]51;e;(shell)\x07"),
                Some(Request::Emacs(_))
            ));
            assert!(matches!(
                parse(b"\x1b]20;tile.xpm;100x100\x07"),
                Some(Request::Pixmap { .. })
            ));
        }
        #[test]
        fn policy_default_denies() {
            let deny = Policy::default();
            let query = parse(b"\x1b]50;?\x07").unwrap();
            assert!(!deny.permits(&query));
            let allow_query = Policy {
                allow_font_query: true,
                ..Default::default()
            };
            assert!(allow_query.permits(&query));
            let xprop = parse(b"\x1b]3;a=b\x07").unwrap();
            assert!(!allow_query.permits(&xprop));
            assert!(!summary(&xprop).contains("a=b"));
            assert!(font_query_reply("fixed").is_some());
            assert!(font_query_reply("bad\x1bname").is_none());
        }
        #[test]
        fn xlfd_parse_match_score() {
            let font = Xlfd::parse("-misc-fixed-medium-r-normal--13-120-75-75-c-70-iso8859-1");
            // Empty addstyle field refuses: real XLFD uses a
            // placeholder or the field is genuinely empty in
            // the wild — we refuse rather than guess.
            assert_eq!(font, None);
            let font =
                Xlfd::parse("-Misc-Fixed-Medium-R-Normal-X-13-120-75-75-C-70-ISO8859-1").unwrap();
            assert_eq!(font.pixel_size(), Some(13));
            assert!(font.is_monospace());
            assert_eq!(
                font.encode(),
                "-misc-fixed-medium-r-normal-x-13-120-75-75-c-70-iso8859-1"
            );
            let pattern = Xlfd::parse("-*-fixed-*-*-*-*-13-*-*-*-*-*-*-*").unwrap();
            assert!(pattern.matches(&font));
            assert_eq!(pattern.score(&font), Some(2));
            let miss = Xlfd::parse("-*-helvetica-*-*-*-*-13-*-*-*-*-*-*-*").unwrap();
            assert!(!miss.matches(&font));
            assert_eq!(miss.score(&font), None);
            assert_eq!(best_match(&pattern, &[font.clone()]), Some(&font));
            assert_eq!(best_match(&miss, &[font]), None);
        }
    }
}

pub mod legacy_encoding {
    //! In-band file encodings: uuencode, xxencode, yEnc,
    //! BinHex 4.0.
    //!
    //! These still surface in terminal logs, mail and chat
    //! transcripts, where "decode this" must not become
    //! "write/execute this". Each decoder is strict, bounded
    //! (input, output and name caps charged before
    //! allocation), verifies its checksum/CRC where the
    //! format has one, and returns bytes plus a validated
    //! name/mode — never a path. Encoders exist so round-trip
    //! tests pin the formats down.
    use super::{crc16_ccitt, crc32_ieee, valid_offer_name};

    /// Largest encoded input accepted.
    pub const MAX_ENCODED_BYTES: usize = 1024 * 1024;
    /// Largest decoded payload retained.
    pub const MAX_DECODED_BYTES: usize = 512 * 1024;
    /// Longest file name accepted.
    pub const MAX_NAME_LEN: usize = 255;

    /// One decoded file: validated name, optional Unix mode
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DecodedFile {
        /// Base name only.
        pub name: String,
        /// Mode bits (≤0o777), when the format carries them.
        pub mode: Option<u32>,
        /// Payload.
        pub data: Vec<u8>,
    }

    fn lines(input: &[u8]) -> Option<Vec<&[u8]>> {
        if input.len() > MAX_ENCODED_BYTES {
            return None;
        }
        let mut out = Vec::new();
        for line in input.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.len() > 1024 {
                return None;
            }
            out.push(line);
            if out.len() > 65_536 {
                return None;
            }
        }
        Some(out)
    }

    const UU_ALPHABET: &[u8; 64] =
        b" !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_";
    const XX_ALPHABET: &[u8; 64] =
        b"+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    fn alphabet_val(alphabet: &[u8; 64], b: u8) -> Option<u8> {
        // uuencode also writes zero as backtick in the wild.
        if std::ptr::eq(alphabet, UU_ALPHABET) && b == b'`' {
            return Some(0);
        }
        alphabet.iter().position(|&c| c == b).map(|p| p as u8)
    }

    fn decode_45(alphabet: &[u8; 64], input: &[u8]) -> Option<DecodedFile> {
        let lines = lines(input)?;
        let header = lines.first()?;
        let rest = header.strip_prefix(b"begin ")?;
        let space = rest.iter().position(|&b| b == b' ')?;
        let mode_raw = u32::from_str_radix(std::str::from_utf8(&rest[..space]).ok()?, 8).ok()?;
        if mode_raw > 0o7777 {
            return None;
        }
        let name = &rest[space + 1..];
        if !valid_offer_name(name, MAX_NAME_LEN) {
            return None;
        }
        let mut data = Vec::new();
        let mut saw_end = false;
        for line in &lines[1..] {
            if *line == b"end" {
                saw_end = true;
                break;
            }
            if line.is_empty() {
                continue;
            }
            let count = usize::from(alphabet_val(alphabet, line[0])?);
            if count > 45 {
                return None;
            }
            if count == 0 {
                continue; // zero-length terminator line
            }
            let groups = count.div_ceil(3);
            if line.len() < 1 + groups * 4 {
                return None;
            }
            if data.len().checked_add(count)? > MAX_DECODED_BYTES {
                return None;
            }
            let start = data.len();
            for g in 0..groups {
                let c = &line[1 + g * 4..1 + g * 4 + 4];
                let v: Vec<u8> = c
                    .iter()
                    .map(|&b| alphabet_val(alphabet, b))
                    .collect::<Option<Vec<_>>>()?;
                data.push((v[0] << 2) | (v[1] >> 4));
                data.push((v[1] << 4) | (v[2] >> 2));
                data.push((v[2] << 6) | v[3]);
            }
            data.truncate(start + count);
        }
        if !saw_end {
            return None;
        }
        Some(DecodedFile {
            name: std::str::from_utf8(name).ok()?.to_string(),
            mode: Some(mode_raw & 0o777),
            data,
        })
    }

    fn encode_45(alphabet: &[u8; 64], file: &DecodedFile) -> Option<Vec<u8>> {
        if !valid_offer_name(file.name.as_bytes(), MAX_NAME_LEN)
            || file.data.len() > MAX_DECODED_BYTES
            || file.mode.is_some_and(|m| m > 0o777)
        {
            return None;
        }
        let mut out =
            format!("begin {:o} {}\n", file.mode.unwrap_or(0o644), file.name).into_bytes();
        for chunk in file.data.chunks(45) {
            out.push(alphabet[chunk.len()]);
            for trio in chunk.chunks(3) {
                let b = [
                    trio[0],
                    trio.get(1).copied().unwrap_or(0),
                    trio.get(2).copied().unwrap_or(0),
                ];
                for v in [
                    b[0] >> 2,
                    ((b[0] & 0x03) << 4) | (b[1] >> 4),
                    ((b[1] & 0x0f) << 2) | (b[2] >> 6),
                    b[2] & 0x3f,
                ] {
                    out.push(alphabet[usize::from(v)]);
                }
            }
            out.push(b'\n');
        }
        out.extend_from_slice(if std::ptr::eq(alphabet, UU_ALPHABET) {
            b"`\nend\n"
        } else {
            b"+\nend\n"
        });
        Some(out)
    }

    /// Decode a uuencoded file (`begin mode name` … `end`).
    pub fn decode_uu(input: &[u8]) -> Option<DecodedFile> {
        decode_45(UU_ALPHABET, input)
    }

    /// Encode as uuencode.
    pub fn encode_uu(file: &DecodedFile) -> Option<Vec<u8>> {
        encode_45(UU_ALPHABET, file)
    }

    /// Decode an xxencoded file (same framing, xx alphabet).
    pub fn decode_xx(input: &[u8]) -> Option<DecodedFile> {
        decode_45(XX_ALPHABET, input)
    }

    /// Encode as xxencode.
    pub fn encode_xx(file: &DecodedFile) -> Option<Vec<u8>> {
        encode_45(XX_ALPHABET, file)
    }

    fn yenc_field<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
        // Fields are space-separated key=value; name= is last
        // and may contain spaces, handled by the caller.
        let mut pos = 0usize;
        while pos < line.len() {
            let end = line[pos..]
                .iter()
                .position(|&b| b == b' ')
                .map_or(line.len(), |p| pos + p);
            let field = &line[pos..end];
            if let Some(value) = field.strip_prefix(key).and_then(|r| r.strip_prefix(b"=")) {
                return Some(value);
            }
            pos = end + 1;
        }
        None
    }

    fn yenc_num(line: &[u8], key: &[u8]) -> Option<u64> {
        std::str::from_utf8(yenc_field(line, key)?)
            .ok()?
            .parse()
            .ok()
    }

    /// Decode a single-part yEnc file: `=ybegin … name=`,
    pub fn decode_yenc(input: &[u8]) -> Option<DecodedFile> {
        let lines = lines(input)?;
        let header = lines.first()?;
        if !header.starts_with(b"=ybegin ") {
            return None;
        }
        let declared_size = yenc_num(header, b"size")?;
        if declared_size > MAX_DECODED_BYTES as u64 {
            return None;
        }
        let name_at = header.windows(6).position(|w| w == b" name=")?;
        let name = &header[name_at + 6..];
        if !valid_offer_name(name, MAX_NAME_LEN) {
            return None;
        }
        let mut data = Vec::new();
        let mut end_line: Option<&[u8]> = None;
        for line in &lines[1..] {
            if line.starts_with(b"=yend") {
                end_line = Some(line);
                break;
            }
            if line.starts_with(b"=ypart") || line.starts_with(b"=ybegin") {
                return None;
            }
            let mut i = 0usize;
            while i < line.len() {
                let byte = if line[i] == b'=' {
                    let esc = *line.get(i + 1)?;
                    i += 2;
                    esc.wrapping_sub(64).wrapping_sub(42)
                } else {
                    let b = line[i];
                    i += 1;
                    b.wrapping_sub(42)
                };
                if data.len() >= MAX_DECODED_BYTES {
                    return None;
                }
                data.push(byte);
            }
        }
        let end = end_line?;
        if yenc_num(end, b"size")? != data.len() as u64 || declared_size != data.len() as u64 {
            return None;
        }
        if let Some(crc_hex) = yenc_field(end, b"crc32") {
            let expected = u32::from_str_radix(std::str::from_utf8(crc_hex).ok()?, 16).ok()?;
            if crc32_ieee(&data) != expected {
                return None;
            }
        }
        Some(DecodedFile {
            name: std::str::from_utf8(name).ok()?.to_string(),
            mode: None,
            data,
        })
    }

    /// Encode as single-part yEnc, 128-char lines, escaping
    pub fn encode_yenc(file: &DecodedFile) -> Option<Vec<u8>> {
        if !valid_offer_name(file.name.as_bytes(), MAX_NAME_LEN)
            || file.data.len() > MAX_DECODED_BYTES
        {
            return None;
        }
        let mut out = format!(
            "=ybegin line=128 size={} name={}\n",
            file.data.len(),
            file.name
        )
        .into_bytes();
        let mut col = 0usize;
        for &b in &file.data {
            let enc = b.wrapping_add(42);
            let critical =
                matches!(enc, 0 | b'\r' | b'\n' | b'=') || (col == 0 && matches!(enc, b'.' | b' '));
            if critical {
                if col + 2 > 128 {
                    out.push(b'\n');
                    col = 0;
                }
                out.push(b'=');
                out.push(enc.wrapping_add(64));
                col += 2;
            } else {
                if col + 1 > 128 {
                    out.push(b'\n');
                    col = 0;
                }
                out.push(enc);
                col += 1;
            }
        }
        if col > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(
            format!(
                "=yend size={} crc32={:08x}\n",
                file.data.len(),
                crc32_ieee(&file.data)
            )
            .as_bytes(),
        );
        Some(out)
    }

    const BINHEX_ALPHABET: &[u8; 64] =
        b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";

    /// Decoded BinHex 4.0 file: header metadata plus forks.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BinHexFile {
        /// Validated base name.
        pub name: String,
        /// Four-byte type code (printable, else refused).
        pub type_code: [u8; 4],
        /// Four-byte creator code.
        pub creator: [u8; 4],
        /// Finder flags.
        pub flags: u16,
        /// Data fork bytes.
        pub data_fork: Vec<u8>,
        /// Resource fork bytes (retained, never interpreted).
        pub resource_fork: Vec<u8>,
    }

    fn binhex_unrle(bytes: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x90 {
                let count = *bytes.get(i + 1)?;
                if count == 0 {
                    if out.len() >= MAX_DECODED_BYTES {
                        return None;
                    }
                    out.push(0x90);
                } else {
                    let last = *out.last()?;
                    // count is total run length incl. the
                    // already-emitted byte.
                    if count < 2
                        || out.len().checked_add(usize::from(count) - 1)? > MAX_DECODED_BYTES
                    {
                        return None;
                    }
                    out.extend(std::iter::repeat_n(last, usize::from(count) - 1));
                }
                i += 2;
            } else {
                if out.len() >= MAX_DECODED_BYTES {
                    return None;
                }
                out.push(bytes[i]);
                i += 1;
            }
        }
        Some(out)
    }

    /// Decode BinHex 4.0: optional banner line, `:`-framed
    pub fn decode_binhex(input: &[u8]) -> Option<BinHexFile> {
        if input.len() > MAX_ENCODED_BYTES {
            return None;
        }
        let start = input.iter().position(|&b| b == b':')?;
        let end = input.iter().rposition(|&b| b == b':')?;
        if end <= start {
            return None;
        }
        let mut packed = Vec::new();
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        for &b in &input[start + 1..end] {
            if matches!(b, b'\n' | b'\r' | b' ' | b'\t') {
                continue;
            }
            let value = BINHEX_ALPHABET.iter().position(|&c| c == b)? as u32;
            acc = (acc << 6) | value;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                if packed.len() >= MAX_DECODED_BYTES {
                    return None;
                }
                packed.push((acc >> bits) as u8);
            }
        }
        let raw = binhex_unrle(&packed)?;
        // Header: name_len, name, NUL, type4, creator4,
        // flags2, data_len4, rsrc_len4, crc2.
        let name_len = usize::from(*raw.first()?);
        if name_len == 0 || name_len > MAX_NAME_LEN {
            return None;
        }
        let name = raw.get(1..1 + name_len)?;
        if !valid_offer_name(name, MAX_NAME_LEN) {
            return None;
        }
        let mut pos = 1 + name_len;
        if raw.get(pos) != Some(&0) {
            return None;
        }
        pos += 1;
        let take = |raw: &[u8], pos: &mut usize, n: usize| -> Option<Vec<u8>> {
            let slice = raw.get(*pos..*pos + n)?.to_vec();
            *pos += n;
            Some(slice)
        };
        let type_code: [u8; 4] = take(&raw, &mut pos, 4)?.try_into().ok()?;
        let creator: [u8; 4] = take(&raw, &mut pos, 4)?.try_into().ok()?;
        if !type_code
            .iter()
            .chain(&creator)
            .all(|&b| (0x20..=0x7e).contains(&b))
        {
            return None;
        }
        let flags = u16::from_be_bytes(take(&raw, &mut pos, 2)?.try_into().ok()?);
        let data_len = u32::from_be_bytes(take(&raw, &mut pos, 4)?.try_into().ok()?) as usize;
        let rsrc_len = u32::from_be_bytes(take(&raw, &mut pos, 4)?.try_into().ok()?) as usize;
        if data_len > MAX_DECODED_BYTES || rsrc_len > MAX_DECODED_BYTES {
            return None;
        }
        let header_crc = u16::from_be_bytes(take(&raw, &mut pos, 2)?.try_into().ok()?);
        let header = &raw[..pos - 2];
        if crc16_ccitt(&[0, 0], crc16_ccitt(header, 0)) != header_crc {
            return None;
        }
        let fork = |raw: &[u8], pos: &mut usize, len: usize| -> Option<Vec<u8>> {
            let data = take(raw, pos, len)?;
            let crc = u16::from_be_bytes(take(raw, pos, 2)?.try_into().ok()?);
            if crc16_ccitt(&[0, 0], crc16_ccitt(&data, 0)) != crc {
                return None;
            }
            Some(data)
        };
        let data_fork = fork(&raw, &mut pos, data_len)?;
        let resource_fork = fork(&raw, &mut pos, rsrc_len)?;
        if pos != raw.len() {
            return None;
        }
        Some(BinHexFile {
            name: std::str::from_utf8(name).ok()?.to_string(),
            type_code,
            creator,
            flags,
            data_fork,
            resource_fork,
        })
    }

    /// Encode a data-fork-only BinHex 4.0 file (empty
    pub fn encode_binhex(
        file: &DecodedFile,
        type_code: [u8; 4],
        creator: [u8; 4],
    ) -> Option<Vec<u8>> {
        if !valid_offer_name(file.name.as_bytes(), MAX_NAME_LEN)
            || file.data.len() > MAX_DECODED_BYTES
            || !type_code
                .iter()
                .chain(&creator)
                .all(|&b| (0x20..=0x7e).contains(&b))
        {
            return None;
        }
        let mut raw = Vec::new();
        raw.push(file.name.len() as u8);
        raw.extend_from_slice(file.name.as_bytes());
        raw.push(0);
        raw.extend_from_slice(&type_code);
        raw.extend_from_slice(&creator);
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&(file.data.len() as u32).to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        let header_crc = crc16_ccitt(&[0, 0], crc16_ccitt(&raw, 0));
        raw.extend_from_slice(&header_crc.to_be_bytes());
        raw.extend_from_slice(&file.data);
        let data_crc = crc16_ccitt(&[0, 0], crc16_ccitt(&file.data, 0));
        raw.extend_from_slice(&data_crc.to_be_bytes());
        let empty_crc = crc16_ccitt(&[0, 0], 0);
        raw.extend_from_slice(&empty_crc.to_be_bytes());
        // RLE: runs of >=4, and literal 0x90 as 0x90 0x00.
        let mut rle = Vec::new();
        let mut i = 0usize;
        while i < raw.len() {
            let b = raw[i];
            let mut run = 1usize;
            while i + run < raw.len() && raw[i + run] == b && run < 255 {
                run += 1;
            }
            if b == 0x90 {
                rle.extend_from_slice(&[0x90, 0]);
                if run > 1 {
                    // Remaining 0x90s as a run of the literal.
                    rle.extend_from_slice(&[0x90, run as u8]);
                }
                i += run;
            } else if run >= 4 {
                rle.push(b);
                rle.extend_from_slice(&[0x90, run as u8]);
                i += run;
            } else {
                rle.extend(std::iter::repeat_n(b, run));
                i += run;
            }
        }
        let mut out = b"(This file must be converted with BinHex 4.0)\n\n:".to_vec();
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        let mut col = 0usize;
        let emit = |out: &mut Vec<u8>, value: u8, col: &mut usize| {
            out.push(BINHEX_ALPHABET[usize::from(value & 0x3f)]);
            *col += 1;
            if *col == 64 {
                out.push(b'\n');
                *col = 0;
            }
        };
        for &b in &rle {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                emit(&mut out, (acc >> bits) as u8, &mut col);
            }
        }
        if bits > 0 {
            emit(&mut out, (acc << (6 - bits)) as u8, &mut col);
        }
        out.extend_from_slice(b":\n");
        Some(out)
    }

    /// Counts/shape-only summary; no name or payload.
    pub fn summary(file: &DecodedFile) -> String {
        format!(
            "legacy-encoding name_len={} bytes={} mode={:?}",
            file.name.len(),
            file.data.len(),
            file.mode
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn sample() -> DecodedFile {
            DecodedFile {
                name: "hello.bin".into(),
                mode: Some(0o644),
                data: (0u8..=255).chain([0x90, 0x90, 0x90, 0x90, 0]).collect(),
            }
        }
        #[test]
        fn uu_xx_round_trips() {
            let file = sample();
            assert_eq!(decode_uu(&encode_uu(&file).unwrap()), Some(file.clone()));
            assert_eq!(decode_xx(&encode_xx(&file).unwrap()), Some(file));
            let empty = DecodedFile {
                data: Vec::new(),
                ..sample()
            };
            assert_eq!(decode_uu(&encode_uu(&empty).unwrap()), Some(empty));
        }
        #[test]
        fn yenc_round_trip_and_crc() {
            let file = sample();
            let wire = encode_yenc(&file).unwrap();
            let back = decode_yenc(&wire).unwrap();
            assert_eq!(back.data, file.data);
            assert_eq!(back.name, file.name);
            let mut corrupt = wire.clone();
            let pos = corrupt.windows(6).position(|w| w == b"crc32=").unwrap();
            corrupt[pos + 6] = if corrupt[pos + 6] == b'0' { b'1' } else { b'0' };
            assert_eq!(decode_yenc(&corrupt), None);
            assert_eq!(
                decode_yenc(
                    b"=ybegin line=128 size=3 name=a\n=ypart begin=1 end=3\nabc\n=yend size=3\n"
                ),
                None
            );
        }
        #[test]
        fn binhex_round_trip() {
            let file = sample();
            let wire = encode_binhex(&file, *b"TEXT", *b"ttxt").unwrap();
            let back = decode_binhex(&wire).unwrap();
            assert_eq!(back.name, file.name);
            assert_eq!(back.type_code, *b"TEXT");
            assert_eq!(back.data_fork, file.data);
            assert!(back.resource_fork.is_empty());
            let mut corrupt = wire.clone();
            let mid = corrupt.len() / 2;
            corrupt[mid] = if corrupt[mid] == b'!' { b'"' } else { b'!' };
            assert_eq!(decode_binhex(&corrupt), None);
            assert_eq!(decode_binhex(b"no colons here"), None);
        }
    }
}
