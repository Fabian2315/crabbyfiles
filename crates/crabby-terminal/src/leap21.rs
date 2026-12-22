//! Leap-21: six more terminal subsystems the crate did not have.
//!
//! The suggested Leap-21 candidates mostly already existed:
//! pane layout trees (`mux_layout.rs`), scrollback inverted
//! index (`scrollback_index.rs`), asciinema cast v2
//! (`recording.rs` + `cast_playback.rs`), grapheme width and
//! bidi segmentation (`width.rs` + `bidi_guard.rs`) and shell
//! history analytics with redaction (`history_analytics.rs` +
//! `redact.rs`). Grepping the crate for what is genuinely
//! absent turned up the ring underneath those:
//!
//! - [`xymodem`] — XMODEM / YMODEM framing: 128/1024-byte
//!   blocks, checksum and CRC-16 variants, the YMODEM batch
//!   header block (name/size/mtime/mode) and a receiver state
//!   machine with duplicate/out-of-order handling and an
//!   accept policy. Leap-20 did ZMODEM and Kermit; their
//!   ancestors, still emitted by bootloaders and `rz`/`sz`
//!   fallbacks, had no model. Nothing is written anywhere; a
//!   file offer is data until a caller with a policy says so.
//! - [`termios_model`] — the POSIX `termios` line discipline
//!   as data: input/output/control/local flag tables with
//!   Linux bit values, control characters, baud codes,
//!   `stty`-style argument parsing and rendering, raw/sane
//!   presets, a diff, and `winsize` validation. `session.rs`
//!   drives a real PTY but nothing could say what state it
//!   should be in, or parse what a user typed at `stty`.
//! - [`graphics_encode`] — the *encode* side of sixel and
//!   kitty graphics. `graphics.rs` (Leap-7) parses and bounds
//!   payloads a program sends us; nothing could produce one
//!   from pixels (exact/cube palette sixel with RLE bands,
//!   base64-chunked kitty APC) under an output cap charged
//!   before allocation. Round-trips through the Leap-7 parser.
//! - [`sauce`] — SAUCE metadata records on ANSI-art files
//!   (`.ANS`): the 128-byte `SAUCE00` trailer, `COMNT` comment
//!   blocks, datatype/filetype tables, ANSiFlags (iCE colours,
//!   letter spacing, aspect), TInfo dimensions and a
//!   strip/keep plan. A `cat`ed `.ANS` is untrusted input with
//!   a self-describing trailer; nothing read it.
//! - [`psf_font`] — PC Screen Font (PSF1/PSF2) console font
//!   files: header validation, glyph bitmap access, the
//!   Unicode mapping table (including multi-codepoint
//!   sequences), coverage queries and a PSF2 builder.
//!   `soft_font.rs` (Leap-17) is DECDLD downloadable fonts;
//!   the on-disk console font format had no parser.
//! - [`utf8_stream`] — an incremental, strict UTF-8 decoder
//!   for PTY byte streams: chunk-split-safe pending state,
//!   maximal-subpart replacement (one U+FFFD per maximal
//!   ill-formed subsequence, per Unicode/WHATWG), classified
//!   errors (overlong, surrogate, out-of-range, stray
//!   continuation, truncation) and an optional split-BOM
//!   strip. `vt.rs` lossy-decodes whole buffers one FFFD per
//!   byte; a stream decoder that agrees with every other
//!   implementation on *how many* replacements a hostile
//!   sequence produces did not exist.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is length- and count-capped *before* allocation
//! or work (pre-allocation is `min(claimed, cap)`, never a
//! claimed length), parameters outside their documented ranges
//! are refused rather than clamped into a different request,
//! forged public-field structs are re-validated at every entry
//! point, products are capped as products, arithmetic is
//! checked or saturating, scans are linear, nothing panics on
//! arbitrary bytes, retained state is bounded, and every
//! `summary` is counts/shape only — file names, titles, author
//! strings and payloads never appear in one.

/// Parse a bounded unsigned decimal integer: 1..=10 digits,
/// value at most `max`. Shared by the wire parsers below.
pub(crate) fn parse_dec_capped(bytes: &[u8], max: u64) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 19 {
        return None;
    }
    let mut value: u64 = 0;
    for &digit in bytes {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(digit - b'0'))?;
        if value > max {
            return None;
        }
    }
    Some(value)
}

/// Parse a bounded unsigned octal integer (YMODEM mode/mtime
/// fields, PSF-adjacent metadata): 1..=22 digits, value capped.
pub(crate) fn parse_oct_capped(bytes: &[u8], max: u64) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 22 {
        return None;
    }
    let mut value: u64 = 0;
    for &digit in bytes {
        if !(b'0'..=b'7').contains(&digit) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add(u64::from(digit - b'0'))?;
        if value > max {
            return None;
        }
    }
    Some(value)
}

/// True for a display-safe name field: printable ASCII or
/// UTF-8 text with no controls, no DEL, no path separators
/// when `no_separators` is set, and bounded length. Names
/// arriving from the wire are untrusted (path traversal via a
/// YMODEM/SAUCE name is a real historical bug class).
pub(crate) fn name_is_safe(name: &str, max_len: usize, no_separators: bool) -> bool {
    if name.is_empty() || name.len() > max_len {
        return false;
    }
    if name == "." || name == ".." {
        return false;
    }
    name.chars().all(|c| {
        !c.is_control()
            && c != '\u{7f}'
            && !(no_separators && (c == '/' || c == '\\'))
            && !crate::proof3::is_spoof_format(c)
    })
}

pub mod xymodem {
    //! XMODEM / YMODEM framing, receiver state machine and
    //! accept policy. Pure data: no I/O, no file writes. The
    //! caller owns the wire and the filesystem; this module
    //! owns knowing whether a block is well-formed, whether it
    //! is the block we expected, and whether an offered file
    //! may be accepted under a policy.

    use super::{name_is_safe, parse_dec_capped, parse_oct_capped};

    pub const SOH: u8 = 0x01; // 128-byte block follows
    pub const STX: u8 = 0x02; // 1024-byte block follows
    pub const EOT: u8 = 0x04;
    pub const ACK: u8 = 0x06;
    pub const NAK: u8 = 0x15;
    pub const CAN: u8 = 0x18;
    /// Receiver asks for CRC mode by sending `C` instead of NAK.
    pub const CRC_REQUEST: u8 = b'C';
    /// YMODEM-g streaming request.
    pub const G_REQUEST: u8 = b'G';
    /// Padding byte for the final short block.
    pub const PAD: u8 = 0x1a;

    /// Largest single transfer this module will plan or accept.
    pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
    /// Most files in one YMODEM batch.
    pub const MAX_BATCH_FILES: usize = 256;
    /// Longest accepted YMODEM file name.
    pub const MAX_NAME_LEN: usize = 255;
    /// Default retransmission budget before the receiver gives up.
    pub const DEFAULT_MAX_RETRIES: u32 = 10;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BlockSize {
        B128,
        B1024,
    }

    impl BlockSize {
        pub fn bytes(self) -> usize {
            match self {
                BlockSize::B128 => 128,
                BlockSize::B1024 => 1024,
            }
        }
        pub fn header(self) -> u8 {
            match self {
                BlockSize::B128 => SOH,
                BlockSize::B1024 => STX,
            }
        }
        fn from_header(b: u8) -> Option<Self> {
            match b {
                SOH => Some(BlockSize::B128),
                STX => Some(BlockSize::B1024),
                _ => None,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CheckKind {
        /// Original XMODEM: 1-byte arithmetic checksum.
        Checksum,
        /// XMODEM-CRC / YMODEM: CRC-16/XMODEM, 2 bytes, big-endian.
        Crc16,
    }

    impl CheckKind {
        pub fn bytes(self) -> usize {
            match self {
                CheckKind::Checksum => 1,
                CheckKind::Crc16 => 2,
            }
        }
    }

    /// CRC-16/XMODEM: poly 0x1021, init 0, no reflection, no
    /// final xor. Check value for `123456789` is 0x31C3.
    pub fn crc16_xmodem(data: &[u8]) -> u16 {
        let mut crc: u16 = 0;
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

    /// Original XMODEM checksum: wrapping byte sum.
    pub fn checksum(data: &[u8]) -> u8 {
        data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum XyError {
        Empty,
        TooLarge {
            what: &'static str,
            limit: u64,
            got: u64,
        },
        Malformed(&'static str),
        BadCheck,
        Refused(&'static str),
    }

    impl std::fmt::Display for XyError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                XyError::Empty => write!(f, "empty x/y-modem input"),
                XyError::TooLarge { what, limit, got } => {
                    write!(f, "{what} too large: {got} exceeds limit {limit}")
                }
                XyError::Malformed(why) => write!(f, "malformed x/y-modem input: {why}"),
                XyError::BadCheck => write!(f, "x/y-modem check value mismatch"),
                XyError::Refused(why) => write!(f, "x/y-modem refused: {why}"),
            }
        }
    }
    impl std::error::Error for XyError {}

    /// One data/header block. `data` is exactly the payload
    /// region (already padded to the block size on the wire);
    /// [`Block::encode`] pads a short payload with [`PAD`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Block {
        pub number: u8,
        pub size: BlockSize,
        pub check: CheckKind,
        pub data: Vec<u8>,
    }

    impl Block {
        /// Validate a (possibly forged) block struct.
        pub fn validate(&self) -> Result<(), XyError> {
            if self.data.len() > self.size.bytes() {
                return Err(XyError::TooLarge {
                    what: "block data",
                    limit: self.size.bytes() as u64,
                    got: self.data.len() as u64,
                });
            }
            Ok(())
        }

        /// Wire bytes: header, number, complement, padded data,
        /// check. Length is charged against the block size
        /// before the output buffer is allocated.
        pub fn encode(&self) -> Result<Vec<u8>, XyError> {
            self.validate()?;
            let total = 3 + self.size.bytes() + self.check.bytes();
            let mut out = Vec::with_capacity(total);
            out.push(self.size.header());
            out.push(self.number);
            out.push(!self.number);
            out.extend_from_slice(&self.data);
            out.resize(3 + self.size.bytes(), PAD);
            match self.check {
                CheckKind::Checksum => out.push(checksum(&out[3..])),
                CheckKind::Crc16 => {
                    let crc = crc16_xmodem(&out[3..]);
                    out.extend_from_slice(&crc.to_be_bytes());
                }
            }
            Ok(out)
        }
    }

    /// Parse one complete wire block. The check kind is the
    /// negotiated one; a block whose length does not match
    /// header+size+check exactly is refused, never truncated.
    pub fn parse_block(bytes: &[u8], check: CheckKind) -> Result<Block, XyError> {
        if bytes.is_empty() {
            return Err(XyError::Empty);
        }
        let size = BlockSize::from_header(bytes[0])
            .ok_or(XyError::Malformed("block header is not SOH/STX"))?;
        let want = 3 + size.bytes() + check.bytes();
        if bytes.len() != want {
            return Err(XyError::Malformed("block length mismatch"));
        }
        let number = bytes[1];
        if bytes[2] != !number {
            return Err(XyError::Malformed("block number complement mismatch"));
        }
        let data = &bytes[3..3 + size.bytes()];
        let tail = &bytes[3 + size.bytes()..];
        let ok = match check {
            CheckKind::Checksum => tail[0] == checksum(data),
            CheckKind::Crc16 => u16::from_be_bytes([tail[0], tail[1]]) == crc16_xmodem(data),
        };
        if !ok {
            return Err(XyError::BadCheck);
        }
        Ok(Block {
            number,
            size,
            check,
            data: data.to_vec(),
        })
    }

    /// Single-byte control messages on the wire.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Control {
        Ack,
        Nak,
        Can,
        Eot,
        CrcRequest,
        GRequest,
    }

    impl Control {
        pub fn byte(self) -> u8 {
            match self {
                Control::Ack => ACK,
                Control::Nak => NAK,
                Control::Can => CAN,
                Control::Eot => EOT,
                Control::CrcRequest => CRC_REQUEST,
                Control::GRequest => G_REQUEST,
            }
        }
        pub fn from_byte(b: u8) -> Option<Self> {
            Some(match b {
                ACK => Control::Ack,
                NAK => Control::Nak,
                CAN => Control::Can,
                EOT => Control::Eot,
                CRC_REQUEST => Control::CrcRequest,
                G_REQUEST => Control::GRequest,
                _ => return None,
            })
        }
    }

    /// A YMODEM header-block file offer. Every field is
    /// untrusted until [`accept_offer`] has run.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FileOffer {
        pub name: String,
        pub size: Option<u64>,
        /// Modification time, seconds since the epoch (octal on wire).
        pub mtime: Option<u64>,
        /// Unix mode bits (octal on wire), permission bits only.
        pub mode: Option<u32>,
    }

    impl FileOffer {
        pub fn validate(&self) -> Result<(), XyError> {
            if !name_is_safe(&self.name, MAX_NAME_LEN, true) {
                return Err(XyError::Refused("unsafe file name"));
            }
            if let Some(size) = self.size {
                if size > MAX_FILE_BYTES {
                    return Err(XyError::TooLarge {
                        what: "offered file size",
                        limit: MAX_FILE_BYTES,
                        got: size,
                    });
                }
            }
            if let Some(mode) = self.mode {
                if mode & !0o7777 != 0 {
                    return Err(XyError::Refused("mode has non-permission bits"));
                }
            }
            Ok(())
        }
    }

    /// Parse a YMODEM block-0 payload. An all-zero payload is
    /// the end-of-batch marker (`Ok(None)`). Grammar:
    /// `name NUL [size SP [mtime-octal SP [mode-octal [SP serial]]]]`
    /// with the remainder NUL padding.
    pub fn parse_header(data: &[u8]) -> Result<Option<FileOffer>, XyError> {
        if data.len() != 128 && data.len() != 1024 {
            return Err(XyError::Malformed("header block size"));
        }
        if data.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        let nul = data
            .iter()
            .position(|&b| b == 0)
            .ok_or(XyError::Malformed("header name not NUL-terminated"))?;
        if nul == 0 || nul > MAX_NAME_LEN {
            return Err(XyError::Refused("header name length"));
        }
        let name = std::str::from_utf8(&data[..nul])
            .map_err(|_| XyError::Malformed("header name is not UTF-8"))?
            .to_string();
        // Remainder up to the first NUL padding run.
        let rest = &data[nul + 1..];
        let rest_end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let rest = &rest[..rest_end];
        if rest.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return Err(XyError::Malformed("control byte in header fields"));
        }
        let mut fields = rest.split(|&b| b == b' ').filter(|f| !f.is_empty());
        let size = match fields.next() {
            Some(f) => Some(
                parse_dec_capped(f, MAX_FILE_BYTES)
                    .ok_or(XyError::Malformed("header size field"))?,
            ),
            None => None,
        };
        let mtime = match fields.next() {
            Some(f) => Some(
                parse_oct_capped(f, 0o37_777_777_777)
                    .ok_or(XyError::Malformed("header mtime field"))?,
            ),
            None => None,
        };
        let mode = match fields.next() {
            Some(f) => Some(
                parse_oct_capped(f, 0o7777).ok_or(XyError::Malformed("header mode field"))? as u32,
            ),
            None => None,
        };
        // A fourth field (serial number) is tolerated, a fifth is not.
        if fields.next().is_some() && fields.next().is_some() {
            return Err(XyError::Malformed("too many header fields"));
        }
        let offer = FileOffer {
            name,
            size,
            mtime,
            mode,
        };
        offer.validate()?;
        Ok(Some(offer))
    }

    /// Build a YMODEM block-0 payload (128 bytes, NUL padded).
    pub fn encode_header(offer: &FileOffer) -> Result<Vec<u8>, XyError> {
        offer.validate()?;
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(offer.name.as_bytes());
        out.push(0);
        // Fields are positional: a present mode with no mtime
        // still needs the mtime slot (0) or the mode would be
        // read back as the mtime. Same for size.
        if offer.size.is_some() || offer.mtime.is_some() || offer.mode.is_some() {
            out.extend_from_slice(offer.size.unwrap_or(0).to_string().as_bytes());
            if offer.mtime.is_some() || offer.mode.is_some() {
                out.push(b' ');
                out.extend_from_slice(format!("{:o}", offer.mtime.unwrap_or(0)).as_bytes());
                if let Some(mode) = offer.mode {
                    out.push(b' ');
                    out.extend_from_slice(format!("{mode:o}").as_bytes());
                }
            }
        }
        if out.len() > 128 {
            return Err(XyError::TooLarge {
                what: "encoded header",
                limit: 128,
                got: out.len() as u64,
            });
        }
        out.resize(128, 0);
        Ok(out)
    }

    /// Caller policy for accepting an offered file. Default
    /// denies nothing about content (there is none yet) but
    /// caps size and refuses executable mode bits unless the
    /// caller explicitly allows them.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AcceptPolicy {
        pub max_bytes: u64,
        pub allow_executable: bool,
        pub require_size: bool,
    }

    impl Default for AcceptPolicy {
        fn default() -> Self {
            AcceptPolicy {
                max_bytes: MAX_FILE_BYTES,
                allow_executable: false,
                require_size: false,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Decision {
        Accept,
        Refuse(&'static str),
    }

    pub fn accept_offer(offer: &FileOffer, policy: &AcceptPolicy) -> Decision {
        if offer.validate().is_err() {
            return Decision::Refuse("offer failed validation");
        }
        match offer.size {
            Some(size) if size > policy.max_bytes.min(MAX_FILE_BYTES) => {
                return Decision::Refuse("offered size over policy cap");
            }
            None if policy.require_size => {
                return Decision::Refuse("offer has no size");
            }
            _ => {}
        }
        if !policy.allow_executable && offer.mode.is_some_and(|m| m & 0o111 != 0) {
            return Decision::Refuse("executable mode not allowed");
        }
        Decision::Accept
    }

    /// Sender-side plan: how many blocks a payload needs and
    /// how much padding the last one carries. Charged as a
    /// product before any block is encoded.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SendPlan {
        pub blocks: u64,
        pub padding: u64,
        pub wire_bytes: u64,
    }

    pub fn plan_send(
        data_len: u64,
        size: BlockSize,
        check: CheckKind,
    ) -> Result<SendPlan, XyError> {
        if data_len > MAX_FILE_BYTES {
            return Err(XyError::TooLarge {
                what: "send payload",
                limit: MAX_FILE_BYTES,
                got: data_len,
            });
        }
        let per = size.bytes() as u64;
        let blocks = data_len.div_ceil(per);
        let padding = blocks * per - data_len;
        let wire_bytes = blocks
            .checked_mul(3 + per + check.bytes() as u64)
            .ok_or(XyError::Malformed("wire size overflow"))?;
        Ok(SendPlan {
            blocks,
            padding,
            wire_bytes,
        })
    }

    /// Encode block `index` (0-based) of `data` for sending.
    /// Block numbers start at 1 and wrap modulo 256, per spec.
    pub fn encode_data_block(
        data: &[u8],
        index: u64,
        size: BlockSize,
        check: CheckKind,
    ) -> Result<Block, XyError> {
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(XyError::TooLarge {
                what: "send payload",
                limit: MAX_FILE_BYTES,
                got: data.len() as u64,
            });
        }
        let per = size.bytes() as u64;
        let start = index
            .checked_mul(per)
            .ok_or(XyError::Malformed("block index overflow"))?;
        // Empty data still has exactly one (index 0) block;
        // exempting it let index 1 slice data[128..0] and panic.
        if start > data.len() as u64 || (start == data.len() as u64 && !data.is_empty()) {
            return Err(XyError::Refused("block index past end of data"));
        }
        let start = start as usize;
        let end = (start + size.bytes()).min(data.len());
        Ok(Block {
            number: ((index + 1) % 256) as u8,
            size,
            check,
            data: data[start..end].to_vec(),
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Protocol {
        Xmodem,
        Ymodem,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum RxEvent {
        /// YMODEM header accepted; data blocks follow from 1.
        Header(FileOffer),
        /// Data block accepted; `bytes` is the payload region
        /// length (the caller truncates the final block to the
        /// offered size when one was given).
        Data { number: u8, bytes: usize },
        /// Retransmission of the previous block: ACK it again,
        /// append nothing.
        Duplicate { number: u8 },
        /// Wrong block number: NAK and wait for `expected`.
        OutOfOrder { expected: u8, got: u8 },
        /// EOT for the current file.
        FileComplete { total_bytes: u64 },
        /// YMODEM end-of-batch header.
        BatchComplete { files: usize },
        /// CAN CAN (or retry budget exhausted): abort.
        Aborted,
    }

    /// Receiver state machine. Retained state is counters and
    /// the current offer only — payload bytes are handed back
    /// in events, never accumulated here, so a hostile sender
    /// cannot grow this struct.
    #[derive(Clone, Debug)]
    pub struct Receiver {
        protocol: Protocol,
        check: CheckKind,
        policy: AcceptPolicy,
        expected: u8,
        awaiting_header: bool,
        in_file: bool,
        file_bytes: u64,
        file_cap: u64,
        files_done: usize,
        retries: u32,
        max_retries: u32,
        can_streak: u32,
        finished: bool,
    }

    impl Receiver {
        pub fn new(protocol: Protocol, check: CheckKind, policy: AcceptPolicy) -> Self {
            Receiver {
                protocol,
                check,
                policy,
                expected: match protocol {
                    Protocol::Xmodem => 1,
                    Protocol::Ymodem => 0,
                },
                awaiting_header: protocol == Protocol::Ymodem,
                in_file: protocol == Protocol::Xmodem,
                file_bytes: 0,
                file_cap: policy.max_bytes.min(MAX_FILE_BYTES),
                files_done: 0,
                retries: 0,
                max_retries: DEFAULT_MAX_RETRIES,
                can_streak: 0,
                finished: false,
            }
        }

        pub fn with_max_retries(mut self, max_retries: u32) -> Self {
            self.max_retries = max_retries.min(1000);
            self
        }

        pub fn is_finished(&self) -> bool {
            self.finished
        }

        /// The byte the receiver should send to start/restart
        /// negotiation for the negotiated check kind.
        pub fn negotiation_byte(&self) -> u8 {
            match self.check {
                CheckKind::Checksum => NAK,
                CheckKind::Crc16 => CRC_REQUEST,
            }
        }

        fn note_retry(&mut self) -> Result<(), XyError> {
            self.retries = self.retries.saturating_add(1);
            if self.retries > self.max_retries {
                self.finished = true;
                return Err(XyError::Refused("retry budget exhausted"));
            }
            Ok(())
        }

        /// Feed one complete wire block.
        pub fn feed_block(&mut self, bytes: &[u8]) -> Result<RxEvent, XyError> {
            if self.finished {
                return Err(XyError::Refused("receiver already finished"));
            }
            self.can_streak = 0;
            let block = match parse_block(bytes, self.check) {
                Ok(b) => b,
                Err(e) => {
                    self.note_retry()?;
                    return Err(e);
                }
            };
            if self.awaiting_header {
                if block.number != 0 {
                    self.note_retry()?;
                    return Ok(RxEvent::OutOfOrder {
                        expected: 0,
                        got: block.number,
                    });
                }
                return match parse_header(&block.data)? {
                    None => {
                        self.finished = true;
                        Ok(RxEvent::BatchComplete {
                            files: self.files_done,
                        })
                    }
                    Some(offer) => {
                        if self.files_done >= MAX_BATCH_FILES {
                            self.finished = true;
                            return Err(XyError::Refused("batch file count cap"));
                        }
                        if let Decision::Refuse(why) = accept_offer(&offer, &self.policy) {
                            self.finished = true;
                            return Err(XyError::Refused(why));
                        }
                        self.file_cap = offer
                            .size
                            .unwrap_or(self.policy.max_bytes)
                            .min(self.policy.max_bytes)
                            .min(MAX_FILE_BYTES);
                        self.awaiting_header = false;
                        self.in_file = true;
                        self.expected = 1;
                        self.file_bytes = 0;
                        self.retries = 0;
                        Ok(RxEvent::Header(offer))
                    }
                };
            }
            if !self.in_file {
                return Err(XyError::Refused("data block outside a file"));
            }
            if block.number == self.expected.wrapping_sub(1) && self.file_bytes > 0 {
                // Duplicate of the last accepted block (our ACK
                // was lost): ACK again, append nothing.
                return Ok(RxEvent::Duplicate {
                    number: block.number,
                });
            }
            if block.number != self.expected {
                self.note_retry()?;
                return Ok(RxEvent::OutOfOrder {
                    expected: self.expected,
                    got: block.number,
                });
            }
            // Charge the cap before the caller appends anything.
            let next = self
                .file_bytes
                .checked_add(block.data.len() as u64)
                .ok_or(XyError::Malformed("file size overflow"))?;
            // The final block may overrun the offered size by
            // less than one block of padding; more is hostile.
            if next > self.file_cap.saturating_add(block.size.bytes() as u64) {
                self.finished = true;
                return Err(XyError::TooLarge {
                    what: "received file bytes",
                    limit: self.file_cap,
                    got: next,
                });
            }
            self.file_bytes = next;
            self.expected = self.expected.wrapping_add(1);
            self.retries = 0;
            Ok(RxEvent::Data {
                number: block.number,
                bytes: block.data.len(),
            })
        }

        /// Feed a single control byte (EOT / CAN).
        pub fn feed_control(&mut self, byte: u8) -> Result<Option<RxEvent>, XyError> {
            if self.finished {
                return Err(XyError::Refused("receiver already finished"));
            }
            match byte {
                EOT if self.in_file => {
                    self.in_file = false;
                    self.files_done = self.files_done.saturating_add(1);
                    let total = self.file_bytes.min(self.file_cap);
                    self.file_bytes = 0;
                    match self.protocol {
                        Protocol::Xmodem => {
                            self.finished = true;
                        }
                        Protocol::Ymodem => {
                            self.awaiting_header = true;
                            self.expected = 0;
                        }
                    }
                    Ok(Some(RxEvent::FileComplete { total_bytes: total }))
                }
                CAN => {
                    self.can_streak = self.can_streak.saturating_add(1);
                    if self.can_streak >= 2 {
                        self.finished = true;
                        Ok(Some(RxEvent::Aborted))
                    } else {
                        Ok(None)
                    }
                }
                _ => Ok(None),
            }
        }

        /// Counts/shape only: never a file name.
        pub fn summary(&self) -> String {
            format!(
                "xymodem protocol={:?} check={:?} files={} file_bytes={} expected={} finished={}",
                self.protocol,
                self.check,
                self.files_done,
                self.file_bytes,
                self.expected,
                self.finished
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn wire(number: u8, data: &[u8], size: BlockSize, check: CheckKind) -> Vec<u8> {
            Block {
                number,
                size,
                check,
                data: data.to_vec(),
            }
            .encode()
            .unwrap()
        }

        #[test]
        fn crc_and_checksum_vectors() {
            assert_eq!(crc16_xmodem(b"123456789"), 0x31c3);
            assert_eq!(crc16_xmodem(b""), 0);
            assert_eq!(checksum(b"\x01\x02\xff"), 2);
            assert_eq!(checksum(b""), 0);
        }

        #[test]
        fn block_round_trip_both_sizes_and_checks() {
            for size in [BlockSize::B128, BlockSize::B1024] {
                for check in [CheckKind::Checksum, CheckKind::Crc16] {
                    let bytes = wire(7, b"hello", size, check);
                    assert_eq!(bytes.len(), 3 + size.bytes() + check.bytes());
                    assert_eq!(bytes[2], !7);
                    let parsed = parse_block(&bytes, check).unwrap();
                    assert_eq!(parsed.number, 7);
                    assert_eq!(&parsed.data[..5], b"hello");
                    assert!(parsed.data[5..].iter().all(|&b| b == PAD));
                }
            }
        }

        #[test]
        fn hostile_blocks_refused() {
            assert_eq!(parse_block(&[], CheckKind::Crc16), Err(XyError::Empty));
            let mut bytes = wire(1, b"x", BlockSize::B128, CheckKind::Crc16);
            bytes[2] = 0; // break complement
            assert!(matches!(
                parse_block(&bytes, CheckKind::Crc16),
                Err(XyError::Malformed(_))
            ));
            let mut bytes = wire(1, b"x", BlockSize::B128, CheckKind::Crc16);
            bytes[10] ^= 0xff; // corrupt payload
            assert_eq!(
                parse_block(&bytes, CheckKind::Crc16),
                Err(XyError::BadCheck)
            );
            let bytes = wire(1, b"x", BlockSize::B128, CheckKind::Checksum);
            // Wrong negotiated check kind: length mismatch, refused.
            assert!(parse_block(&bytes, CheckKind::Crc16).is_err());
            // Truncated and overlong both refused, never clamped.
            let bytes = wire(1, b"x", BlockSize::B128, CheckKind::Crc16);
            assert!(parse_block(&bytes[..bytes.len() - 1], CheckKind::Crc16).is_err());
            let mut long = bytes.clone();
            long.push(0);
            assert!(parse_block(&long, CheckKind::Crc16).is_err());
            // Forged struct with oversized data.
            let forged = Block {
                number: 1,
                size: BlockSize::B128,
                check: CheckKind::Crc16,
                data: vec![0; 129],
            };
            assert!(forged.encode().is_err());
        }

        #[test]
        fn header_round_trip_and_batch_end() {
            let offer = FileOffer {
                name: "notes.txt".into(),
                size: Some(1234),
                mtime: Some(1_700_000_000),
                mode: Some(0o644),
            };
            let payload = encode_header(&offer).unwrap();
            assert_eq!(payload.len(), 128);
            assert_eq!(parse_header(&payload).unwrap(), Some(offer));
            assert_eq!(parse_header(&[0u8; 128]).unwrap(), None);
            // Name only.
            let bare = FileOffer {
                name: "a".into(),
                size: None,
                mtime: None,
                mode: None,
            };
            assert_eq!(
                parse_header(&encode_header(&bare).unwrap()).unwrap(),
                Some(bare)
            );
        }

        #[test]
        fn hostile_headers_refused() {
            let mut payload = vec![0u8; 128];
            payload[..9].copy_from_slice(b"../etc/pw");
            assert!(parse_header(&payload).is_err());
            let mut payload = vec![0u8; 128];
            payload[..4].copy_from_slice(b"a/b\0");
            assert!(parse_header(&payload).is_err());
            // Oversized claimed size.
            let mut payload = vec![0u8; 128];
            payload[..14].copy_from_slice(b"f\0 99999999999");
            assert!(parse_header(&payload).is_err());
            // No NUL terminator at all.
            assert!(parse_header(&[b'a'; 128]).is_err());
            // Control byte in fields.
            let mut payload = vec![0u8; 128];
            payload[..5].copy_from_slice(b"f\0 1\x01");
            assert!(parse_header(&payload).is_err());
            // Non-octal mode.
            let mut payload = vec![0u8; 128];
            payload[..9].copy_from_slice(b"f\0 1 1 89");
            assert!(parse_header(&payload).is_err());
            assert!(parse_header(&[0u8; 64]).is_err());
        }

        #[test]
        fn accept_policy_gates() {
            let offer = FileOffer {
                name: "run.sh".into(),
                size: Some(10),
                mtime: None,
                mode: Some(0o755),
            };
            assert!(matches!(
                accept_offer(&offer, &AcceptPolicy::default()),
                Decision::Refuse(_)
            ));
            let allow = AcceptPolicy {
                allow_executable: true,
                ..Default::default()
            };
            assert_eq!(accept_offer(&offer, &allow), Decision::Accept);
            let small = AcceptPolicy {
                max_bytes: 5,
                allow_executable: true,
                ..Default::default()
            };
            assert!(matches!(accept_offer(&offer, &small), Decision::Refuse(_)));
            let nosize = FileOffer {
                size: None,
                ..offer.clone()
            };
            let require = AcceptPolicy {
                require_size: true,
                allow_executable: true,
                ..Default::default()
            };
            assert!(matches!(
                accept_offer(&nosize, &require),
                Decision::Refuse(_)
            ));
        }

        #[test]
        fn send_plan_and_block_numbers_wrap() {
            let plan = plan_send(300, BlockSize::B128, CheckKind::Crc16).unwrap();
            assert_eq!(plan.blocks, 3);
            assert_eq!(plan.padding, 84);
            assert_eq!(plan.wire_bytes, 3 * 133);
            assert_eq!(
                plan_send(0, BlockSize::B128, CheckKind::Checksum)
                    .unwrap()
                    .blocks,
                0
            );
            assert!(plan_send(MAX_FILE_BYTES + 1, BlockSize::B128, CheckKind::Crc16).is_err());
            let data = vec![7u8; 128 * 260];
            let block = encode_data_block(&data, 255, BlockSize::B128, CheckKind::Crc16).unwrap();
            assert_eq!(block.number, 0); // (255+1) % 256
            let block = encode_data_block(&data, 256, BlockSize::B128, CheckKind::Crc16).unwrap();
            assert_eq!(block.number, 1);
            assert!(encode_data_block(&data, 10_000, BlockSize::B128, CheckKind::Crc16).is_err());
            assert!(encode_data_block(b"x", u64::MAX, BlockSize::B128, CheckKind::Crc16).is_err());
        }

        #[test]
        fn receiver_xmodem_flow_with_duplicate() {
            let mut rx = Receiver::new(Protocol::Xmodem, CheckKind::Crc16, AcceptPolicy::default());
            assert_eq!(rx.negotiation_byte(), CRC_REQUEST);
            let b1 = wire(1, b"first", BlockSize::B128, CheckKind::Crc16);
            assert!(matches!(
                rx.feed_block(&b1).unwrap(),
                RxEvent::Data { number: 1, .. }
            ));
            // Retransmission after a lost ACK.
            assert_eq!(
                rx.feed_block(&b1).unwrap(),
                RxEvent::Duplicate { number: 1 }
            );
            // Out of order.
            let b3 = wire(3, b"third", BlockSize::B128, CheckKind::Crc16);
            assert_eq!(
                rx.feed_block(&b3).unwrap(),
                RxEvent::OutOfOrder {
                    expected: 2,
                    got: 3
                }
            );
            let b2 = wire(2, b"second", BlockSize::B128, CheckKind::Crc16);
            assert!(matches!(rx.feed_block(&b2).unwrap(), RxEvent::Data { .. }));
            assert_eq!(
                rx.feed_control(EOT).unwrap(),
                Some(RxEvent::FileComplete { total_bytes: 256 })
            );
            assert!(rx.is_finished());
            assert!(rx.feed_block(&b1).is_err());
        }

        #[test]
        fn receiver_ymodem_batch_flow() {
            let mut rx = Receiver::new(Protocol::Ymodem, CheckKind::Crc16, AcceptPolicy::default());
            let offer = FileOffer {
                name: "f.bin".into(),
                size: Some(200),
                mtime: None,
                mode: Some(0o644),
            };
            let header = wire(
                0,
                &encode_header(&offer).unwrap(),
                BlockSize::B128,
                CheckKind::Crc16,
            );
            // Header fields are positional: mode without mtime
            // round-trips with mtime = Some(0), never shifted.
            let expected = FileOffer {
                mtime: Some(0),
                ..offer.clone()
            };
            assert_eq!(rx.feed_block(&header).unwrap(), RxEvent::Header(expected));
            for n in 1..=2u8 {
                let b = wire(n, &[n; 128], BlockSize::B128, CheckKind::Crc16);
                assert!(matches!(rx.feed_block(&b).unwrap(), RxEvent::Data { .. }));
            }
            // 256 received, offered 200: padding overrun < 1 block.
            assert_eq!(
                rx.feed_control(EOT).unwrap(),
                Some(RxEvent::FileComplete { total_bytes: 200 })
            );
            let end = wire(0, &[0u8; 128], BlockSize::B128, CheckKind::Crc16);
            assert_eq!(
                rx.feed_block(&end).unwrap(),
                RxEvent::BatchComplete { files: 1 }
            );
        }

        #[test]
        fn receiver_hostile_sender_capped() {
            // Offer claims 10 bytes, sender keeps sending.
            let mut rx = Receiver::new(Protocol::Ymodem, CheckKind::Crc16, AcceptPolicy::default());
            let offer = FileOffer {
                name: "f".into(),
                size: Some(10),
                mtime: None,
                mode: None,
            };
            let header = wire(
                0,
                &encode_header(&offer).unwrap(),
                BlockSize::B128,
                CheckKind::Crc16,
            );
            rx.feed_block(&header).unwrap();
            let b1 = wire(1, &[0; 128], BlockSize::B128, CheckKind::Crc16);
            rx.feed_block(&b1).unwrap(); // 128 <= 10 + 128 padding allowance
            let b2 = wire(2, &[0; 128], BlockSize::B128, CheckKind::Crc16);
            assert!(matches!(rx.feed_block(&b2), Err(XyError::TooLarge { .. })));
            // CAN CAN aborts; single CAN does not.
            let mut rx = Receiver::new(
                Protocol::Xmodem,
                CheckKind::Checksum,
                AcceptPolicy::default(),
            );
            assert_eq!(rx.negotiation_byte(), NAK);
            assert_eq!(rx.feed_control(CAN).unwrap(), None);
            assert_eq!(rx.feed_control(CAN).unwrap(), Some(RxEvent::Aborted));
            // Retry budget: corrupt blocks eventually refused.
            let mut rx = Receiver::new(Protocol::Xmodem, CheckKind::Crc16, AcceptPolicy::default())
                .with_max_retries(2);
            let mut bad = wire(1, b"x", BlockSize::B128, CheckKind::Crc16);
            bad[5] ^= 1;
            assert!(rx.feed_block(&bad).is_err());
            assert!(rx.feed_block(&bad).is_err());
            assert!(rx.feed_block(&bad).is_err());
            assert!(rx.is_finished());
            // Summary never carries a name.
            assert!(!rx.summary().contains("f.bin"));
        }

        #[test]
        fn control_bytes_round_trip() {
            for c in [
                Control::Ack,
                Control::Nak,
                Control::Can,
                Control::Eot,
                Control::CrcRequest,
                Control::GRequest,
            ] {
                assert_eq!(Control::from_byte(c.byte()), Some(c));
            }
            assert_eq!(Control::from_byte(0), None);
        }
    }
}

pub mod termios_model {
    //! POSIX `termios` line discipline as pure data, with
    //! Linux flag bit values, `stty`-style parsing/rendering,
    //! raw/sane presets and `winsize` validation. Nothing here
    //! touches a real fd; the session layer owns applying a
    //! validated model, this module owns knowing what the
    //! flags mean and refusing nonsense combinations.

    use super::parse_dec_capped;

    /// Most `stty` tokens accepted in one parse (charged first).
    pub const MAX_STTY_TOKENS: usize = 128;
    /// Longest single `stty` token.
    pub const MAX_TOKEN_LEN: usize = 32;
    /// Control-character slots modelled (Linux `NCCS`).
    pub const NCCS: usize = 32;
    /// `_POSIX_VDISABLE`: a control char set to this is off.
    pub const VDISABLE: u8 = 0;
    /// Largest rows/cols a winsize may claim.
    pub const MAX_WINSIZE_DIM: u16 = 10_000;
    /// Largest rows*cols product a winsize may claim.
    pub const MAX_WINSIZE_CELLS: u64 = 4_000_000;

    // Control-character indices (Linux).
    pub const VINTR: usize = 0;
    pub const VQUIT: usize = 1;
    pub const VERASE: usize = 2;
    pub const VKILL: usize = 3;
    pub const VEOF: usize = 4;
    pub const VTIME: usize = 5;
    pub const VMIN: usize = 6;
    pub const VSTART: usize = 8;
    pub const VSTOP: usize = 9;
    pub const VSUSP: usize = 10;
    pub const VEOL: usize = 11;
    pub const VREPRINT: usize = 12;
    pub const VDISCARD: usize = 13;
    pub const VWERASE: usize = 14;
    pub const VLNEXT: usize = 15;
    pub const VEOL2: usize = 16;

    /// Which flag word a named flag lives in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FlagWord {
        Input,
        Output,
        Control,
        Local,
    }

    #[derive(Clone, Copy, Debug)]
    pub struct FlagDef {
        pub name: &'static str,
        pub word: FlagWord,
        pub bit: u32,
    }

    const fn f(name: &'static str, word: FlagWord, bit: u32) -> FlagDef {
        FlagDef { name, word, bit }
    }

    /// Named boolean flags with Linux bit values. Multi-bit
    /// fields (`CSIZE`, `CBAUD`, delay masks) are handled
    /// separately and deliberately not in this table, so a
    /// boolean toggle can never corrupt a field.
    pub const FLAGS: &[FlagDef] = &[
        // Input (c_iflag).
        f("ignbrk", FlagWord::Input, 0o1),
        f("brkint", FlagWord::Input, 0o2),
        f("ignpar", FlagWord::Input, 0o4),
        f("parmrk", FlagWord::Input, 0o10),
        f("inpck", FlagWord::Input, 0o20),
        f("istrip", FlagWord::Input, 0o40),
        f("inlcr", FlagWord::Input, 0o100),
        f("igncr", FlagWord::Input, 0o200),
        f("icrnl", FlagWord::Input, 0o400),
        f("ixon", FlagWord::Input, 0o2000),
        f("ixany", FlagWord::Input, 0o4000),
        f("ixoff", FlagWord::Input, 0o10000),
        f("imaxbel", FlagWord::Input, 0o20000),
        f("iutf8", FlagWord::Input, 0o40000),
        // Output (c_oflag).
        f("opost", FlagWord::Output, 0o1),
        f("onlcr", FlagWord::Output, 0o2),
        f("ocrnl", FlagWord::Output, 0o4),
        f("onocr", FlagWord::Output, 0o10),
        f("onlret", FlagWord::Output, 0o20),
        f("ofill", FlagWord::Output, 0o100),
        f("ofdel", FlagWord::Output, 0o200),
        // Control (c_cflag), boolean bits only.
        f("cstopb", FlagWord::Control, 0o100),
        f("cread", FlagWord::Control, 0o200),
        f("parenb", FlagWord::Control, 0o400),
        f("parodd", FlagWord::Control, 0o1000),
        f("hupcl", FlagWord::Control, 0o2000),
        f("clocal", FlagWord::Control, 0o4000),
        // Local (c_lflag).
        f("isig", FlagWord::Local, 0o1),
        f("icanon", FlagWord::Local, 0o2),
        f("echo", FlagWord::Local, 0o10),
        f("echoe", FlagWord::Local, 0o20),
        f("echok", FlagWord::Local, 0o40),
        f("echonl", FlagWord::Local, 0o100),
        f("noflsh", FlagWord::Local, 0o200),
        f("tostop", FlagWord::Local, 0o400),
        f("echoctl", FlagWord::Local, 0o1000),
        f("echoprt", FlagWord::Local, 0o2000),
        f("echoke", FlagWord::Local, 0o4000),
        f("flusho", FlagWord::Local, 0o10000),
        f("pendin", FlagWord::Local, 0o40000),
        f("iexten", FlagWord::Local, 0o100000),
        f("extproc", FlagWord::Local, 0o200000),
    ];

    /// `CSIZE` field mask and values in `c_cflag`.
    pub const CSIZE_MASK: u32 = 0o60;
    pub const CS5: u32 = 0o0;
    pub const CS6: u32 = 0o20;
    pub const CS7: u32 = 0o40;
    pub const CS8: u32 = 0o60;

    /// Control characters `stty` can name, with their slot.
    pub const CC_NAMES: &[(&str, usize)] = &[
        ("intr", VINTR),
        ("quit", VQUIT),
        ("erase", VERASE),
        ("kill", VKILL),
        ("eof", VEOF),
        ("start", VSTART),
        ("stop", VSTOP),
        ("susp", VSUSP),
        ("eol", VEOL),
        ("rprnt", VREPRINT),
        ("flush", VDISCARD),
        ("werase", VWERASE),
        ("lnext", VLNEXT),
        ("eol2", VEOL2),
    ];

    /// Baud rates `stty` accepts as a bare number or `ispeed`/
    /// `ospeed` value. 0 means hang up (B0).
    pub const BAUD_RATES: &[u32] = &[
        0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
        115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000,
        2500000, 3000000, 3500000, 4000000,
    ];

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TermiosError {
        Empty,
        TooLarge {
            what: &'static str,
            limit: u64,
            got: u64,
        },
        Malformed(&'static str),
        Unknown(&'static str),
        Refused(&'static str),
    }

    impl std::fmt::Display for TermiosError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                TermiosError::Empty => write!(f, "empty termios input"),
                TermiosError::TooLarge { what, limit, got } => {
                    write!(f, "{what} too large: {got} exceeds limit {limit}")
                }
                TermiosError::Malformed(why) => write!(f, "malformed termios input: {why}"),
                TermiosError::Unknown(what) => write!(f, "unknown termios {what}"),
                TermiosError::Refused(why) => write!(f, "termios refused: {why}"),
            }
        }
    }
    impl std::error::Error for TermiosError {}

    /// The line-discipline state. Public fields (callers build
    /// these from a real `tcgetattr`), re-validated at every
    /// entry point below.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Termios {
        pub iflag: u32,
        pub oflag: u32,
        pub cflag: u32,
        pub lflag: u32,
        pub cc: [u8; NCCS],
        pub ispeed: u32,
        pub ospeed: u32,
    }

    fn known_mask(word: FlagWord) -> u32 {
        let mut mask = 0u32;
        for def in FLAGS {
            if def.word == word {
                mask |= def.bit;
            }
        }
        if word == FlagWord::Control {
            mask |= CSIZE_MASK;
        }
        mask
    }

    impl Termios {
        /// A conventional cooked-mode terminal: `stty sane`
        /// territory, 38400 baud, 8-bit chars, canonical echo
        /// with signals and flow control.
        pub fn sane() -> Self {
            let mut t = Termios {
                iflag: 0,
                oflag: 0,
                cflag: CS8,
                lflag: 0,
                cc: [VDISABLE; NCCS],
                ispeed: 38400,
                ospeed: 38400,
            };
            for name in [
                "brkint", "icrnl", "ixon", "imaxbel", "iutf8", "opost", "onlcr", "cread", "hupcl",
                "isig", "icanon", "echo", "echoe", "echok", "echoctl", "echoke", "iexten",
            ] {
                t.set_flag(name, true)
                    .expect("sane flag names are in FLAGS");
            }
            t.cc[VINTR] = 0x03; // ^C
            t.cc[VQUIT] = 0x1c; // ^\
            t.cc[VERASE] = 0x7f; // DEL
            t.cc[VKILL] = 0x15; // ^U
            t.cc[VEOF] = 0x04; // ^D
            t.cc[VTIME] = 0;
            t.cc[VMIN] = 1;
            t.cc[VSTART] = 0x11; // ^Q
            t.cc[VSTOP] = 0x13; // ^S
            t.cc[VSUSP] = 0x1a; // ^Z
            t.cc[VREPRINT] = 0x12; // ^R
            t.cc[VDISCARD] = 0x0f; // ^O
            t.cc[VWERASE] = 0x17; // ^W
            t.cc[VLNEXT] = 0x16; // ^V
            t
        }

        /// `cfmakeraw` semantics applied to `self`: no input or
        /// output processing, no echo/canonical/signals, 8-bit
        /// chars, `VMIN=1 VTIME=0`. Speeds are preserved.
        pub fn raw(mut self) -> Self {
            self.iflag &= !(0o1 | 0o2 | 0o10 | 0o20 | 0o40 | 0o100 | 0o200 | 0o400 | 0o2000);
            self.oflag &= !0o1; // opost
            self.lflag &= !(0o10 | 0o2 | 0o1 | 0o100000); // echo icanon isig iexten
            self.cflag = (self.cflag & !(CSIZE_MASK | 0o400)) | CS8; // cs8, no parity
            self.cc[VMIN] = 1;
            self.cc[VTIME] = 0;
            self
        }

        pub fn flag(&self, name: &str) -> Option<bool> {
            let def = FLAGS.iter().find(|d| d.name == name)?;
            let word = match def.word {
                FlagWord::Input => self.iflag,
                FlagWord::Output => self.oflag,
                FlagWord::Control => self.cflag,
                FlagWord::Local => self.lflag,
            };
            Some(word & def.bit != 0)
        }

        pub fn set_flag(&mut self, name: &str, on: bool) -> Result<(), TermiosError> {
            let def = FLAGS
                .iter()
                .find(|d| d.name == name)
                .ok_or(TermiosError::Unknown("flag name"))?;
            let word = match def.word {
                FlagWord::Input => &mut self.iflag,
                FlagWord::Output => &mut self.oflag,
                FlagWord::Control => &mut self.cflag,
                FlagWord::Local => &mut self.lflag,
            };
            if on {
                *word |= def.bit;
            } else {
                *word &= !def.bit;
            }
            Ok(())
        }

        /// Bits set in the flag words that this model does not
        /// name (delay masks, `CBAUD`, platform extensions).
        /// Reported, not refused: a real `tcgetattr` may carry
        /// them and dropping them silently would be worse.
        pub fn unknown_bits(&self) -> (u32, u32, u32, u32) {
            (
                self.iflag & !known_mask(FlagWord::Input),
                self.oflag & !known_mask(FlagWord::Output),
                self.cflag & !known_mask(FlagWord::Control),
                self.lflag & !known_mask(FlagWord::Local),
            )
        }

        /// Validate combinations a forged struct could get
        /// wrong: baud rates from the table, and parity bits
        /// only meaningful with `parenb` (refused, not ignored,
        /// because `stty parodd` alone is a user error).
        pub fn validate(&self) -> Result<(), TermiosError> {
            for speed in [self.ispeed, self.ospeed] {
                if !BAUD_RATES.contains(&speed) {
                    return Err(TermiosError::Refused("baud rate not in table"));
                }
            }
            if self.flag("parodd") == Some(true) && self.flag("parenb") != Some(true) {
                return Err(TermiosError::Refused("parodd without parenb"));
            }
            Ok(())
        }

        /// Character size in bits (5..=8) from the CSIZE field.
        pub fn char_size(&self) -> u8 {
            match self.cflag & CSIZE_MASK {
                CS5 => 5,
                CS6 => 6,
                CS7 => 7,
                _ => 8,
            }
        }

        /// True when reads return as soon as any byte is
        /// available (`VMIN=1, VTIME=0`, non-canonical): the
        /// mode a full-screen program expects.
        pub fn is_rawish(&self) -> bool {
            self.flag("icanon") == Some(false)
                && self.flag("echo") == Some(false)
                && self.cc[VMIN] >= 1
        }

        /// `stty -a`-style rendering: speed line, control
        /// chars in caret notation, then every named flag as
        /// `name` / `-name`. Deterministic order (table order).
        pub fn render_stty(&self) -> Result<String, TermiosError> {
            self.validate()?;
            let mut out = format!(
                "speed {} baud; ispeed {} baud; ospeed {} baud;\n",
                self.ospeed, self.ispeed, self.ospeed
            );
            let mut parts: Vec<String> = Vec::new();
            for (name, slot) in CC_NAMES {
                parts.push(format!("{name} = {}", caret_notation(self.cc[*slot])));
            }
            parts.push(format!(
                "min = {}; time = {}",
                self.cc[VMIN], self.cc[VTIME]
            ));
            out.push_str(&parts.join("; "));
            out.push_str(";\n");
            let mut flags: Vec<String> = Vec::new();
            for def in FLAGS {
                let on = self.flag(def.name).unwrap_or(false);
                flags.push(if on {
                    def.name.to_string()
                } else {
                    format!("-{}", def.name)
                });
            }
            flags.push(format!("cs{}", self.char_size()));
            out.push_str(&flags.join(" "));
            out.push('\n');
            Ok(out)
        }

        /// Counts/shape only.
        pub fn summary(&self) -> String {
            let set = FLAGS
                .iter()
                .filter(|d| self.flag(d.name) == Some(true))
                .count();
            format!(
                "termios flags_set={set}/{} cs{} ispeed={} ospeed={} canonical={} echo={}",
                FLAGS.len(),
                self.char_size(),
                self.ispeed,
                self.ospeed,
                self.flag("icanon").unwrap_or(false),
                self.flag("echo").unwrap_or(false)
            )
        }
    }

    /// Caret notation for a control character: `^C`, `^?` for
    /// DEL, `<undef>` for [`VDISABLE`], the literal character
    /// for printable bytes.
    pub fn caret_notation(byte: u8) -> String {
        match byte {
            VDISABLE => "<undef>".to_string(),
            0x7f => "^?".to_string(),
            0x01..=0x1f => format!("^{}", (byte + 0x40) as char),
            0x20..=0x7e => (byte as char).to_string(),
            _ => format!("\\x{byte:02x}"),
        }
    }

    /// Parse caret notation / a literal char / `undef` back
    /// to a byte. `^-` and `undef` mean disabled.
    pub fn parse_caret(text: &str) -> Result<u8, TermiosError> {
        let bytes = text.as_bytes();
        match bytes {
            b"undef" | b"^-" => Ok(VDISABLE),
            [b'^', b'?'] => Ok(0x7f),
            [b'^', c] if (0x40..=0x5f).contains(c) => Ok(c - 0x40),
            // A bare '^' is not a literal: it is a truncated
            // caret sequence and must not silently become 0x5e.
            [c] if (0x20..=0x7e).contains(c) && *c != b'^' => Ok(*c),
            _ => Err(TermiosError::Malformed("control character notation")),
        }
    }

    /// Apply `stty`-style arguments to a base state and return
    /// the result. Grammar (subset, strict): `flag` / `-flag`,
    /// `cs5..cs8`, `raw` / `-raw` (back to sane-ish cooked:
    /// canonical+echo+isig+opost+icrnl), `sane`, `cooked`,
    /// `echo` etc. via the flag table, `intr ^C`-style pairs,
    /// `min N`, `time N`, `ispeed N`, `ospeed N`, and a bare
    /// baud number. Token count and length are charged before
    /// any token is examined; an unknown token refuses the
    /// whole parse rather than applying a prefix.
    pub fn parse_stty(base: &Termios, args: &str) -> Result<Termios, TermiosError> {
        if args.len() > MAX_STTY_TOKENS * (MAX_TOKEN_LEN + 1) {
            return Err(TermiosError::TooLarge {
                what: "stty argument bytes",
                limit: (MAX_STTY_TOKENS * (MAX_TOKEN_LEN + 1)) as u64,
                got: args.len() as u64,
            });
        }
        let tokens: Vec<&str> = args.split_whitespace().collect();
        if tokens.is_empty() {
            return Err(TermiosError::Empty);
        }
        if tokens.len() > MAX_STTY_TOKENS {
            return Err(TermiosError::TooLarge {
                what: "stty tokens",
                limit: MAX_STTY_TOKENS as u64,
                got: tokens.len() as u64,
            });
        }
        for token in &tokens {
            if token.len() > MAX_TOKEN_LEN || !token.is_ascii() {
                return Err(TermiosError::Malformed("stty token"));
            }
        }
        base.validate()?;
        let mut t = *base;
        let mut i = 0;
        while i < tokens.len() {
            let token = tokens[i];
            i += 1;
            let (negated, name) = match token.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest),
                _ => (false, token),
            };
            match name {
                "sane" if !negated => {
                    let (ispeed, ospeed) = (t.ispeed, t.ospeed);
                    t = Termios::sane();
                    t.ispeed = ispeed;
                    t.ospeed = ospeed;
                }
                "raw" => {
                    if negated {
                        for flag in ["icanon", "echo", "isig", "opost", "icrnl", "iexten"] {
                            t.set_flag(flag, true)?;
                        }
                    } else {
                        t = t.raw();
                    }
                }
                "cooked" if !negated => {
                    for flag in ["icanon", "echo", "isig", "opost", "icrnl"] {
                        t.set_flag(flag, true)?;
                    }
                }
                "cs5" | "cs6" | "cs7" | "cs8" if !negated => {
                    let value = match name {
                        "cs5" => CS5,
                        "cs6" => CS6,
                        "cs7" => CS7,
                        _ => CS8,
                    };
                    t.cflag = (t.cflag & !CSIZE_MASK) | value;
                }
                "min" | "time" | "ispeed" | "ospeed" if !negated => {
                    let value_token = tokens
                        .get(i)
                        .ok_or(TermiosError::Malformed("stty value missing"))?;
                    i += 1;
                    let value = parse_dec_capped(value_token.as_bytes(), 4_000_000)
                        .ok_or(TermiosError::Malformed("stty numeric value"))?;
                    match name {
                        "min" => {
                            t.cc[VMIN] = u8::try_from(value)
                                .map_err(|_| TermiosError::Refused("min over 255"))?;
                        }
                        "time" => {
                            t.cc[VTIME] = u8::try_from(value)
                                .map_err(|_| TermiosError::Refused("time over 255"))?;
                        }
                        "ispeed" => t.ispeed = value as u32,
                        _ => t.ospeed = value as u32,
                    }
                }
                _ => {
                    if let Some((_, slot)) = CC_NAMES.iter().find(|(n, _)| *n == name) {
                        if negated {
                            return Err(TermiosError::Malformed("negated control char"));
                        }
                        let value_token = tokens
                            .get(i)
                            .ok_or(TermiosError::Malformed("control char value missing"))?;
                        i += 1;
                        t.cc[*slot] = parse_caret(value_token)?;
                    } else if FLAGS.iter().any(|d| d.name == name) {
                        t.set_flag(name, !negated)?;
                    } else if !negated && token.bytes().all(|b| b.is_ascii_digit()) {
                        let value = parse_dec_capped(token.as_bytes(), 4_000_000)
                            .ok_or(TermiosError::Malformed("baud value"))?;
                        t.ispeed = value as u32;
                        t.ospeed = value as u32;
                    } else {
                        return Err(TermiosError::Unknown("stty token"));
                    }
                }
            }
        }
        t.validate()?;
        Ok(t)
    }

    /// One difference between two states (flag names and
    /// control-char names only, never raw payloads).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Change {
        Flag { name: &'static str, on: bool },
        CharSize { bits: u8 },
        ControlChar { name: &'static str, byte: u8 },
        Speed { ispeed: u32, ospeed: u32 },
    }

    /// Bounded diff: at most one entry per flag/cc/speed.
    pub fn diff(a: &Termios, b: &Termios) -> Vec<Change> {
        let mut out = Vec::new();
        for def in FLAGS {
            if a.flag(def.name) != b.flag(def.name) {
                out.push(Change::Flag {
                    name: def.name,
                    on: b.flag(def.name).unwrap_or(false),
                });
            }
        }
        if a.char_size() != b.char_size() {
            out.push(Change::CharSize {
                bits: b.char_size(),
            });
        }
        for (name, slot) in CC_NAMES {
            if a.cc[*slot] != b.cc[*slot] {
                out.push(Change::ControlChar {
                    name,
                    byte: b.cc[*slot],
                });
            }
        }
        if a.ispeed != b.ispeed || a.ospeed != b.ospeed {
            out.push(Change::Speed {
                ispeed: b.ispeed,
                ospeed: b.ospeed,
            });
        }
        out
    }

    /// `struct winsize` as data: rows/cols plus pixel size
    /// (0 when the terminal does not report pixels).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Winsize {
        pub rows: u16,
        pub cols: u16,
        pub xpixel: u16,
        pub ypixel: u16,
    }

    impl Winsize {
        pub fn validate(&self) -> Result<(), TermiosError> {
            if self.rows == 0 || self.cols == 0 {
                return Err(TermiosError::Refused("winsize dimension is zero"));
            }
            if self.rows > MAX_WINSIZE_DIM || self.cols > MAX_WINSIZE_DIM {
                return Err(TermiosError::TooLarge {
                    what: "winsize dimension",
                    limit: MAX_WINSIZE_DIM as u64,
                    got: self.rows.max(self.cols) as u64,
                });
            }
            let cells = u64::from(self.rows) * u64::from(self.cols);
            if cells > MAX_WINSIZE_CELLS {
                return Err(TermiosError::TooLarge {
                    what: "winsize cells",
                    limit: MAX_WINSIZE_CELLS,
                    got: cells,
                });
            }
            Ok(())
        }

        /// Cell pixel size, when pixel dimensions are reported
        /// and divide plausibly (1..=256 px per cell axis).
        pub fn cell_pixels(&self) -> Option<(u32, u32)> {
            if self.validate().is_err() || self.xpixel == 0 || self.ypixel == 0 {
                return None;
            }
            let cw = u32::from(self.xpixel) / u32::from(self.cols);
            let ch = u32::from(self.ypixel) / u32::from(self.rows);
            if (1..=256).contains(&cw) && (1..=256).contains(&ch) {
                Some((cw, ch))
            } else {
                None
            }
        }

        pub fn summary(&self) -> String {
            format!(
                "winsize {}x{} cells, {}x{} px",
                self.cols, self.rows, self.xpixel, self.ypixel
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sane_and_raw_presets() {
            let sane = Termios::sane();
            sane.validate().unwrap();
            assert_eq!(sane.flag("icanon"), Some(true));
            assert_eq!(sane.flag("echo"), Some(true));
            assert_eq!(sane.char_size(), 8);
            assert!(!sane.is_rawish());
            let raw = sane.raw();
            raw.validate().unwrap();
            assert_eq!(raw.flag("icanon"), Some(false));
            assert_eq!(raw.flag("echo"), Some(false));
            assert_eq!(raw.flag("isig"), Some(false));
            assert_eq!(raw.flag("opost"), Some(false));
            assert_eq!(raw.flag("ixon"), Some(false));
            assert!(raw.is_rawish());
            assert_eq!(raw.ispeed, sane.ispeed);
        }

        #[test]
        fn stty_parse_flags_and_pairs() {
            let t = parse_stty(&Termios::sane(), "-echo -icanon min 0 time 5").unwrap();
            assert_eq!(t.flag("echo"), Some(false));
            assert_eq!(t.cc[VMIN], 0);
            assert_eq!(t.cc[VTIME], 5);
            let t = parse_stty(&Termios::sane(), "intr ^X erase ^? eof undef").unwrap();
            assert_eq!(t.cc[VINTR], 0x18);
            assert_eq!(t.cc[VERASE], 0x7f);
            assert_eq!(t.cc[VEOF], VDISABLE);
            let t = parse_stty(&Termios::sane(), "9600 cs7 parenb -parodd").unwrap();
            assert_eq!(t.ospeed, 9600);
            assert_eq!(t.char_size(), 7);
            let t = parse_stty(&Termios::sane(), "raw").unwrap();
            assert!(t.is_rawish());
            let t = parse_stty(&t, "-raw").unwrap();
            assert_eq!(t.flag("icanon"), Some(true));
            let t = parse_stty(&Termios::sane().raw(), "sane").unwrap();
            assert_eq!(t.flag("echo"), Some(true));
        }

        #[test]
        fn stty_hostile_input_refused_wholesale() {
            let base = Termios::sane();
            assert_eq!(parse_stty(&base, ""), Err(TermiosError::Empty));
            assert!(matches!(
                parse_stty(&base, "echo nosuchflag"),
                Err(TermiosError::Unknown(_))
            ));
            assert!(parse_stty(&base, "min 999").is_err());
            assert!(parse_stty(&base, "min").is_err());
            assert!(parse_stty(&base, "intr").is_err());
            assert!(parse_stty(&base, "intr ^1").is_err());
            assert!(parse_stty(&base, "intr ^").is_err());
            assert!(parse_stty(&base, "12345").is_err()); // not a baud rate
            assert!(parse_stty(&base, "parodd").is_err()); // without parenb
            assert!(parse_stty(&base, "-cs8").is_err());
            assert!(parse_stty(&base, &"echo ".repeat(200)).is_err());
            assert!(parse_stty(&base, &"x".repeat(64)).is_err());
            assert!(parse_stty(&base, "écho").is_err());
            // A refused parse leaves the base untouched (value type).
            assert_eq!(base.flag("echo"), Some(true));
        }

        #[test]
        fn caret_notation_round_trip() {
            for byte in [1u8, 3, 4, 0x1a, 0x1e, 0x1f, 0x7f] {
                assert_eq!(parse_caret(&caret_notation(byte)).unwrap(), byte);
            }
            assert_eq!(caret_notation(VDISABLE), "<undef>");
            assert_eq!(parse_caret("undef").unwrap(), VDISABLE);
            assert_eq!(parse_caret("^-").unwrap(), VDISABLE);
            assert_eq!(parse_caret("a").unwrap(), b'a');
            assert!(parse_caret("^").is_err());
            // "^^" is caret notation for RS (0x1e), not an error.
            assert_eq!(parse_caret("^^").unwrap(), 0x1e);
            assert!(parse_caret("^1").is_err());
            assert!(parse_caret("").is_err());
        }

        #[test]
        fn render_and_diff() {
            let sane = Termios::sane();
            let text = sane.render_stty().unwrap();
            assert!(text.contains("speed 38400 baud"));
            assert!(text.contains("intr = ^C"));
            assert!(text.contains("erase = ^?"));
            assert!(text.contains("echo"));
            assert!(text.contains("-ixon") == false);
            assert!(text.contains("cs8"));
            let changed = parse_stty(&sane, "-echo intr ^X cs7 9600").unwrap();
            let changes = diff(&sane, &changed);
            assert!(changes.contains(&Change::Flag {
                name: "echo",
                on: false
            }));
            assert!(changes.contains(&Change::CharSize { bits: 7 }));
            assert!(changes.contains(&Change::ControlChar {
                name: "intr",
                byte: 0x18
            }));
            assert!(changes.contains(&Change::Speed {
                ispeed: 9600,
                ospeed: 9600
            }));
            assert!(diff(&sane, &sane).is_empty());
            // Forged struct with a nonsense baud is refused.
            let mut forged = sane;
            forged.ospeed = 12345;
            assert!(forged.validate().is_err());
            assert!(forged.render_stty().is_err());
            // Unknown bits are reported, not hidden.
            let mut odd = sane;
            odd.iflag |= 0x8000_0000;
            assert_eq!(odd.unknown_bits().0, 0x8000_0000);
        }

        #[test]
        fn winsize_validation_and_cells() {
            let ws = Winsize {
                rows: 24,
                cols: 80,
                xpixel: 640,
                ypixel: 384,
            };
            ws.validate().unwrap();
            assert_eq!(ws.cell_pixels(), Some((8, 16)));
            assert!(Winsize {
                rows: 0,
                cols: 80,
                xpixel: 0,
                ypixel: 0
            }
            .validate()
            .is_err());
            assert!(Winsize {
                rows: 10_000,
                cols: 10_000,
                xpixel: 0,
                ypixel: 0
            }
            .validate()
            .is_err());
            assert_eq!(
                Winsize {
                    rows: 24,
                    cols: 80,
                    xpixel: 0,
                    ypixel: 0
                }
                .cell_pixels(),
                None
            );
            assert!(ws.summary().contains("80x24"));
        }
    }
}

pub mod graphics_encode {
    //! Sixel and kitty graphics *encoders*: pixels in, wire
    //! bytes out, under caps charged before allocation.
    //! `crate::graphics` parses what a program sends us; this
    //! is the producing side (a screenshot/share feature, an
    //! agent rendering a chart into the pane). Output
    //! round-trips through the Leap-7 parser in tests.

    use std::collections::BTreeMap;

    /// Widest/tallest image either encoder accepts.
    pub const MAX_DIM: u32 = 4096;
    /// Most pixels one encode may process (16 MPix).
    pub const MAX_PIXELS: u64 = 16 * 1024 * 1024;
    /// Most wire bytes one encode may produce.
    pub const MAX_WIRE_BYTES: usize = 4 * 1024 * 1024;
    /// Most colours in a sixel palette this encoder emits.
    pub const MAX_SIXEL_COLORS: usize = 256;
    /// Kitty base64 payload characters per APC chunk.
    pub const KITTY_CHUNK_B64: usize = 4096;
    /// Alpha below this counts as transparent for sixel.
    pub const ALPHA_OPAQUE: u8 = 128;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum EncodeError {
        Empty,
        TooLarge {
            what: &'static str,
            limit: u64,
            got: u64,
        },
        Malformed(&'static str),
        Refused(&'static str),
    }

    impl std::fmt::Display for EncodeError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                EncodeError::Empty => write!(f, "empty image"),
                EncodeError::TooLarge { what, limit, got } => {
                    write!(f, "{what} too large: {got} exceeds limit {limit}")
                }
                EncodeError::Malformed(why) => write!(f, "malformed image: {why}"),
                EncodeError::Refused(why) => write!(f, "encode refused: {why}"),
            }
        }
    }
    impl std::error::Error for EncodeError {}

    fn check_image(width: u32, height: u32, bytes: usize, bpp: u64) -> Result<u64, EncodeError> {
        if width == 0 || height == 0 {
            return Err(EncodeError::Empty);
        }
        if width > MAX_DIM || height > MAX_DIM {
            return Err(EncodeError::TooLarge {
                what: "image dimension",
                limit: MAX_DIM as u64,
                got: width.max(height) as u64,
            });
        }
        let pixels = u64::from(width) * u64::from(height);
        if pixels > MAX_PIXELS {
            return Err(EncodeError::TooLarge {
                what: "image pixels",
                limit: MAX_PIXELS,
                got: pixels,
            });
        }
        let want = pixels
            .checked_mul(bpp)
            .ok_or(EncodeError::Malformed("pixel byte count overflow"))?;
        if bytes as u64 != want {
            return Err(EncodeError::Malformed(
                "pixel buffer length does not match dimensions",
            ));
        }
        Ok(pixels)
    }

    /// How sixel colours are chosen when the image has more
    /// distinct colours than the palette allows.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PaletteMode {
        /// Refuse past [`MAX_SIXEL_COLORS`] distinct colours.
        Exact,
        /// Map every colour to a 3-3-2 RGB cube (<= 256 entries).
        Cube332,
    }

    fn cube332(r: u8, g: u8, b: u8) -> (u8, u8, u8) {
        let expand3 = |v: u8| ((v >> 5) as u16 * 255 / 7) as u8;
        let expand2 = |v: u8| ((v >> 6) as u16 * 255 / 3) as u8;
        (expand3(r), expand3(g), expand2(b))
    }

    /// Scale a 0..=255 channel to sixel's 0..=100, rounding.
    fn scale100(v: u8) -> u32 {
        (u32::from(v) * 100 + 127) / 255
    }

    /// Encode RGBA pixels as a full sixel DCS string
    /// (`ESC P 0;P2;0 q ... ESC \`). P2 is 1 (transparent
    /// background) when any pixel is below [`ALPHA_OPAQUE`],
    /// else 0. Bands are emitted colour by colour with `$`
    /// carriage returns, `-` band separators and `!n` RLE for
    /// runs of 4+ identical columns. The worst-case wire size
    /// (palette definitions + bands * colours * width) is
    /// charged against [`MAX_WIRE_BYTES`] before building.
    pub fn encode_sixel_rgba(
        width: u32,
        height: u32,
        rgba: &[u8],
        mode: PaletteMode,
    ) -> Result<Vec<u8>, EncodeError> {
        check_image(width, height, rgba.len(), 4)?;
        let (w, h) = (width as usize, height as usize);
        // First pass: palette in first-seen order (deterministic)
        // plus per-pixel palette index / transparency.
        let mut palette: Vec<(u8, u8, u8)> = Vec::new();
        let mut lookup: BTreeMap<(u8, u8, u8), u16> = BTreeMap::new();
        let mut indices: Vec<Option<u16>> = Vec::with_capacity(w * h);
        let mut any_transparent = false;
        for px in rgba.chunks_exact(4) {
            if px[3] < ALPHA_OPAQUE {
                any_transparent = true;
                indices.push(None);
                continue;
            }
            let colour = match mode {
                PaletteMode::Exact => (px[0], px[1], px[2]),
                PaletteMode::Cube332 => cube332(px[0], px[1], px[2]),
            };
            let index = match lookup.get(&colour) {
                Some(&i) => i,
                None => {
                    if palette.len() >= MAX_SIXEL_COLORS {
                        return Err(EncodeError::Refused(
                            "more distinct colours than the sixel palette cap",
                        ));
                    }
                    let i = palette.len() as u16;
                    palette.push(colour);
                    lookup.insert(colour, i);
                    i
                }
            };
            indices.push(Some(index));
        }
        if palette.is_empty() {
            return Err(EncodeError::Refused("image is fully transparent"));
        }
        let bands = h.div_ceil(6) as u64;
        // Charge worst case: header + palette defs (<= 20 bytes
        // each) + per band per colour (select + width chars).
        let worst = 64u64
            .saturating_add(palette.len() as u64 * 20)
            .saturating_add(bands * palette.len() as u64 * (width as u64 + 8));
        if worst > MAX_WIRE_BYTES as u64 {
            return Err(EncodeError::TooLarge {
                what: "sixel wire bytes (worst case)",
                limit: MAX_WIRE_BYTES as u64,
                got: worst,
            });
        }
        let mut out: Vec<u8> = Vec::with_capacity((worst as usize).min(MAX_WIRE_BYTES));
        let p2 = if any_transparent { 1 } else { 0 };
        out.extend_from_slice(format!("\x1bP0;{p2};0q\"1;1;{width};{height}").as_bytes());
        for (i, (r, g, b)) in palette.iter().enumerate() {
            out.extend_from_slice(
                format!("#{i};2;{};{};{}", scale100(*r), scale100(*g), scale100(*b)).as_bytes(),
            );
        }
        for band in 0..bands as usize {
            if band > 0 {
                out.push(b'-');
            }
            let rows = (h - band * 6).min(6);
            let mut first_colour = true;
            for (ci, _) in palette.iter().enumerate() {
                // Column bitmask for this colour in this band.
                let mut columns: Vec<u8> = Vec::with_capacity(w);
                let mut last_nonzero: Option<usize> = None;
                for x in 0..w {
                    let mut bits = 0u8;
                    for row in 0..rows {
                        if indices[(band * 6 + row) * w + x] == Some(ci as u16) {
                            bits |= 1 << row;
                        }
                    }
                    if bits != 0 {
                        last_nonzero = Some(x);
                    }
                    columns.push(bits);
                }
                let Some(last) = last_nonzero else { continue };
                if !first_colour {
                    out.push(b'$');
                }
                first_colour = false;
                out.extend_from_slice(format!("#{ci}").as_bytes());
                // RLE over sixel chars (bits + 0x3f).
                let mut x = 0;
                while x <= last {
                    let ch = columns[x] + 0x3f;
                    let mut run = 1;
                    while x + run <= last && columns[x + run] + 0x3f == ch {
                        run += 1;
                    }
                    if run >= 4 {
                        out.extend_from_slice(format!("!{run}").as_bytes());
                        out.push(ch);
                    } else {
                        out.resize(out.len() + run, ch);
                    }
                    x += run;
                }
            }
        }
        out.extend_from_slice(b"\x1b\\");
        if out.len() > MAX_WIRE_BYTES {
            return Err(EncodeError::TooLarge {
                what: "sixel wire bytes",
                limit: MAX_WIRE_BYTES as u64,
                got: out.len() as u64,
            });
        }
        Ok(out)
    }

    /// Encode an indexed image (palette + one index byte per
    /// pixel) as sixel. Indices outside the palette are
    /// refused, never wrapped.
    pub fn encode_sixel_indexed(
        width: u32,
        height: u32,
        palette: &[(u8, u8, u8)],
        indices: &[u8],
    ) -> Result<Vec<u8>, EncodeError> {
        check_image(width, height, indices.len(), 1)?;
        if palette.is_empty() || palette.len() > MAX_SIXEL_COLORS {
            return Err(EncodeError::Refused("palette size out of range"));
        }
        // Expand to RGBA under the pixel cap already charged,
        // then share the exact-palette path.
        let mut rgba = Vec::with_capacity(indices.len() * 4);
        for &index in indices {
            let (r, g, b) = palette
                .get(index as usize)
                .copied()
                .ok_or(EncodeError::Refused("palette index out of range"))?;
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        encode_sixel_rgba(width, height, &rgba, PaletteMode::Exact)
    }

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// Standard base64 with padding. Input is capped by the
    /// caller; this charges the output size as a product.
    pub fn base64_encode(data: &[u8]) -> Result<String, EncodeError> {
        if data.len() as u64 > MAX_PIXELS * 4 {
            return Err(EncodeError::TooLarge {
                what: "base64 input",
                limit: MAX_PIXELS * 4,
                got: data.len() as u64,
            });
        }
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            out.push(B64[(b[0] >> 2) as usize] as char);
            out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                B64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                B64[(b[2] & 63) as usize] as char
            } else {
                '='
            });
        }
        Ok(out)
    }

    /// Kitty placement options for [`encode_kitty_rgba`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct KittyOptions {
        /// Image id (`i=`), 0 = let the terminal assign.
        pub image_id: u32,
        /// Display immediately (`a=T`) vs transmit only (`a=t`).
        pub display: bool,
        /// Placement size in cells (`c=`/`r=`), each 1..=512.
        pub cols: Option<u32>,
        pub rows: Option<u32>,
        /// Quiet level (`q=`): 0, 1 or 2.
        pub quiet: u8,
        /// Suppress cursor movement after display (`C=1`).
        pub no_cursor_move: bool,
    }

    impl Default for KittyOptions {
        fn default() -> Self {
            KittyOptions {
                image_id: 0,
                display: true,
                cols: None,
                rows: None,
                quiet: 0,
                no_cursor_move: false,
            }
        }
    }

    impl KittyOptions {
        pub fn validate(&self) -> Result<(), EncodeError> {
            for dim in [self.cols, self.rows].into_iter().flatten() {
                if dim == 0 || dim > 512 {
                    return Err(EncodeError::Refused("placement cells out of range"));
                }
            }
            if self.quiet > 2 {
                return Err(EncodeError::Refused("quiet level out of range"));
            }
            Ok(())
        }
    }

    /// Encode RGBA pixels as kitty graphics APC chunks
    /// (`ESC _ G a=T,f=32,s=w,v=h,...,m=1 ; b64 ESC \` then
    /// `m=1` continuations, final `m=0`). Returns one byte
    /// string per chunk so the caller can pace them. Total
    /// wire size is charged before base64 work begins.
    pub fn encode_kitty_rgba(
        width: u32,
        height: u32,
        rgba: &[u8],
        options: &KittyOptions,
    ) -> Result<Vec<Vec<u8>>, EncodeError> {
        check_image(width, height, rgba.len(), 4)?;
        options.validate()?;
        let b64_len = (rgba.len() as u64).div_ceil(3) * 4;
        let chunks = b64_len.div_ceil(KITTY_CHUNK_B64 as u64).max(1);
        let wire = b64_len.saturating_add(chunks * 64);
        if wire > MAX_WIRE_BYTES as u64 {
            return Err(EncodeError::TooLarge {
                what: "kitty wire bytes",
                limit: MAX_WIRE_BYTES as u64,
                got: wire,
            });
        }
        let b64 = base64_encode(rgba)?;
        let action = if options.display { 'T' } else { 't' };
        let mut control = format!("a={action},f=32,s={width},v={height}");
        if options.image_id != 0 {
            control.push_str(&format!(",i={}", options.image_id));
        }
        if let Some(cols) = options.cols {
            control.push_str(&format!(",c={cols}"));
        }
        if let Some(rows) = options.rows {
            control.push_str(&format!(",r={rows}"));
        }
        if options.quiet != 0 {
            control.push_str(&format!(",q={}", options.quiet));
        }
        if options.no_cursor_move {
            control.push_str(",C=1");
        }
        let pieces: Vec<&str> = if b64.is_empty() {
            vec![""]
        } else {
            b64.as_bytes()
                .chunks(KITTY_CHUNK_B64)
                .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
                .collect()
        };
        let mut out = Vec::with_capacity(pieces.len());
        for (i, piece) in pieces.iter().enumerate() {
            let more = i + 1 < pieces.len();
            let mut chunk = Vec::new();
            chunk.extend_from_slice(b"\x1b_G");
            if i == 0 {
                chunk.extend_from_slice(control.as_bytes());
                chunk.extend_from_slice(if more { b",m=1" } else { b",m=0" });
            } else {
                chunk.extend_from_slice(if more { b"m=1" } else { b"m=0" });
            }
            chunk.push(b';');
            chunk.extend_from_slice(piece.as_bytes());
            chunk.extend_from_slice(b"\x1b\\");
            out.push(chunk);
        }
        Ok(out)
    }

    /// Counts/shape only.
    pub fn summary(width: u32, height: u32, wire_bytes: usize) -> String {
        format!("graphics_encode {width}x{height} wire={wire_bytes}")
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::graphics::{parse_kitty, parse_sixel, KittyAction, KittyFormat};

        fn rgba_image(w: u32, h: u32, px: [u8; 4]) -> Vec<u8> {
            px.repeat((w * h) as usize)
        }

        #[test]
        fn sixel_round_trips_through_leap7_parser() {
            // 4x8: top half red, bottom half blue.
            let mut rgba = Vec::new();
            for y in 0..8 {
                for _ in 0..4 {
                    rgba.extend_from_slice(if y < 4 {
                        &[255, 0, 0, 255]
                    } else {
                        &[0, 0, 255, 255]
                    });
                }
            }
            let wire = encode_sixel_rgba(4, 8, &rgba, PaletteMode::Exact).unwrap();
            assert!(wire.starts_with(b"\x1bP0;0;0q"));
            assert!(wire.ends_with(b"\x1b\\"));
            // Parser takes the payload after "DCS " up to ST.
            let payload = &wire[2..wire.len() - 2];
            let image = parse_sixel(payload).unwrap();
            assert_eq!(image.width, 4);
            // Parser height is whole 6-row bands (2 bands);
            // the raster-attribute claim carries the true 8.
            assert_eq!(image.height, 12);
            assert_eq!(image.claimed, Some((4, 8)));
            assert_eq!(image.colors.len(), 2);
            assert!(!image.transparent_background);
            let red = image.color(0).unwrap();
            assert_eq!((red.r, red.g, red.b), (255, 0, 0));
        }

        #[test]
        fn sixel_transparency_rle_and_cube() {
            // Wide solid row exercises !n RLE; one transparent px.
            let mut rgba = rgba_image(64, 6, [0, 255, 0, 255]);
            rgba[3] = 0;
            let wire = encode_sixel_rgba(64, 6, &rgba, PaletteMode::Exact).unwrap();
            let text = String::from_utf8_lossy(&wire);
            assert!(text.starts_with("\x1bP0;1;0q"), "transparent bg: {text:?}");
            assert!(text.contains("!63") || text.contains("!64"), "{text:?}");
            // Many colours: exact refuses, cube maps.
            let mut rgba = Vec::new();
            for i in 0..300u32 {
                rgba.extend_from_slice(&[(i % 256) as u8, (i / 256) as u8 * 40, 7, 255]);
            }
            assert!(encode_sixel_rgba(300, 1, &rgba, PaletteMode::Exact).is_err());
            let wire = encode_sixel_rgba(300, 1, &rgba, PaletteMode::Cube332).unwrap();
            let image = parse_sixel(&wire[2..wire.len() - 2]).unwrap();
            assert!(image.colors.len() <= MAX_SIXEL_COLORS);
            // Fully transparent refuses.
            assert!(
                encode_sixel_rgba(2, 2, &rgba_image(2, 2, [0, 0, 0, 0]), PaletteMode::Exact)
                    .is_err()
            );
        }

        #[test]
        fn sixel_indexed_and_hostile_dims() {
            let palette = [(255, 0, 0), (0, 255, 0)];
            let wire = encode_sixel_indexed(2, 1, &palette, &[0, 1]).unwrap();
            assert!(wire.starts_with(b"\x1bP"));
            assert!(encode_sixel_indexed(2, 1, &palette, &[0, 2]).is_err());
            assert!(encode_sixel_indexed(2, 1, &[], &[0, 0]).is_err());
            assert!(encode_sixel_rgba(0, 1, &[], PaletteMode::Exact).is_err());
            assert!(encode_sixel_rgba(2, 2, &[0; 12], PaletteMode::Exact).is_err());
            assert!(encode_sixel_rgba(MAX_DIM + 1, 1, &[0; 4], PaletteMode::Exact).is_err());
            // Worst-case wire charge: a huge two-colour image
            // (bands * colours * width) is refused before
            // building, not after allocating. One colour would
            // fit: RLE makes the real output tiny, but the
            // charge is on the worst case, not the hope.
            let mut rgba = Vec::with_capacity(4096 * 4096 * 4);
            for i in 0..4096 * 4096 {
                rgba.extend_from_slice(if i % 2 == 0 {
                    &[1, 2, 3, 255]
                } else {
                    &[4, 5, 6, 255]
                });
            }
            assert!(matches!(
                encode_sixel_rgba(4096, 4096, &rgba, PaletteMode::Exact),
                Err(EncodeError::TooLarge { .. })
            ));
        }

        #[test]
        fn base64_vectors() {
            assert_eq!(base64_encode(b"").unwrap(), "");
            assert_eq!(base64_encode(b"f").unwrap(), "Zg==");
            assert_eq!(base64_encode(b"fo").unwrap(), "Zm8=");
            assert_eq!(base64_encode(b"foo").unwrap(), "Zm9v");
            assert_eq!(base64_encode(b"foobar").unwrap(), "Zm9vYmFy");
        }

        #[test]
        fn kitty_round_trips_through_leap7_parser() {
            let rgba = rgba_image(3, 2, [10, 20, 30, 255]);
            let options = KittyOptions {
                image_id: 42,
                cols: Some(2),
                quiet: 1,
                ..Default::default()
            };
            let chunks = encode_kitty_rgba(3, 2, &rgba, &options).unwrap();
            assert_eq!(chunks.len(), 1);
            let chunk = &chunks[0];
            assert!(chunk.starts_with(b"\x1b_G"));
            assert!(chunk.ends_with(b"\x1b\\"));
            // Parser takes the APC payload ("G...") without ST.
            let cmd = parse_kitty(&chunk[2..chunk.len() - 2]).unwrap();
            assert_eq!(cmd.action, KittyAction::TransmitDisplay);
            assert_eq!(cmd.format, KittyFormat::Rgba);
            assert_eq!(cmd.width, Some(3));
            assert_eq!(cmd.height, Some(2));
            assert_eq!(cmd.image_id, Some(42));
            assert_eq!(cmd.cols, Some(2));
            assert!(!cmd.more_chunks);
            assert_eq!(cmd.payload_decoded_len, 24);
        }

        #[test]
        fn kitty_chunking_and_hostile_options() {
            // 100x100 RGBA = 40000 bytes -> >4096 b64 chars.
            let rgba = rgba_image(100, 100, [9, 9, 9, 255]);
            let chunks = encode_kitty_rgba(100, 100, &rgba, &KittyOptions::default()).unwrap();
            assert!(chunks.len() > 1);
            let first = parse_kitty(&chunks[0][2..chunks[0].len() - 2]).unwrap();
            assert!(first.more_chunks);
            let last =
                parse_kitty(&chunks[chunks.len() - 1][2..chunks[chunks.len() - 1].len() - 2])
                    .unwrap();
            assert!(!last.more_chunks);
            assert!(last.continuation);
            let bad = KittyOptions {
                cols: Some(0),
                ..Default::default()
            };
            assert!(encode_kitty_rgba(1, 1, &[0; 4], &bad).is_err());
            let bad = KittyOptions {
                quiet: 3,
                ..Default::default()
            };
            assert!(encode_kitty_rgba(1, 1, &[0; 4], &bad).is_err());
            assert!(encode_kitty_rgba(2, 2, &[0; 4], &KittyOptions::default()).is_err());
            assert!(summary(3, 2, 99).contains("3x2"));
        }
    }
}

pub mod sauce {
    //! SAUCE (Standard Architecture for Universal Comment
    //! Extensions) metadata on ANSI-art files: the 128-byte
    //! `SAUCE00` trailer, optional `COMNT` comment block, and
    //! the EOF-marker convention. A `.ANS` file is untrusted
    //! input whose trailer *claims* dimensions, a font and a
    //! file size; this module validates those claims against
    //! the actual bytes and produces a keep/strip plan. It
    //! never renders the art and never trusts the trailer's
    //! size field over the real length.

    /// SAUCE record size in bytes.
    pub const RECORD_LEN: usize = 128;
    /// Comment line size in a `COMNT` block.
    pub const COMMENT_LEN: usize = 64;
    /// Most comment lines accepted (spec allows 255; a viewer
    /// needs far fewer and the count is charged first).
    pub const MAX_COMMENTS: usize = 64;
    /// Largest file examined for a SAUCE trailer.
    pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
    /// Largest claimed character-art dimensions (cols/rows).
    pub const MAX_DIM: u16 = 4096;
    /// Largest claimed cols*rows product.
    pub const MAX_CELLS: u64 = 4_000_000;
    /// DOS EOF marker preceding the comment/SAUCE blocks.
    pub const EOF_MARKER: u8 = 0x1a;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SauceError {
        Empty,
        TooLarge {
            what: &'static str,
            limit: u64,
            got: u64,
        },
        Malformed(&'static str),
        Refused(&'static str),
    }

    impl std::fmt::Display for SauceError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                SauceError::Empty => write!(f, "empty sauce input"),
                SauceError::TooLarge { what, limit, got } => {
                    write!(f, "{what} too large: {got} exceeds limit {limit}")
                }
                SauceError::Malformed(why) => write!(f, "malformed sauce record: {why}"),
                SauceError::Refused(why) => write!(f, "sauce refused: {why}"),
            }
        }
    }
    impl std::error::Error for SauceError {}

    /// SAUCE `DataType` values.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DataType {
        None,
        Character,
        Bitmap,
        Vector,
        Audio,
        BinaryText,
        XBin,
        Archive,
        Executable,
        Other(u8),
    }

    impl DataType {
        pub fn from_byte(b: u8) -> Self {
            match b {
                0 => DataType::None,
                1 => DataType::Character,
                2 => DataType::Bitmap,
                3 => DataType::Vector,
                4 => DataType::Audio,
                5 => DataType::BinaryText,
                6 => DataType::XBin,
                7 => DataType::Archive,
                8 => DataType::Executable,
                other => DataType::Other(other),
            }
        }
        pub fn byte(self) -> u8 {
            match self {
                DataType::None => 0,
                DataType::Character => 1,
                DataType::Bitmap => 2,
                DataType::Vector => 3,
                DataType::Audio => 4,
                DataType::BinaryText => 5,
                DataType::XBin => 6,
                DataType::Archive => 7,
                DataType::Executable => 8,
                DataType::Other(b) => b,
            }
        }
    }

    /// Character-art `FileType` names (DataType::Character).
    pub fn character_file_type_name(file_type: u8) -> Option<&'static str> {
        Some(match file_type {
            0 => "ASCII",
            1 => "ANSi",
            2 => "ANSiMation",
            3 => "RIP",
            4 => "PCBoard",
            5 => "Avatar",
            6 => "HTML",
            7 => "Source",
            8 => "TundraDraw",
            _ => return None,
        })
    }

    /// ANSiFlags (the `TFlags` byte for character art).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AnsiFlags {
        /// iCE colours: blink bit means bright background.
        pub ice_colors: bool,
        /// Letter spacing: 0 legacy, 1 = 8px, 2 = 9px.
        pub letter_spacing: u8,
        /// Aspect ratio hint: 0 legacy, 1 square-ish, 2 tall.
        pub aspect_ratio: u8,
    }

    impl AnsiFlags {
        pub fn from_byte(b: u8) -> Self {
            AnsiFlags {
                ice_colors: b & 1 != 0,
                letter_spacing: (b >> 1) & 0b11,
                aspect_ratio: (b >> 3) & 0b11,
            }
        }
        pub fn byte(self) -> u8 {
            (self.ice_colors as u8)
                | ((self.letter_spacing & 0b11) << 1)
                | ((self.aspect_ratio & 0b11) << 3)
        }
        /// Reserved high bits set in the raw byte (reported so
        /// a viewer can warn instead of guessing).
        pub fn reserved_bits(b: u8) -> u8 {
            b & 0b1110_0000
        }
    }

    /// A parsed SAUCE record plus where it sat in the file.
    /// Text fields are trimmed of padding and control-free or
    /// the record is refused; they are still untrusted display
    /// strings (summaries never include them).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SauceRecord {
        pub title: String,
        pub author: String,
        pub group: String,
        /// (year, month, day), calendar-validated.
        pub date: (u16, u8, u8),
        /// Claimed original file size (u32 on the wire; files
        /// over 4 GiB wrap in the field, hence cross-checked).
        pub claimed_file_size: u32,
        pub data_type: DataType,
        pub file_type: u8,
        pub tinfo1: u16,
        pub tinfo2: u16,
        pub tinfo3: u16,
        pub tinfo4: u16,
        pub comments: Vec<String>,
        pub ansi_flags: AnsiFlags,
        /// Font name from `TInfoS` (e.g. "IBM VGA"), may be empty.
        pub font: String,
        /// Byte range of the art content itself (before the
        /// EOF marker / comment block / record).
        pub content_len: usize,
        /// True when a DOS EOF marker preceded the trailer.
        pub has_eof_marker: bool,
    }

    impl SauceRecord {
        /// Claimed character-art dimensions when this is
        /// character/binary-text art: `(cols, rows)` from
        /// TInfo1/TInfo2, validated as a product.
        pub fn dimensions(&self) -> Option<(u16, u16)> {
            if !matches!(self.data_type, DataType::Character | DataType::BinaryText) {
                return None;
            }
            let (cols, rows) = (self.tinfo1, self.tinfo2);
            if cols == 0 || rows == 0 || cols > MAX_DIM || rows > MAX_DIM {
                return None;
            }
            if u64::from(cols) * u64::from(rows) > MAX_CELLS {
                return None;
            }
            Some((cols, rows))
        }

        /// Whether the claimed file size matches the actual
        /// content length. Mismatch is common in the wild
        /// (editors that append SAUCE without updating it), so
        /// this is a report, not a refusal.
        pub fn size_matches(&self) -> bool {
            self.claimed_file_size as u64 == self.content_len as u64
        }

        /// Counts/shape only: no title/author/group/font text.
        pub fn summary(&self) -> String {
            format!(
                "sauce type={:?}/{} date={:04}-{:02}-{:02} comments={} content={} claimed={} size_matches={} dims={:?} ice={}",
                self.data_type,
                self.file_type,
                self.date.0,
                self.date.1,
                self.date.2,
                self.comments.len(),
                self.content_len,
                self.claimed_file_size,
                self.size_matches(),
                self.dimensions(),
                self.ansi_flags.ice_colors
            )
        }
    }

    fn text_field(bytes: &[u8]) -> Result<String, SauceError> {
        // Fields are space- or NUL-padded; interior NUL ends
        // the value. Controls (incl. ESC, so a title cannot
        // inject sequences when displayed) refuse the record.
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let raw = &bytes[..end];
        if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return Err(SauceError::Malformed("control byte in text field"));
        }
        // SAUCE text is nominally CP437; accept UTF-8, else
        // map bytes 1:1 through Latin-1 so nothing is lost and
        // no replacement-character guessing happens.
        let text = match std::str::from_utf8(raw) {
            Ok(s) => s.to_string(),
            Err(_) => raw.iter().map(|&b| b as char).collect(),
        };
        Ok(text.trim_end_matches(' ').to_string())
    }

    fn parse_date(bytes: &[u8]) -> Result<(u16, u8, u8), SauceError> {
        if bytes.len() != 8 || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return Err(SauceError::Malformed("date is not CCYYMMDD"));
        }
        let num = |range: std::ops::Range<usize>| -> u32 {
            bytes[range]
                .iter()
                .fold(0u32, |acc, b| acc * 10 + u32::from(b - b'0'))
        };
        let (year, month, day) = (num(0..4) as u16, num(4..6) as u8, num(6..8) as u8);
        if !(1..=12).contains(&month) || day == 0 {
            return Err(SauceError::Malformed("date month/day out of range"));
        }
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            _ => {
                if leap {
                    29
                } else {
                    28
                }
            }
        };
        if day > days_in_month {
            return Err(SauceError::Malformed("date day past end of month"));
        }
        Ok((year, month, day))
    }

    /// Parse the SAUCE trailer of a whole file. Returns
    /// `Ok(None)` when the file simply has no SAUCE record
    /// (the common case), and refuses when a record is
    /// present but malformed/hostile (comment count claiming
    /// more bytes than precede it, control bytes in text,
    /// impossible dates). Input length is capped before any
    /// scanning.
    pub fn parse(file: &[u8]) -> Result<Option<SauceRecord>, SauceError> {
        if file.is_empty() {
            return Err(SauceError::Empty);
        }
        if file.len() > MAX_FILE_BYTES {
            return Err(SauceError::TooLarge {
                what: "file bytes",
                limit: MAX_FILE_BYTES as u64,
                got: file.len() as u64,
            });
        }
        if file.len() < RECORD_LEN {
            return Ok(None);
        }
        let record = &file[file.len() - RECORD_LEN..];
        if &record[0..7] != b"SAUCE00" {
            return Ok(None);
        }
        let comment_count = record[104] as usize;
        if comment_count > MAX_COMMENTS {
            return Err(SauceError::TooLarge {
                what: "comment lines",
                limit: MAX_COMMENTS as u64,
                got: comment_count as u64,
            });
        }
        // Comment block: "COMNT" + count*64 bytes immediately
        // before the record. Charged against the real length.
        let comment_bytes = if comment_count == 0 {
            0
        } else {
            5 + comment_count * COMMENT_LEN
        };
        let trailer_start = file.len() - RECORD_LEN;
        if comment_bytes > trailer_start {
            return Err(SauceError::Malformed(
                "comment block claims more bytes than precede the record",
            ));
        }
        let mut comments = Vec::with_capacity(comment_count);
        if comment_count > 0 {
            let block = &file[trailer_start - comment_bytes..trailer_start];
            if &block[0..5] != b"COMNT" {
                return Err(SauceError::Malformed("comment block missing COMNT id"));
            }
            for i in 0..comment_count {
                let line = &block[5 + i * COMMENT_LEN..5 + (i + 1) * COMMENT_LEN];
                comments.push(text_field(line)?);
            }
        }
        let mut content_len = trailer_start - comment_bytes;
        let has_eof_marker = content_len > 0 && file[content_len - 1] == EOF_MARKER;
        if has_eof_marker {
            content_len -= 1;
        }
        let u16le = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
        Ok(Some(SauceRecord {
            title: text_field(&record[7..42])?,
            author: text_field(&record[42..62])?,
            group: text_field(&record[62..82])?,
            date: parse_date(&record[82..90])?,
            claimed_file_size: u32::from_le_bytes([record[90], record[91], record[92], record[93]]),
            data_type: DataType::from_byte(record[94]),
            file_type: record[95],
            tinfo1: u16le(96),
            tinfo2: u16le(98),
            tinfo3: u16le(100),
            tinfo4: u16le(102),
            comments,
            ansi_flags: AnsiFlags::from_byte(record[105]),
            font: text_field(&record[106..128])?,
            content_len,
            has_eof_marker,
        }))
    }

    /// Fields needed to build a record (see [`build`]).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SauceDraft {
        pub title: String,
        pub author: String,
        pub group: String,
        pub date: (u16, u8, u8),
        pub data_type: DataType,
        pub file_type: u8,
        pub tinfo1: u16,
        pub tinfo2: u16,
        pub ansi_flags: AnsiFlags,
        pub font: String,
        pub comments: Vec<String>,
    }

    fn put_text(out: &mut [u8], text: &str) -> Result<(), SauceError> {
        if text.len() > out.len() {
            return Err(SauceError::TooLarge {
                what: "sauce text field",
                limit: out.len() as u64,
                got: text.len() as u64,
            });
        }
        if text.chars().any(|c| c.is_control() || c == '\u{7f}') {
            return Err(SauceError::Refused("control character in text field"));
        }
        if !text.is_ascii() {
            return Err(SauceError::Refused("text field must be ASCII to build"));
        }
        out[..text.len()].copy_from_slice(text.as_bytes());
        for slot in &mut out[text.len()..] {
            *slot = b' ';
        }
        Ok(())
    }

    /// Build a complete file: content + EOF marker + optional
    /// COMNT block + SAUCE record, with the claimed size set
    /// from the real content length. Every field is validated
    /// (including the date, by round-tripping it through the
    /// parser's calendar check) before bytes are assembled.
    pub fn build(content: &[u8], draft: &SauceDraft) -> Result<Vec<u8>, SauceError> {
        if content.len() > MAX_FILE_BYTES {
            return Err(SauceError::TooLarge {
                what: "content bytes",
                limit: MAX_FILE_BYTES as u64,
                got: content.len() as u64,
            });
        }
        if draft.comments.len() > MAX_COMMENTS {
            return Err(SauceError::TooLarge {
                what: "comment lines",
                limit: MAX_COMMENTS as u64,
                got: draft.comments.len() as u64,
            });
        }
        let date_text = format!("{:04}{:02}{:02}", draft.date.0, draft.date.1, draft.date.2);
        parse_date(date_text.as_bytes())?;
        let total = content
            .len()
            .saturating_add(1)
            .saturating_add(if draft.comments.is_empty() {
                0
            } else {
                5 + draft.comments.len() * COMMENT_LEN
            })
            .saturating_add(RECORD_LEN);
        if total > MAX_FILE_BYTES {
            return Err(SauceError::TooLarge {
                what: "built file bytes",
                limit: MAX_FILE_BYTES as u64,
                got: total as u64,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(content);
        out.push(EOF_MARKER);
        if !draft.comments.is_empty() {
            out.extend_from_slice(b"COMNT");
            for comment in &draft.comments {
                let mut line = [b' '; COMMENT_LEN];
                put_text(&mut line, comment)?;
                out.extend_from_slice(&line);
            }
        }
        let mut record = [0u8; RECORD_LEN];
        record[0..7].copy_from_slice(b"SAUCE00");
        put_text(&mut record[7..42], &draft.title)?;
        put_text(&mut record[42..62], &draft.author)?;
        put_text(&mut record[62..82], &draft.group)?;
        record[82..90].copy_from_slice(date_text.as_bytes());
        record[90..94].copy_from_slice(&(content.len() as u32).to_le_bytes());
        record[94] = draft.data_type.byte();
        record[95] = draft.file_type;
        record[96..98].copy_from_slice(&draft.tinfo1.to_le_bytes());
        record[98..100].copy_from_slice(&draft.tinfo2.to_le_bytes());
        record[104] = draft.comments.len() as u8;
        record[105] = draft.ansi_flags.byte();
        // TInfoS is NUL-padded, unlike the space-padded fields.
        if draft.font.len() > 22
            || !draft.font.is_ascii()
            || draft.font.chars().any(|c| c.is_control())
        {
            return Err(SauceError::Refused("font field"));
        }
        record[106..106 + draft.font.len()].copy_from_slice(draft.font.as_bytes());
        out.extend_from_slice(&record);
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn draft() -> SauceDraft {
            SauceDraft {
                title: "Test Art".into(),
                author: "Remy".into(),
                group: "CrabbyFiles".into(),
                date: (2026, 12, 19),
                data_type: DataType::Character,
                file_type: 1,
                tinfo1: 80,
                tinfo2: 25,
                ansi_flags: AnsiFlags {
                    ice_colors: true,
                    letter_spacing: 2,
                    aspect_ratio: 1,
                },
                font: "IBM VGA".into(),
                comments: vec!["first line".into(), "second".into()],
            }
        }

        #[test]
        fn build_parse_round_trip() {
            let content = b"\x1b[31mhello\x1b[0m\r\n";
            let file = build(content, &draft()).unwrap();
            let record = parse(&file).unwrap().unwrap();
            assert_eq!(record.title, "Test Art");
            assert_eq!(record.author, "Remy");
            assert_eq!(record.date, (2026, 12, 19));
            assert_eq!(record.data_type, DataType::Character);
            assert_eq!(character_file_type_name(record.file_type), Some("ANSi"));
            assert_eq!(record.dimensions(), Some((80, 25)));
            assert_eq!(record.comments, vec!["first line", "second"]);
            assert!(record.ansi_flags.ice_colors);
            assert_eq!(record.ansi_flags.letter_spacing, 2);
            assert_eq!(record.font, "IBM VGA");
            assert_eq!(record.content_len, content.len());
            assert!(record.has_eof_marker);
            assert!(record.size_matches());
            assert!(!record.summary().contains("Test Art"));
        }

        #[test]
        fn no_sauce_is_none_not_error() {
            assert_eq!(parse(b"plain text, no trailer").unwrap(), None);
            assert_eq!(parse(&[0u8; 200]).unwrap(), None);
            assert_eq!(parse(&[]), Err(SauceError::Empty));
            assert!(parse(&vec![0u8; MAX_FILE_BYTES + 1]).is_err());
        }

        #[test]
        fn hostile_records_refused() {
            let mut file = build(b"art", &draft()).unwrap();
            // Comment count claiming more than the file holds.
            let n = file.len();
            file[n - RECORD_LEN + 104] = 60;
            assert!(parse(&file).is_err());
            // Impossible date.
            let mut file = build(b"art", &draft()).unwrap();
            let n = file.len();
            file[n - RECORD_LEN + 82..n - RECORD_LEN + 90].copy_from_slice(b"20260230");
            assert!(parse(&file).is_err());
            // ESC in the title (display injection).
            let mut file = build(b"art", &draft()).unwrap();
            let n = file.len();
            file[n - RECORD_LEN + 7] = 0x1b;
            assert!(parse(&file).is_err());
            // Leap day is real in 2024, not in 2026.
            let mut d = draft();
            d.date = (2024, 2, 29);
            assert!(build(b"art", &d).is_ok());
            d.date = (2026, 2, 29);
            assert!(build(b"art", &d).is_err());
            // Oversized fields refused at build time.
            let mut d = draft();
            d.title = "x".repeat(36);
            assert!(build(b"art", &d).is_err());
            let mut d = draft();
            d.comments = vec!["y".repeat(65)];
            assert!(build(b"art", &d).is_err());
        }

        #[test]
        fn size_mismatch_reported_not_refused() {
            let mut file = build(b"art", &draft()).unwrap();
            let n = file.len();
            file[n - RECORD_LEN + 90..n - RECORD_LEN + 94].copy_from_slice(&9999u32.to_le_bytes());
            let record = parse(&file).unwrap().unwrap();
            assert!(!record.size_matches());
            assert_eq!(record.content_len, 3);
        }

        #[test]
        fn flags_and_types() {
            let flags = AnsiFlags::from_byte(0b0001_0101);
            assert!(flags.ice_colors);
            assert_eq!(flags.letter_spacing, 2);
            assert_eq!(flags.aspect_ratio, 2);
            assert_eq!(flags.byte(), 0b0001_0101);
            assert_eq!(AnsiFlags::reserved_bits(0xe0), 0xe0);
            assert_eq!(DataType::from_byte(6), DataType::XBin);
            assert_eq!(DataType::from_byte(99), DataType::Other(99));
            assert_eq!(character_file_type_name(99), None);
        }
    }
}

pub mod psf_font {
    //! PC Screen Font (PSF1/PSF2) console font files: header
    //! validation, glyph bitmap access, the Unicode mapping
    //! table and coverage queries. `soft_font.rs` (Leap-17)
    //! models DECDLD downloadable fonts on the wire; this is
    //! the on-disk format a console font picker, a profile
    //! importer or an agent inspecting a font file meets.
    //! A font file is untrusted input: every count is charged
    //! as a product against the real file length before any
    //! slice is taken.

    use std::collections::BTreeMap;

    /// Largest font file examined.
    pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
    /// Most glyphs in one font.
    pub const MAX_GLYPHS: u32 = 65_536;
    /// Widest/tallest glyph accepted.
    pub const MAX_GLYPH_DIM: u32 = 128;
    /// Most Unicode-table entries (singles + sequence parts).
    pub const MAX_UNICODE_ENTRIES: usize = 262_144;
    /// Longest multi-codepoint sequence kept per glyph.
    pub const MAX_SEQUENCE_LEN: usize = 16;
    /// Most codepoints one coverage query may ask about.
    pub const MAX_COVERAGE_QUERY: usize = 4096;

    pub const PSF1_MAGIC: [u8; 2] = [0x36, 0x04];
    pub const PSF2_MAGIC: [u8; 4] = [0x72, 0xb5, 0x4a, 0x86];

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum PsfError {
        Empty,
        TooLarge {
            what: &'static str,
            limit: u64,
            got: u64,
        },
        Malformed(&'static str),
        Refused(&'static str),
    }

    impl std::fmt::Display for PsfError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                PsfError::Empty => write!(f, "empty psf input"),
                PsfError::TooLarge { what, limit, got } => {
                    write!(f, "{what} too large: {got} exceeds limit {limit}")
                }
                PsfError::Malformed(why) => write!(f, "malformed psf font: {why}"),
                PsfError::Refused(why) => write!(f, "psf refused: {why}"),
            }
        }
    }
    impl std::error::Error for PsfError {}

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PsfVersion {
        V1,
        V2,
    }

    /// A parsed font. Glyph bitmaps are copied out of the
    /// input (bounded by the caps above) so the font outlives
    /// the file buffer; the Unicode table becomes a
    /// codepoint→glyph map plus per-glyph sequences.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PsfFont {
        pub version: PsfVersion,
        pub width: u32,
        pub height: u32,
        /// Bytes per glyph bitmap (`ceil(width/8) * height`).
        pub char_size: usize,
        glyphs: Vec<u8>,
        glyph_count: usize,
        /// Single-codepoint mappings, first glyph wins.
        pub unicode_map: BTreeMap<char, u32>,
        /// Multi-codepoint sequences per glyph index.
        pub sequences: BTreeMap<u32, Vec<Vec<char>>>,
        /// Duplicate codepoint mappings seen (kept first).
        pub duplicate_mappings: usize,
    }

    impl PsfFont {
        pub fn glyph_count(&self) -> usize {
            self.glyph_count
        }

        /// Raw bitmap bytes for one glyph, if it exists.
        pub fn glyph(&self, index: u32) -> Option<&[u8]> {
            if index as usize >= self.glyph_count {
                return None;
            }
            let start = index as usize * self.char_size;
            self.glyphs.get(start..start + self.char_size)
        }

        /// One pixel: row-major, MSB first within each byte,
        /// rows padded to whole bytes. Out-of-range is `None`,
        /// never a panic or a wrap.
        pub fn pixel(&self, index: u32, x: u32, y: u32) -> Option<bool> {
            if x >= self.width || y >= self.height {
                return None;
            }
            let glyph = self.glyph(index)?;
            let row_bytes = (self.width as usize).div_ceil(8);
            let byte = *glyph.get(y as usize * row_bytes + (x as usize) / 8)?;
            Some(byte & (0x80 >> (x % 8)) != 0)
        }

        /// Glyph for a codepoint: Unicode table first, then
        /// the identity mapping for fonts without a table
        /// (glyph N is codepoint N, the PSF1 convention).
        pub fn glyph_for(&self, c: char) -> Option<u32> {
            if let Some(&index) = self.unicode_map.get(&c) {
                return Some(index);
            }
            if self.unicode_map.is_empty() && (c as usize) < self.glyph_count {
                return Some(c as u32);
            }
            None
        }

        /// Which of `wanted` codepoints have no glyph. Query
        /// size is capped; the result preserves query order
        /// and de-duplicates.
        pub fn missing(&self, wanted: &[char]) -> Result<Vec<char>, PsfError> {
            if wanted.len() > MAX_COVERAGE_QUERY {
                return Err(PsfError::TooLarge {
                    what: "coverage query",
                    limit: MAX_COVERAGE_QUERY as u64,
                    got: wanted.len() as u64,
                });
            }
            let mut out: Vec<char> = Vec::new();
            for &c in wanted {
                if self.glyph_for(c).is_none() && !out.contains(&c) {
                    out.push(c);
                }
            }
            Ok(out)
        }

        /// Text rendering of one glyph (`#`/`.` rows) for
        /// previews and tests. Bounded by the dimension caps.
        pub fn render_glyph(&self, index: u32) -> Option<String> {
            self.glyph(index)?;
            let mut out = String::with_capacity((self.width as usize + 1) * self.height as usize);
            for y in 0..self.height {
                for x in 0..self.width {
                    out.push(if self.pixel(index, x, y) == Some(true) {
                        '#'
                    } else {
                        '.'
                    });
                }
                if y + 1 < self.height {
                    out.push('\n');
                }
            }
            Some(out)
        }

        /// Counts/shape only.
        pub fn summary(&self) -> String {
            format!(
                "psf {:?} {}x{} glyphs={} mapped={} sequences={} duplicates={}",
                self.version,
                self.width,
                self.height,
                self.glyph_count,
                self.unicode_map.len(),
                self.sequences.values().map(|v| v.len()).sum::<usize>(),
                self.duplicate_mappings
            )
        }
    }

    fn check_dims(width: u32, height: u32) -> Result<usize, PsfError> {
        if width == 0 || height == 0 {
            return Err(PsfError::Malformed("zero glyph dimension"));
        }
        if width > MAX_GLYPH_DIM || height > MAX_GLYPH_DIM {
            return Err(PsfError::TooLarge {
                what: "glyph dimension",
                limit: MAX_GLYPH_DIM as u64,
                got: width.max(height) as u64,
            });
        }
        Ok((width as usize).div_ceil(8) * height as usize)
    }

    /// Parse the Unicode table that follows the glyphs.
    /// Entries are `unit`-byte little-endian values; the
    /// all-ones value terminates a glyph's entry list and
    /// all-ones-minus-one starts a multi-codepoint sequence.
    /// Every value must be a Unicode scalar; surrogates and
    /// values past U+10FFFF refuse the font.
    fn parse_unicode_table(
        table: &[u8],
        unit: usize,
        glyph_count: usize,
    ) -> Result<(BTreeMap<char, u32>, BTreeMap<u32, Vec<Vec<char>>>, usize), PsfError> {
        let terminator: u32 = if unit == 2 { 0xffff } else { 0xffff_ffff };
        let sequence_mark: u32 = terminator - 1;
        let mut map: BTreeMap<char, u32> = BTreeMap::new();
        let mut sequences: BTreeMap<u32, Vec<Vec<char>>> = BTreeMap::new();
        let mut duplicates = 0usize;
        let mut entries = 0usize;
        let mut pos = 0usize;
        for glyph in 0..glyph_count {
            let mut current_sequence: Option<Vec<char>> = None;
            loop {
                if pos + unit > table.len() {
                    return Err(PsfError::Malformed(
                        "unicode table ends before every glyph is terminated",
                    ));
                }
                let mut value: u32 = 0;
                for i in 0..unit {
                    value |= u32::from(table[pos + i]) << (8 * i);
                }
                pos += unit;
                entries += 1;
                if entries > MAX_UNICODE_ENTRIES {
                    return Err(PsfError::TooLarge {
                        what: "unicode table entries",
                        limit: MAX_UNICODE_ENTRIES as u64,
                        got: entries as u64,
                    });
                }
                if value == terminator {
                    if let Some(seq) = current_sequence.take() {
                        if !seq.is_empty() {
                            sequences.entry(glyph as u32).or_default().push(seq);
                        }
                    }
                    break;
                }
                if value == sequence_mark {
                    if let Some(seq) = current_sequence.take() {
                        if !seq.is_empty() {
                            sequences.entry(glyph as u32).or_default().push(seq);
                        }
                    }
                    current_sequence = Some(Vec::new());
                    continue;
                }
                let c = char::from_u32(value)
                    .ok_or(PsfError::Malformed("unicode table value is not a scalar"))?;
                match &mut current_sequence {
                    Some(seq) => {
                        if seq.len() >= MAX_SEQUENCE_LEN {
                            return Err(PsfError::TooLarge {
                                what: "unicode sequence length",
                                limit: MAX_SEQUENCE_LEN as u64,
                                got: seq.len() as u64 + 1,
                            });
                        }
                        seq.push(c);
                    }
                    None => {
                        if map.contains_key(&c) {
                            duplicates += 1;
                        } else {
                            map.insert(c, glyph as u32);
                        }
                    }
                }
            }
        }
        // Trailing bytes after the last glyph's terminator are
        // tolerated only when they are zero padding.
        if table[pos..].iter().any(|&b| b != 0) {
            return Err(PsfError::Malformed("trailing data after unicode table"));
        }
        Ok((map, sequences, duplicates))
    }

    /// Parse a PSF1 or PSF2 font file. Header fields are
    /// cross-checked against each other and the real length:
    /// PSF2 `char_size` must equal `ceil(width/8)*height`,
    /// glyph bytes must fit, and a claimed Unicode table must
    /// terminate every glyph.
    pub fn parse(file: &[u8]) -> Result<PsfFont, PsfError> {
        if file.is_empty() {
            return Err(PsfError::Empty);
        }
        if file.len() > MAX_FILE_BYTES {
            return Err(PsfError::TooLarge {
                what: "font file bytes",
                limit: MAX_FILE_BYTES as u64,
                got: file.len() as u64,
            });
        }
        if file.len() >= 2 && file[0..2] == PSF1_MAGIC {
            return parse_psf1(file);
        }
        if file.len() >= 4 && file[0..4] == PSF2_MAGIC {
            return parse_psf2(file);
        }
        Err(PsfError::Malformed("not a PSF1/PSF2 font (bad magic)"))
    }

    fn parse_psf1(file: &[u8]) -> Result<PsfFont, PsfError> {
        if file.len() < 4 {
            return Err(PsfError::Malformed("truncated PSF1 header"));
        }
        let mode = file[2];
        let height = u32::from(file[3]);
        let glyph_count: usize = if mode & 1 != 0 { 512 } else { 256 };
        let has_unicode = mode & 2 != 0;
        let char_size = check_dims(8, height)?;
        let glyph_bytes = glyph_count
            .checked_mul(char_size)
            .ok_or(PsfError::Malformed("glyph byte count overflow"))?;
        if 4 + glyph_bytes > file.len() {
            return Err(PsfError::Malformed("PSF1 glyph data truncated"));
        }
        let glyphs = file[4..4 + glyph_bytes].to_vec();
        let (unicode_map, sequences, duplicate_mappings) = if has_unicode {
            parse_unicode_table(&file[4 + glyph_bytes..], 2, glyph_count)?
        } else {
            if file.len() != 4 + glyph_bytes {
                return Err(PsfError::Malformed("trailing data after PSF1 glyphs"));
            }
            (BTreeMap::new(), BTreeMap::new(), 0)
        };
        Ok(PsfFont {
            version: PsfVersion::V1,
            width: 8,
            height,
            char_size,
            glyphs,
            glyph_count,
            unicode_map,
            sequences,
            duplicate_mappings,
        })
    }

    fn parse_psf2(file: &[u8]) -> Result<PsfFont, PsfError> {
        if file.len() < 32 {
            return Err(PsfError::Malformed("truncated PSF2 header"));
        }
        let u32le =
            |at: usize| u32::from_le_bytes([file[at], file[at + 1], file[at + 2], file[at + 3]]);
        let version = u32le(4);
        if version != 0 {
            return Err(PsfError::Refused("PSF2 version is not 0"));
        }
        let header_size = u32le(8) as usize;
        if header_size < 32 || header_size > file.len() {
            return Err(PsfError::Malformed("PSF2 header size out of range"));
        }
        let flags = u32le(12);
        let has_unicode = flags & 1 != 0;
        let glyph_count = u32le(16);
        if glyph_count == 0 || glyph_count > MAX_GLYPHS {
            return Err(PsfError::TooLarge {
                what: "glyph count",
                limit: MAX_GLYPHS as u64,
                got: glyph_count as u64,
            });
        }
        let char_size = u32le(20) as usize;
        let height = u32le(24);
        let width = u32le(28);
        let expected = check_dims(width, height)?;
        if char_size != expected {
            return Err(PsfError::Malformed(
                "PSF2 char_size does not match width/height",
            ));
        }
        let glyph_bytes = (glyph_count as usize)
            .checked_mul(char_size)
            .ok_or(PsfError::Malformed("glyph byte count overflow"))?;
        let glyph_end = header_size
            .checked_add(glyph_bytes)
            .ok_or(PsfError::Malformed("glyph byte count overflow"))?;
        if glyph_end > file.len() {
            return Err(PsfError::Malformed("PSF2 glyph data truncated"));
        }
        let glyphs = file[header_size..glyph_end].to_vec();
        let (unicode_map, sequences, duplicate_mappings) = if has_unicode {
            parse_unicode_table(&file[glyph_end..], 4, glyph_count as usize)?
        } else {
            if glyph_end != file.len() {
                return Err(PsfError::Malformed("trailing data after PSF2 glyphs"));
            }
            (BTreeMap::new(), BTreeMap::new(), 0)
        };
        Ok(PsfFont {
            version: PsfVersion::V2,
            width,
            height,
            char_size,
            glyphs,
            glyph_count: glyph_count as usize,
            unicode_map,
            sequences,
            duplicate_mappings,
        })
    }

    /// Build a PSF2 font from glyph bitmaps and an optional
    /// Unicode map (glyph index → codepoints; the first
    /// codepoint is the single mapping, the rest are emitted
    /// as one sequence when there are several). All sizes are
    /// validated before assembly; the result round-trips
    /// through [`parse`].
    pub fn build_psf2(
        width: u32,
        height: u32,
        glyphs: &[&[u8]],
        unicode: &BTreeMap<u32, Vec<char>>,
    ) -> Result<Vec<u8>, PsfError> {
        let char_size = check_dims(width, height)?;
        if glyphs.is_empty() || glyphs.len() as u64 > MAX_GLYPHS as u64 {
            return Err(PsfError::Refused("glyph count out of range"));
        }
        for glyph in glyphs {
            if glyph.len() != char_size {
                return Err(PsfError::Malformed("glyph bitmap size mismatch"));
            }
        }
        for (index, chars) in unicode {
            if *index as usize >= glyphs.len() {
                return Err(PsfError::Refused("unicode map glyph index out of range"));
            }
            if chars.len() > MAX_SEQUENCE_LEN + 1 {
                return Err(PsfError::TooLarge {
                    what: "unicode mapping length",
                    limit: (MAX_SEQUENCE_LEN + 1) as u64,
                    got: chars.len() as u64,
                });
            }
        }
        let has_unicode = !unicode.is_empty();
        let total = 32usize
            .saturating_add(glyphs.len() * char_size)
            .saturating_add(if has_unicode {
                glyphs.len() * 4 + unicode.values().map(|v| v.len() * 4 + 4).sum::<usize>()
            } else {
                0
            });
        if total > MAX_FILE_BYTES {
            return Err(PsfError::TooLarge {
                what: "built font bytes",
                limit: MAX_FILE_BYTES as u64,
                got: total as u64,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&PSF2_MAGIC);
        out.extend_from_slice(&0u32.to_le_bytes()); // version
        out.extend_from_slice(&32u32.to_le_bytes()); // header size
        out.extend_from_slice(&(has_unicode as u32).to_le_bytes());
        out.extend_from_slice(&(glyphs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(char_size as u32).to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&width.to_le_bytes());
        for glyph in glyphs {
            out.extend_from_slice(glyph);
        }
        if has_unicode {
            for index in 0..glyphs.len() as u32 {
                if let Some(chars) = unicode.get(&index) {
                    if let Some((first, rest)) = chars.split_first() {
                        out.extend_from_slice(&(*first as u32).to_le_bytes());
                        if !rest.is_empty() {
                            out.extend_from_slice(&0xffff_fffeu32.to_le_bytes());
                            for c in rest {
                                out.extend_from_slice(&(*c as u32).to_le_bytes());
                            }
                        }
                    }
                }
                out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample_font() -> Vec<u8> {
            // 8x2 glyphs: blank, left column, checkerboard-ish.
            let glyphs: Vec<&[u8]> = vec![&[0, 0], &[0x80, 0x80], &[0xaa, 0x55]];
            let mut unicode = BTreeMap::new();
            unicode.insert(1u32, vec!['A']);
            unicode.insert(2u32, vec!['é', 'e', '\u{301}']);
            build_psf2(8, 2, &glyphs, &unicode).unwrap()
        }

        #[test]
        fn psf2_round_trip() {
            let font = parse(&sample_font()).unwrap();
            assert_eq!(font.version, PsfVersion::V2);
            assert_eq!((font.width, font.height), (8, 2));
            assert_eq!(font.glyph_count(), 3);
            assert_eq!(font.glyph_for('A'), Some(1));
            assert_eq!(font.glyph_for('é'), Some(2));
            assert_eq!(font.glyph_for('Z'), None);
            assert_eq!(font.sequences.get(&2), Some(&vec![vec!['e', '\u{301}']]));
            assert_eq!(font.pixel(1, 0, 0), Some(true));
            assert_eq!(font.pixel(1, 1, 0), Some(false));
            assert_eq!(font.pixel(1, 8, 0), None);
            assert_eq!(font.render_glyph(2).unwrap(), "#.#.#.#.\n.#.#.#.#");
            assert_eq!(font.missing(&['A', 'Z', 'Z', 'é']).unwrap(), vec!['Z']);
            assert!(font.summary().contains("glyphs=3"));
        }

        #[test]
        fn psf1_parse_and_identity_mapping() {
            let mut file = vec![0x36, 0x04, 0, 2]; // 256 glyphs, 8x2
            file.resize(4 + 256 * 2, 0);
            file[4 + 65 * 2] = 0xff; // glyph 'A' top row
            let font = parse(&file).unwrap();
            assert_eq!(font.version, PsfVersion::V1);
            assert_eq!(font.glyph_count(), 256);
            assert_eq!(font.glyph_for('A'), Some(65));
            assert_eq!(font.pixel(65, 3, 0), Some(true));
            // 512-glyph mode with a unicode table.
            let mut file = vec![0x36, 0x04, 0b11, 1];
            file.resize(4 + 512, 0);
            for glyph in 0..512u32 {
                let value: u16 = if glyph == 300 { 0x20ac } else { 0xffff };
                if glyph == 300 {
                    file.extend_from_slice(&value.to_le_bytes());
                }
                file.extend_from_slice(&0xffffu16.to_le_bytes());
            }
            let font = parse(&file).unwrap();
            assert_eq!(font.glyph_for('€'), Some(300));
        }

        #[test]
        fn hostile_fonts_refused() {
            assert_eq!(parse(&[]), Err(PsfError::Empty));
            assert!(parse(b"not a font at all").is_err());
            assert!(parse(&vec![0u8; MAX_FILE_BYTES + 1]).is_err());
            // PSF2 claiming a billion glyphs.
            let mut file = sample_font();
            file[16..20].copy_from_slice(&1_000_000_000u32.to_le_bytes());
            assert!(parse(&file).is_err());
            // char_size lying about width/height.
            let mut file = sample_font();
            file[20..24].copy_from_slice(&99u32.to_le_bytes());
            assert!(parse(&file).is_err());
            // Truncated glyph data.
            let file = sample_font();
            assert!(parse(&file[..40]).is_err());
            // Surrogate in the unicode table.
            let mut file = sample_font();
            let n = file.len();
            // Last entries: glyph2 sequence + terminator; patch
            // the first table value (glyph 0 terminator stays).
            let table_start = 32 + 3 * 2;
            file[table_start + 4..table_start + 8].copy_from_slice(&0xd800u32.to_le_bytes());
            assert_eq!(n, file.len());
            assert!(parse(&file).is_err());
            // Build-side validation.
            assert!(build_psf2(8, 2, &[&[0]], &BTreeMap::new()).is_err());
            assert!(build_psf2(0, 2, &[&[]], &BTreeMap::new()).is_err());
            let mut unicode = BTreeMap::new();
            unicode.insert(9u32, vec!['A']);
            assert!(build_psf2(8, 2, &[&[0, 0]], &unicode).is_err());
        }

        #[test]
        fn wide_glyphs_and_duplicates() {
            // 12-wide glyph: row bytes = 2, char_size = 2*1.
            let glyphs: Vec<&[u8]> = vec![&[0xff, 0xf0]];
            let mut unicode = BTreeMap::new();
            unicode.insert(0u32, vec!['X']);
            let file = build_psf2(12, 1, &glyphs, &unicode).unwrap();
            let font = parse(&file).unwrap();
            assert_eq!(font.pixel(0, 11, 0), Some(true));
            assert_eq!(font.pixel(0, 12, 0), None);
            // Duplicate mapping: first glyph wins, counted.
            let glyphs: Vec<&[u8]> = vec![&[0], &[0]];
            let mut unicode = BTreeMap::new();
            unicode.insert(0u32, vec!['A']);
            unicode.insert(1u32, vec!['A']);
            let font = parse(&build_psf2(8, 1, &glyphs, &unicode).unwrap()).unwrap();
            assert_eq!(font.glyph_for('A'), Some(0));
            assert_eq!(font.duplicate_mappings, 1);
            assert!(font.missing(&vec!['a'; MAX_COVERAGE_QUERY + 1]).is_err());
        }
    }
}

pub mod utf8_stream {
    //! Incremental strict UTF-8 decoding for PTY byte streams.
    //!
    //! A PTY delivers arbitrary chunk splits: a multi-byte
    //! scalar can straddle two reads, and hostile output can
    //! contain overlong forms, UTF-16 surrogates, values past
    //! U+10FFFF and stray continuation bytes. Whole-buffer
    //! lossy decoding (`vt.rs`, one U+FFFD per bad byte)
    //! disagrees with every other implementation about how
    //! many replacements a given ill-formed sequence produces,
    //! which corrupts column accounting downstream. This
    //! decoder follows the Unicode/WHATWG maximal-subpart
    //! rule: one U+FFFD per maximal ill-formed subsequence
    //! (a valid prefix cut short is one replacement, however
    //! many bytes it had), is chunk-split invariant, and
    //! classifies each error instead of silently swallowing it.

    /// Most bytes accepted in one `feed` (charged before work;
    /// a refused feed leaves the decoder state untouched).
    pub const MAX_FEED_BYTES: usize = 256 * 1024;
    /// Most events one `feed` may produce. Every byte can
    /// produce at most one event, plus one flushed prefix.
    pub const MAX_FEED_EVENTS: usize = MAX_FEED_BYTES + 1;

    /// Why a subsequence was ill-formed.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ErrorKind {
        /// 0xC0/0xC1, or a second byte below the restricted
        /// range for E0/F0 (would encode a smaller scalar).
        Overlong,
        /// ED A0..BF: a UTF-16 surrogate half.
        Surrogate,
        /// F4 90..BF or lead bytes F5..F7: past U+10FFFF.
        OutOfRange,
        /// F8..FF: never a UTF-8 lead byte.
        InvalidLead,
        /// 0x80..0xBF with no lead byte before it.
        StrayContinuation,
        /// A valid prefix followed by a non-continuation byte
        /// (or end of stream via `finish`).
        Truncated,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Event {
        Char(char),
        /// One maximal ill-formed subsequence of `bytes`
        /// bytes, replaced by a single U+FFFD.
        Replacement {
            bytes: u8,
            kind: ErrorKind,
        },
    }

    impl Event {
        /// The character a renderer should show for this event.
        pub fn as_char(self) -> char {
            match self {
                Event::Char(c) => c,
                Event::Replacement { .. } => '\u{fffd}',
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Utf8Error {
        TooLarge {
            what: &'static str,
            limit: u64,
            got: u64,
        },
        /// Strict mode: first ill-formed subsequence, at this
        /// absolute stream offset, consuming `bytes` bytes.
        Invalid {
            offset: u64,
            bytes: u8,
            kind: ErrorKind,
        },
    }

    impl std::fmt::Display for Utf8Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Utf8Error::TooLarge { what, limit, got } => {
                    write!(f, "{what} too large: {got} exceeds limit {limit}")
                }
                Utf8Error::Invalid {
                    offset,
                    bytes,
                    kind,
                } => write!(
                    f,
                    "invalid utf-8 at stream offset {offset}: {kind:?} ({bytes} bytes)"
                ),
            }
        }
    }
    impl std::error::Error for Utf8Error {}

    /// What to do with ill-formed subsequences.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Policy {
        /// Emit maximal-subpart U+FFFD events.
        Replace,
        /// Refuse the feed at the first ill-formed subsequence
        /// (state advances past the valid prefix before it;
        /// the offending bytes are not consumed).
        Reject,
    }

    /// Running counts. Shape only; no decoded text is retained.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Stats {
        pub bytes_in: u64,
        pub chars_out: u64,
        pub replacements: u64,
        pub overlong: u64,
        pub surrogate: u64,
        pub out_of_range: u64,
        pub invalid_lead: u64,
        pub stray_continuation: u64,
        pub truncated: u64,
        pub bom_stripped: bool,
    }

    /// Lead-byte classification: total sequence length, the
    /// allowed range for the *second* byte (the restricted
    /// ranges are what reject overlongs/surrogates/overflow),
    /// and the initial codepoint bits.
    fn lead_info(byte: u8) -> Option<(u8, u8, u8, u32)> {
        Some(match byte {
            0xc2..=0xdf => (2, 0x80, 0xbf, u32::from(byte & 0x1f)),
            0xe0 => (3, 0xa0, 0xbf, u32::from(byte & 0x0f)),
            0xe1..=0xec => (3, 0x80, 0xbf, u32::from(byte & 0x0f)),
            0xed => (3, 0x80, 0x9f, u32::from(byte & 0x0f)),
            0xee..=0xef => (3, 0x80, 0xbf, u32::from(byte & 0x0f)),
            0xf0 => (4, 0x90, 0xbf, u32::from(byte & 0x07)),
            0xf1..=0xf3 => (4, 0x80, 0xbf, u32::from(byte & 0x07)),
            0xf4 => (4, 0x80, 0x8f, u32::from(byte & 0x07)),
            _ => return None,
        })
    }

    fn classify_bad_lead(byte: u8) -> ErrorKind {
        match byte {
            0x80..=0xbf => ErrorKind::StrayContinuation,
            0xc0 | 0xc1 => ErrorKind::Overlong,
            0xf5..=0xf7 => ErrorKind::OutOfRange,
            _ => ErrorKind::InvalidLead,
        }
    }

    /// When the second byte is a continuation byte but outside
    /// the lead's restricted range, the maximal subpart is the
    /// lead byte alone and the kind names the restriction.
    fn classify_restricted(lead: u8) -> ErrorKind {
        match lead {
            0xe0 | 0xf0 => ErrorKind::Overlong,
            0xed => ErrorKind::Surrogate,
            _ => ErrorKind::OutOfRange, // 0xf4
        }
    }

    /// The streaming decoder. Pending state is at most 3 bytes
    /// of a valid prefix; retained state never grows.
    #[derive(Clone, Debug)]
    pub struct Decoder {
        policy: Policy,
        strip_bom: bool,
        at_start: bool,
        // Pending valid prefix.
        pending_len: u8,
        pending_total: u8,
        second_lo: u8,
        second_hi: u8,
        lead: u8,
        codepoint: u32,
        offset: u64,
        stats: Stats,
    }

    impl Decoder {
        pub fn new(policy: Policy) -> Self {
            Decoder {
                policy,
                strip_bom: false,
                at_start: true,
                pending_len: 0,
                pending_total: 0,
                second_lo: 0x80,
                second_hi: 0xbf,
                lead: 0,
                codepoint: 0,
                offset: 0,
                stats: Stats::default(),
            }
        }

        /// Strip one leading U+FEFF, even when its three bytes
        /// arrive split across feeds. A BOM anywhere else is
        /// an ordinary character event.
        pub fn with_bom_strip(mut self) -> Self {
            self.strip_bom = true;
            self
        }

        pub fn stats(&self) -> Stats {
            self.stats
        }

        /// Bytes of a valid prefix currently held (0..=3).
        pub fn pending_bytes(&self) -> u8 {
            self.pending_len
        }

        fn reset_pending(&mut self) {
            self.pending_len = 0;
            self.pending_total = 0;
            self.codepoint = 0;
        }

        fn note_replacement(&mut self, kind: ErrorKind) {
            self.stats.replacements = self.stats.replacements.saturating_add(1);
            let slot = match kind {
                ErrorKind::Overlong => &mut self.stats.overlong,
                ErrorKind::Surrogate => &mut self.stats.surrogate,
                ErrorKind::OutOfRange => &mut self.stats.out_of_range,
                ErrorKind::InvalidLead => &mut self.stats.invalid_lead,
                ErrorKind::StrayContinuation => &mut self.stats.stray_continuation,
                ErrorKind::Truncated => &mut self.stats.truncated,
            };
            *slot = slot.saturating_add(1);
        }

        /// Feed one chunk. Events are appended to `out`
        /// (cleared by the caller); the chunk length is
        /// charged against [`MAX_FEED_BYTES`] before any byte
        /// is examined, and a refused feed changes no state.
        pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<Event>) -> Result<(), Utf8Error> {
            if chunk.len() > MAX_FEED_BYTES {
                return Err(Utf8Error::TooLarge {
                    what: "feed bytes",
                    limit: MAX_FEED_BYTES as u64,
                    got: chunk.len() as u64,
                });
            }
            for &byte in chunk {
                self.step(byte, out)?;
            }
            Ok(())
        }

        fn step(&mut self, byte: u8, out: &mut Vec<Event>) -> Result<(), Utf8Error> {
            if self.pending_len == 0 {
                return self.step_fresh(byte, out);
            }
            // Inside a sequence: byte must be a continuation,
            // and the second byte must satisfy the restricted
            // range for E0/ED/F0/F4 leads.
            let is_second = self.pending_len == 1;
            let (lo, hi) = if is_second {
                (self.second_lo, self.second_hi)
            } else {
                (0x80, 0xbf)
            };
            if (lo..=hi).contains(&byte) {
                self.codepoint = (self.codepoint << 6) | u32::from(byte & 0x3f);
                self.pending_len += 1;
                self.offset += 1;
                self.stats.bytes_in = self.stats.bytes_in.saturating_add(1);
                if self.pending_len == self.pending_total {
                    let cp = self.codepoint;
                    self.reset_pending();
                    // lead_info's ranges guarantee a scalar;
                    // refuse rather than panic if that ever broke.
                    let c = char::from_u32(cp).ok_or(Utf8Error::Invalid {
                        offset: self.offset.saturating_sub(1),
                        bytes: 1,
                        kind: ErrorKind::OutOfRange,
                    })?;
                    self.emit_char(c, out);
                }
                return Ok(());
            }
            // Ill-formed. If the byte is a continuation outside
            // the restricted second-byte range, the maximal
            // subpart is the lead alone; otherwise the whole
            // valid prefix is the maximal subpart. Either way
            // the current byte is then reprocessed fresh.
            let (bytes, kind) = if is_second && (0x80..=0xbf).contains(&byte) {
                (1, classify_restricted(self.lead))
            } else {
                (self.pending_len, ErrorKind::Truncated)
            };
            let start = self.offset - u64::from(self.pending_len);
            if self.policy == Policy::Reject {
                return Err(Utf8Error::Invalid {
                    offset: start,
                    bytes,
                    kind,
                });
            }
            self.note_replacement(kind);
            out.push(Event::Replacement { bytes, kind });
            self.reset_pending();
            self.at_start = false;
            self.step_fresh(byte, out)
        }

        fn step_fresh(&mut self, byte: u8, out: &mut Vec<Event>) -> Result<(), Utf8Error> {
            if byte < 0x80 {
                self.offset += 1;
                self.stats.bytes_in = self.stats.bytes_in.saturating_add(1);
                self.emit_char(byte as char, out);
                return Ok(());
            }
            match lead_info(byte) {
                Some((total, lo, hi, bits)) => {
                    self.pending_len = 1;
                    self.pending_total = total;
                    self.second_lo = lo;
                    self.second_hi = hi;
                    self.lead = byte;
                    self.codepoint = bits;
                    self.offset += 1;
                    self.stats.bytes_in = self.stats.bytes_in.saturating_add(1);
                    Ok(())
                }
                None => {
                    let kind = classify_bad_lead(byte);
                    if self.policy == Policy::Reject {
                        return Err(Utf8Error::Invalid {
                            offset: self.offset,
                            bytes: 1,
                            kind,
                        });
                    }
                    self.offset += 1;
                    self.stats.bytes_in = self.stats.bytes_in.saturating_add(1);
                    self.note_replacement(kind);
                    out.push(Event::Replacement { bytes: 1, kind });
                    self.at_start = false;
                    Ok(())
                }
            }
        }

        fn emit_char(&mut self, c: char, out: &mut Vec<Event>) {
            if self.at_start {
                self.at_start = false;
                if self.strip_bom && c == '\u{feff}' {
                    self.stats.bom_stripped = true;
                    return;
                }
            }
            self.stats.chars_out = self.stats.chars_out.saturating_add(1);
            out.push(Event::Char(c));
        }

        /// End of stream: flush a pending valid prefix as one
        /// truncated replacement (or refuse it in strict mode).
        /// The decoder is reusable afterwards as a fresh stream
        /// (BOM stripping re-arms).
        pub fn finish(&mut self, out: &mut Vec<Event>) -> Result<(), Utf8Error> {
            if self.pending_len > 0 {
                let bytes = self.pending_len;
                let start = self.offset - u64::from(bytes);
                if self.policy == Policy::Reject {
                    return Err(Utf8Error::Invalid {
                        offset: start,
                        bytes,
                        kind: ErrorKind::Truncated,
                    });
                }
                self.note_replacement(ErrorKind::Truncated);
                out.push(Event::Replacement {
                    bytes,
                    kind: ErrorKind::Truncated,
                });
                self.reset_pending();
            }
            self.at_start = true;
            self.offset = 0;
            Ok(())
        }

        /// Counts/shape only.
        pub fn summary(&self) -> String {
            format!(
                "utf8_stream bytes={} chars={} replacements={} pending={} bom_stripped={}",
                self.stats.bytes_in,
                self.stats.chars_out,
                self.stats.replacements,
                self.pending_len,
                self.stats.bom_stripped
            )
        }
    }

    /// One-shot strict validation: `Ok(())` or the first
    /// ill-formed subsequence (offset, length, kind).
    pub fn validate(bytes: &[u8]) -> Result<(), Utf8Error> {
        if bytes.len() > MAX_FEED_BYTES {
            return Err(Utf8Error::TooLarge {
                what: "validate bytes",
                limit: MAX_FEED_BYTES as u64,
                got: bytes.len() as u64,
            });
        }
        let mut decoder = Decoder::new(Policy::Reject);
        let mut out = Vec::new();
        decoder.feed(bytes, &mut out)?;
        decoder.finish(&mut out)
    }

    /// One-shot maximal-subpart lossy decode into a string,
    /// with the input capped before work. Unlike
    /// `String::from_utf8_lossy` on arbitrary splits this is
    /// the same code path as the streaming decoder, so chunk
    /// boundaries can never change the result.
    pub fn decode_lossy(bytes: &[u8]) -> Result<String, Utf8Error> {
        if bytes.len() > MAX_FEED_BYTES {
            return Err(Utf8Error::TooLarge {
                what: "decode bytes",
                limit: MAX_FEED_BYTES as u64,
                got: bytes.len() as u64,
            });
        }
        let mut decoder = Decoder::new(Policy::Replace);
        let mut events = Vec::with_capacity(bytes.len().min(MAX_FEED_EVENTS));
        decoder.feed(bytes, &mut events)?;
        decoder.finish(&mut events)?;
        Ok(events.iter().map(|e| e.as_char()).collect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn decode_all(chunks: &[&[u8]]) -> (Vec<Event>, Stats) {
            let mut decoder = Decoder::new(Policy::Replace);
            let mut out = Vec::new();
            for chunk in chunks {
                decoder.feed(chunk, &mut out).unwrap();
            }
            decoder.finish(&mut out).unwrap();
            (out, decoder.stats())
        }

        fn text(events: &[Event]) -> String {
            events.iter().map(|e| e.as_char()).collect()
        }

        #[test]
        fn valid_text_all_widths() {
            let (events, stats) = decode_all(&["aé€\u{1f600}z".as_bytes()]);
            assert_eq!(text(&events), "aé€\u{1f600}z");
            assert_eq!(stats.chars_out, 5);
            assert_eq!(stats.replacements, 0);
            assert_eq!(validate("héllo €".as_bytes()), Ok(()));
        }

        #[test]
        fn chunk_split_invariance() {
            // Mixed valid + hostile corpus; every 2-way split
            // and byte-at-a-time must agree with one-shot.
            let corpus: &[u8] = b"a\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\xed\xa0\x80b\xe1\x80c\xff\x80\xf4\x90\x80\x80z\xe2\x82";
            let (whole, _) = decode_all(&[corpus]);
            for split in 0..=corpus.len() {
                let (events, _) = decode_all(&[&corpus[..split], &corpus[split..]]);
                assert_eq!(events, whole, "split at {split}");
            }
            let singles: Vec<&[u8]> = corpus.chunks(1).collect();
            let (events, _) = decode_all(&singles);
            assert_eq!(events, whole);
        }

        #[test]
        fn maximal_subpart_counts() {
            // ED A0 80: surrogate lead alone, then two strays.
            let (events, stats) = decode_all(&[b"\xed\xa0\x80"]);
            assert_eq!(events.len(), 3);
            assert_eq!(stats.surrogate, 1);
            assert_eq!(stats.stray_continuation, 2);
            // E1 80 41: valid 2-byte prefix cut short = one
            // replacement, then 'A'.
            let (events, stats) = decode_all(&[b"\xe1\x80A"]);
            assert_eq!(
                events,
                vec![
                    Event::Replacement {
                        bytes: 2,
                        kind: ErrorKind::Truncated
                    },
                    Event::Char('A'),
                ]
            );
            assert_eq!(stats.truncated, 1);
            // Overlongs and out-of-range.
            let (_, stats) = decode_all(&[b"\xc0\xaf\xe0\x80\x80\xf0\x80\x80\x80"]);
            assert_eq!(stats.overlong, 3);
            let (_, stats) = decode_all(&[b"\xf4\x90\x80\x80\xf5\x80"]);
            assert_eq!(stats.out_of_range, 2);
            let (_, stats) = decode_all(&[b"\xff\xfe"]);
            assert_eq!(stats.invalid_lead, 2);
            // Truncated at end of stream: one replacement.
            let (events, stats) = decode_all(&[b"ok\xe2\x82"]);
            assert_eq!(text(&events), "ok\u{fffd}");
            assert_eq!(stats.truncated, 1);
        }

        #[test]
        fn strict_mode_reports_offset_and_kind() {
            assert_eq!(
                validate(b"ab\xed\xa0\x80"),
                Err(Utf8Error::Invalid {
                    offset: 2,
                    bytes: 1,
                    kind: ErrorKind::Surrogate
                })
            );
            assert_eq!(
                validate(b"\xc0\xaf"),
                Err(Utf8Error::Invalid {
                    offset: 0,
                    bytes: 1,
                    kind: ErrorKind::Overlong
                })
            );
            assert_eq!(
                validate(b"ok\xe2\x82"),
                Err(Utf8Error::Invalid {
                    offset: 2,
                    bytes: 2,
                    kind: ErrorKind::Truncated
                })
            );
            // Boundary scalars are valid.
            assert_eq!(
                validate("\u{7ff}\u{800}\u{d7ff}\u{e000}\u{10ffff}".as_bytes()),
                Ok(())
            );
        }

        #[test]
        fn bom_strip_split_and_midstream() {
            let mut decoder = Decoder::new(Policy::Replace).with_bom_strip();
            let mut out = Vec::new();
            decoder.feed(b"\xef", &mut out).unwrap();
            decoder.feed(b"\xbb\xbfhi", &mut out).unwrap();
            decoder.finish(&mut out).unwrap();
            assert_eq!(text(&out), "hi");
            assert!(decoder.stats().bom_stripped);
            // Mid-stream BOM is an ordinary character.
            let mut decoder = Decoder::new(Policy::Replace).with_bom_strip();
            let mut out = Vec::new();
            decoder.feed("a\u{feff}b".as_bytes(), &mut out).unwrap();
            decoder.finish(&mut out).unwrap();
            assert_eq!(text(&out), "a\u{feff}b");
            assert!(!decoder.stats().bom_stripped);
        }

        #[test]
        fn feed_cap_charged_before_state_changes() {
            let mut decoder = Decoder::new(Policy::Replace);
            let mut out = Vec::new();
            decoder.feed(b"\xc3", &mut out).unwrap();
            assert_eq!(decoder.pending_bytes(), 1);
            let huge = vec![b'a'; MAX_FEED_BYTES + 1];
            assert!(decoder.feed(&huge, &mut out).is_err());
            assert_eq!(decoder.pending_bytes(), 1);
            decoder.feed(b"\xa9", &mut out).unwrap();
            assert_eq!(text(&out), "é");
            assert!(decode_lossy(&huge).is_err());
            assert_eq!(decode_lossy(b"a\xffb").unwrap(), "a\u{fffd}b");
            assert!(decoder.summary().contains("replacements=0"));
        }
    }
}
