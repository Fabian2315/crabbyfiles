//! Incremental (streaming) VT escape-sequence reassembler (Leap-12).
//!
//! `vt.rs` scans a complete buffer in one shot. A live PTY never
//! delivers complete buffers: reads split anywhere — inside a CSI,
//! between `ESC` and `\` of a string terminator, in the middle of a
//! multi-byte UTF-8 character, or inside an OSC 52 payload. Feeding
//! each read to a one-shot scanner misclassifies every split
//! sequence as malformed and, worse, a policy layer built on it
//! (strip-before-replay, clipboard gating) can be evaded by a
//! program that simply writes its sequence in two writes.
//!
//! [`VtStream`] is the missing state machine: feed arbitrary
//! chunks, get completed units out. Design rules, mirroring the
//! rest of the crate:
//!
//! - **Total and panic-free on hostile streams.** Every byte in
//!   every state has a defined transition. `CAN`/`SUB` abort a
//!   sequence (ECMA-48), a fresh `ESC` inside a string that is not
//!   `ST` aborts and resynchronises, C1 bytes are recognised, and
//!   invalid UTF-8 is counted, never unwrapped.
//! - **Bounded pending state.** A CSI parameter run, an OSC/DCS/APC
//!   payload, or a text run cannot grow without limit: past the
//!   cap the unit is reported once as [`StreamEvent::Oversized`]
//!   and further payload bytes are *dropped and counted* until the
//!   terminator, so a never-terminating string costs O(1) memory.
//! - **Classification, not execution.** Completed sequences are
//!   labelled with the same [`crate::vt::SequenceKind`] /
//!   [`crate::vt::Risk`] vocabulary as the one-shot scanner, so a
//!   caller can apply one policy to both paths. Payload bytes of
//!   completed string sequences are returned (capped) because the
//!   consumer — OSC 52 gate, title handler, kitty assembler —
//!   needs them; text is returned as bytes for the grid.
//! - **Chunk-boundary invariance** is the tested invariant: for
//!   any input, feeding it whole and feeding it byte-by-byte
//!   yields the same sequence classification stream (text runs may
//!   be segmented differently, and are coalescible by the caller).
//!
//! Honest limits: this reassembles and classifies; it does not
//! execute sequences against a grid (that is `crate::core`), does
//! not decode sixel/kitty payloads (`graphics.rs`), and treats
//! `ESC` inside a string followed by a non-`\` byte as abort +
//! resync, which matches xterm.

use crate::vt::{Risk, SequenceKind};

/// Largest chunk accepted by one [`VtStream::feed`] call; larger
/// chunks are processed up to the cap and the excess is counted
/// in [`FeedReport::dropped_chunk_bytes`] (never silently eaten:
/// the caller re-feeds the remainder).
pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Cap on buffered CSI parameter/intermediate bytes.
pub const MAX_CSI_PENDING: usize = 256;
/// Cap on buffered string payload (OSC/DCS/APC/PM/SOS).
pub const MAX_STRING_PENDING: usize = 64 * 1024;
/// Cap on one buffered text run before it is flushed as an event.
pub const MAX_TEXT_PENDING: usize = 16 * 1024;
/// Cap on events returned by one feed; further completed units
/// are counted in [`FeedReport::events_dropped`] and in the
/// running [`StreamStats`], so counts stay exact.
pub const MAX_EVENTS_PER_FEED: usize = 8192;
/// Cap on `ESC` intermediate bytes (`ESC ( ( ( …` floods).
pub const MAX_ESC_INTERMEDIATES: usize = 8;

/// Which string sequence is being accumulated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringKind {
    Osc,
    Dcs,
    Apc,
    Pm,
    Sos,
}

impl StringKind {
    pub fn name(self) -> &'static str {
        match self {
            StringKind::Osc => "osc",
            StringKind::Dcs => "dcs",
            StringKind::Apc => "apc",
            StringKind::Pm => "pm",
            StringKind::Sos => "sos",
        }
    }
    fn sequence_kind(self) -> SequenceKind {
        match self {
            // OSC is refined by command number at completion.
            StringKind::Osc => SequenceKind::OscOther,
            StringKind::Dcs => SequenceKind::Dcs,
            StringKind::Apc => SequenceKind::Apc,
            StringKind::Pm | StringKind::Sos => SequenceKind::StringOther,
        }
    }
}

/// Why a unit was aborted instead of completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbortReason {
    /// `CAN` (0x18) or `SUB` (0x1A) inside a sequence.
    Cancelled,
    /// A fresh `ESC` that did not form `ST` inside a string, or
    /// an `ESC` interrupting a CSI.
    InterruptedByEsc,
    /// A byte that cannot appear in this position (e.g. a C0
    /// control inside CSI parameters other than the aborters).
    InvalidByte,
    /// [`VtStream::finish`] with a sequence still open.
    EndOfStream,
}

impl AbortReason {
    pub fn name(self) -> &'static str {
        match self {
            AbortReason::Cancelled => "cancelled",
            AbortReason::InterruptedByEsc => "interrupted-by-esc",
            AbortReason::InvalidByte => "invalid-byte",
            AbortReason::EndOfStream => "end-of-stream",
        }
    }
}

/// One completed unit from the stream.
#[derive(Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// Printable text bytes (may contain multi-byte UTF-8; split
    /// characters are held back until complete or proven invalid,
    /// so a text event never ends mid-character unless the bytes
    /// were invalid, which is reported separately).
    Text(Vec<u8>),
    /// A C0 control or DEL in ground state.
    Control(u8),
    /// Bytes that are not valid UTF-8 in ground state.
    InvalidBytes(usize),
    /// A completed CSI sequence.
    Csi {
        kind: SequenceKind,
        private_marker: Option<u8>,
        /// Parameter bytes (`0x30`–`0x3F`), capped.
        params: Vec<u8>,
        /// Intermediate bytes (`0x20`–`0x2F`), capped.
        intermediates: Vec<u8>,
        final_byte: u8,
        /// True when a cap dropped parameter/intermediate
        /// bytes: `params` is a prefix of what was sent, and
        /// acting on it as the whole sequence is a lie.
        truncated: bool,
    },
    /// A completed string sequence (OSC/DCS/APC/PM/SOS). Payload
    /// excludes the introducer and terminator.
    Str {
        kind: SequenceKind,
        string_kind: StringKind,
        osc_command: Option<u32>,
        payload: Vec<u8>,
        /// Payload bytes dropped past the cap (0 normally).
        dropped: usize,
    },
    /// A completed non-CSI/string escape (`ESC c`, `ESC ( B`, …).
    Escape {
        kind: SequenceKind,
        intermediates: Vec<u8>,
        final_byte: u8,
        /// True when the intermediate cap dropped bytes.
        truncated: bool,
    },
    /// A unit that exceeded its pending cap. Emitted once, at the
    /// moment the cap is crossed; the stream then drops payload
    /// until the unit terminates or aborts.
    Oversized { what: &'static str, cap: usize },
    /// A sequence aborted before completion.
    Aborted {
        what: &'static str,
        reason: AbortReason,
        buffered: usize,
    },
}

// Debug carries kinds/lengths only: text and string
// payloads are pane output / clipboard content (proof 17).
impl std::fmt::Debug for StreamEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamEvent::Text(bytes) => f.debug_struct("Text").field("len", &bytes.len()).finish(),
            StreamEvent::Control(b) => f.debug_tuple("Control").field(b).finish(),
            StreamEvent::InvalidBytes(n) => f.debug_tuple("InvalidBytes").field(n).finish(),
            StreamEvent::Csi {
                kind,
                params,
                intermediates,
                final_byte,
                truncated,
                ..
            } => f
                .debug_struct("Csi")
                .field("kind", kind)
                .field("params_len", &params.len())
                .field("intermediates_len", &intermediates.len())
                .field("final_byte", final_byte)
                .field("truncated", truncated)
                .finish(),
            StreamEvent::Str {
                kind,
                string_kind,
                osc_command,
                payload,
                dropped,
            } => f
                .debug_struct("Str")
                .field("kind", kind)
                .field("string_kind", string_kind)
                .field("osc_command", osc_command)
                .field("payload_len", &payload.len())
                .field("dropped", dropped)
                .finish(),
            StreamEvent::Escape {
                kind,
                intermediates,
                final_byte,
                truncated,
            } => f
                .debug_struct("Escape")
                .field("kind", kind)
                .field("intermediates_len", &intermediates.len())
                .field("final_byte", final_byte)
                .field("truncated", truncated)
                .finish(),
            StreamEvent::Oversized { what, cap } => f
                .debug_struct("Oversized")
                .field("what", what)
                .field("cap", cap)
                .finish(),
            StreamEvent::Aborted {
                what,
                reason,
                buffered,
            } => f
                .debug_struct("Aborted")
                .field("what", what)
                .field("reason", reason)
                .field("buffered", buffered)
                .finish(),
        }
    }
}

impl std::fmt::Debug for FeedReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedReport")
            .field("events", &self.events.len())
            .field("events_dropped", &self.events_dropped)
            .field("dropped_chunk_bytes", &self.dropped_chunk_bytes)
            .field("pending", &self.pending)
            .finish()
    }
}

impl StreamEvent {
    /// Recomputed from the event's own fields: the stored
    /// `kind` is public data and a forged event must not be
    /// able to claim Text for a query/clipboard payload
    /// (proof 12).
    pub fn kind(&self) -> SequenceKind {
        match self {
            StreamEvent::Text(bytes) => {
                // Validate per decoded char, not per byte:
                // UTF-8 continuation bytes live in 0x80..=0xBF,
                // so a byte-range C1 check misclassifies
                // ordinary non-ASCII text (é, €) as Malformed.
                // char::is_control still refuses C0, DEL, and
                // the decoded C1 controls U+0080..=U+009F.
                // Empty or over-cap forged Text is also
                // Malformed: the stream never emits either.
                match std::str::from_utf8(bytes) {
                    Ok(s)
                        if !bytes.is_empty()
                            && bytes.len() <= MAX_TEXT_PENDING + 4
                            && s.chars().all(|c| !c.is_control()) =>
                    {
                        SequenceKind::Text
                    }
                    _ => SequenceKind::Malformed,
                }
            }
            StreamEvent::Control(0x05) => SequenceKind::Query,
            // ESC and the C1 CSI/string introducers start a
            // sequence; presented as a completed control they
            // are a forged shape, not a benign control
            // (proof25).
            StreamEvent::Control(0x1B | 0x90 | 0x98 | 0x9B | 0x9D | 0x9E | 0x9F) => {
                SequenceKind::Malformed
            }
            StreamEvent::Control(b) if *b < 0x20 || *b == 0x7F || (0x80..=0x9F).contains(b) => {
                SequenceKind::Control
            }
            StreamEvent::Control(_) => SequenceKind::Malformed,
            StreamEvent::InvalidBytes(0) => SequenceKind::Malformed,
            StreamEvent::InvalidBytes(_) => SequenceKind::InvalidBytes,
            StreamEvent::Csi {
                private_marker,
                params,
                intermediates,
                final_byte,
                ..
            } => {
                let marker = params
                    .first()
                    .copied()
                    .filter(|b| matches!(b, b'?' | b'>' | b'=' | b'<'));
                if marker != *private_marker
                    || params.len() > MAX_CSI_PENDING
                    || intermediates.len() > MAX_ESC_INTERMEDIATES
                    || !params.iter().all(|b| (0x30..=0x3F).contains(b))
                    || !intermediates.iter().all(|b| (0x20..=0x2F).contains(b))
                    || !(0x40..=0x7E).contains(final_byte)
                {
                    SequenceKind::Malformed
                } else {
                    classify_csi(params, intermediates, *final_byte)
                }
            }
            StreamEvent::Str {
                string_kind,
                osc_command,
                payload,
                ..
            } => {
                if payload.len() > MAX_STRING_PENDING
                    // A payload carrying BEL/ESC/CAN/SUB/ST
                    // contains the terminator/aborter that
                    // would have ended the string; what
                    // follows it is a second sequence smuggled
                    // inside this one (proof25).
                    || payload
                        .iter()
                        .any(|b| matches!(b, 0x07 | 0x18 | 0x1A | 0x1B | 0x9C))
                {
                    return SequenceKind::Malformed;
                }
                match string_kind {
                    StringKind::Osc => {
                        let (kind, parsed, _subform) = crate::vt::classify_osc_payload(payload);
                        if parsed != *osc_command {
                            SequenceKind::Malformed
                        } else {
                            kind
                        }
                    }
                    other => {
                        if osc_command.is_some() {
                            SequenceKind::Malformed
                        } else {
                            other.sequence_kind()
                        }
                    }
                }
            }
            StreamEvent::Escape {
                intermediates,
                final_byte,
                ..
            } => {
                if intermediates.len() > MAX_ESC_INTERMEDIATES
                    || !intermediates.iter().all(|b| (0x20..=0x2F).contains(b))
                    || !(0x30..=0x7E).contains(final_byte)
                    // ESC [ / ] / P / _ / ^ / X introduce a
                    // CSI/string sequence; as a completed
                    // escape they are forged (proof25).
                    || (intermediates.is_empty()
                        && matches!(final_byte, b'[' | b']' | b'P' | b'_' | b'^' | b'X'))
                {
                    SequenceKind::Malformed
                } else {
                    crate::vt::classify_escape(intermediates, *final_byte)
                }
            }
            StreamEvent::Oversized { .. } | StreamEvent::Aborted { .. } => SequenceKind::Malformed,
        }
    }
    pub fn risk(&self) -> Risk {
        match self {
            StreamEvent::Oversized { .. } | StreamEvent::Aborted { .. } => Risk::Malformed,
            StreamEvent::Csi {
                truncated: true, ..
            }
            | StreamEvent::Escape {
                truncated: true, ..
            } => Risk::Malformed,
            StreamEvent::Str { dropped, .. } if *dropped > 0 => Risk::Malformed,
            _ => kind_risk(self.kind()),
        }
    }
}

/// Risk of a sequence kind: the shared table in
/// [`crate::vt::kind_risk`]. (This used to be a second,
/// divergent copy — DCS/APC read stateful here and
/// sensitive there; proof round 4.)
pub fn kind_risk(kind: SequenceKind) -> Risk {
    crate::vt::kind_risk(kind)
}

/// Running totals for the life of a stream. All saturating.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamStats {
    pub bytes_fed: u64,
    pub chunks_fed: u64,
    pub text_bytes: u64,
    pub controls: u64,
    pub invalid_bytes: u64,
    pub csi: u64,
    pub strings: u64,
    pub escapes: u64,
    pub oversized: u64,
    pub aborted: u64,
    pub dropped_payload_bytes: u64,
    pub sensitive: u64,
    pub max_risk: Option<Risk>,
}

impl StreamStats {
    fn note(&mut self, event: &StreamEvent) {
        let risk = event.risk();
        if risk == Risk::Sensitive {
            self.sensitive = self.sensitive.saturating_add(1);
        }
        self.max_risk = Some(match self.max_risk {
            Some(prev) if prev >= risk => prev,
            _ => risk,
        });
        match event {
            StreamEvent::Text(b) => {
                self.text_bytes = self.text_bytes.saturating_add(b.len() as u64)
            }
            StreamEvent::Control(_) => self.controls = self.controls.saturating_add(1),
            StreamEvent::InvalidBytes(n) => {
                self.invalid_bytes = self.invalid_bytes.saturating_add(*n as u64)
            }
            StreamEvent::Csi { .. } => self.csi = self.csi.saturating_add(1),
            StreamEvent::Str { dropped, .. } => {
                self.strings = self.strings.saturating_add(1);
                self.dropped_payload_bytes =
                    self.dropped_payload_bytes.saturating_add(*dropped as u64);
            }
            StreamEvent::Escape { .. } => self.escapes = self.escapes.saturating_add(1),
            StreamEvent::Oversized { .. } => self.oversized = self.oversized.saturating_add(1),
            StreamEvent::Aborted { .. } => self.aborted = self.aborted.saturating_add(1),
        }
    }
}

/// Result of one [`VtStream::feed`] call.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FeedReport {
    pub events: Vec<StreamEvent>,
    /// Completed units past [`MAX_EVENTS_PER_FEED`] (counted in
    /// stats, not returned).
    pub events_dropped: usize,
    /// Chunk bytes past [`MAX_CHUNK_BYTES`] that were not
    /// processed; the caller must re-feed them.
    pub dropped_chunk_bytes: usize,
    /// True when the stream is mid-sequence at chunk end (the
    /// normal case for split sequences; not an error).
    pub pending: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Ground,
    Esc,
    EscIntermediates {
        buf: Vec<u8>,
        oversized: bool,
    },
    Csi {
        params: Vec<u8>,
        intermediates: Vec<u8>,
        oversized: bool,
    },
    Str {
        kind: StringKind,
        payload: Vec<u8>,
        dropped: usize,
        oversized: bool,
    },
    /// `ESC` seen inside a string; next byte decides ST vs abort.
    StrEsc {
        kind: StringKind,
        payload: Vec<u8>,
        dropped: usize,
    },
}

impl State {
    fn what(&self) -> &'static str {
        match self {
            State::Ground => "ground",
            State::Esc | State::EscIntermediates { .. } => "escape",
            State::Csi { .. } => "csi",
            State::Str { kind, .. } | State::StrEsc { kind, .. } => kind.name(),
        }
    }
    fn buffered(&self) -> usize {
        match self {
            State::Ground | State::Esc => 0,
            State::EscIntermediates { buf, .. } => buf.len(),
            State::Csi {
                params,
                intermediates,
                ..
            } => params.len() + intermediates.len(),
            State::Str { payload, .. } | State::StrEsc { payload, .. } => payload.len(),
        }
    }
}

/// The streaming reassembler. One per PTY direction.
pub struct VtStream {
    state: State,
    text: Vec<u8>,
    /// Incomplete UTF-8 tail held across chunks (≤3 bytes) plus
    /// the expected continuation count / allowed range checks are
    /// done by re-validating the joined bytes.
    utf8_tail: Vec<u8>,
    stats: StreamStats,
}

impl Default for VtStream {
    fn default() -> Self {
        Self::new()
    }
}

impl VtStream {
    pub fn new() -> Self {
        VtStream {
            state: State::Ground,
            text: Vec::new(),
            utf8_tail: Vec::new(),
            stats: StreamStats::default(),
        }
    }

    pub fn stats(&self) -> StreamStats {
        self.stats
    }

    /// True while a sequence (or split UTF-8 character) is
    /// open, or text is buffered for coalescing: buffered
    /// text has not been reported yet, so the stream is not
    /// idle (proof 13).
    pub fn is_pending(&self) -> bool {
        self.state != State::Ground || !self.utf8_tail.is_empty() || !self.text.is_empty()
    }

    /// Bytes currently buffered for the open unit (bounded by the
    /// caps; useful for a host memory gauge).
    pub fn pending_bytes(&self) -> usize {
        self.state
            .buffered()
            .saturating_add(self.text.len())
            .saturating_add(self.utf8_tail.len())
    }

    /// Feed one chunk. Never panics; see module docs for caps.
    pub fn feed(&mut self, chunk: &[u8]) -> FeedReport {
        let mut report = FeedReport::default();
        self.stats.chunks_fed = self.stats.chunks_fed.saturating_add(1);
        let (chunk, dropped) = if chunk.len() > MAX_CHUNK_BYTES {
            (&chunk[..MAX_CHUNK_BYTES], chunk.len() - MAX_CHUNK_BYTES)
        } else {
            (chunk, 0)
        };
        report.dropped_chunk_bytes = dropped;
        self.stats.bytes_fed = self.stats.bytes_fed.saturating_add(chunk.len() as u64);
        for &byte in chunk {
            self.step(byte, &mut report);
        }
        // Flush text at chunk end only if it ends on a character
        // boundary; a split character stays in utf8_tail.
        self.flush_text(&mut report, false);
        report.pending = self.is_pending();
        report
    }

    /// End of stream: flush text and report any open sequence as
    /// aborted. The stream is reusable afterwards (ground state).
    pub fn finish(&mut self) -> FeedReport {
        let mut report = FeedReport::default();
        self.flush_text(&mut report, true);
        if !self.utf8_tail.is_empty() {
            let n = self.utf8_tail.len();
            self.utf8_tail.clear();
            self.emit(StreamEvent::InvalidBytes(n), &mut report);
        }
        if self.state != State::Ground {
            let what = self.state.what();
            let buffered = self.state.buffered();
            self.note_aborted_dropped();
            self.state = State::Ground;
            self.emit(
                StreamEvent::Aborted {
                    what,
                    reason: AbortReason::EndOfStream,
                    buffered,
                },
                &mut report,
            );
        }
        report.pending = false;
        report
    }

    fn emit(&mut self, event: StreamEvent, report: &mut FeedReport) {
        self.stats.note(&event);
        if report.events.len() < MAX_EVENTS_PER_FEED {
            report.events.push(event);
        } else {
            report.events_dropped = report.events_dropped.saturating_add(1);
        }
    }

    fn flush_text(&mut self, report: &mut FeedReport, force: bool) {
        if self.text.is_empty() {
            return;
        }
        if !force && self.text.len() < MAX_TEXT_PENDING {
            // Keep accumulating across chunks for coalescing,
            // unless a non-text event is about to be emitted
            // (callers flush first in that case).
            return;
        }
        let text = std::mem::take(&mut self.text);
        self.emit(StreamEvent::Text(text), report);
    }

    fn flush_text_now(&mut self, report: &mut FeedReport) {
        if !self.text.is_empty() {
            let text = std::mem::take(&mut self.text);
            self.emit(StreamEvent::Text(text), report);
        }
    }

    /// Ground-state byte: text, control, or sequence introducer.
    fn ground(&mut self, byte: u8, report: &mut FeedReport) {
        // A held UTF-8 lead byte owns the next byte if it is a
        // continuation (0x80..=0xBF) — even when that byte is
        // also in the C1 range (Ā, Р, …). Anything else breaks
        // the character: the lead is invalid *here*, in order,
        // and must not join with bytes after a sequence.
        if !self.utf8_tail.is_empty() {
            if (0x80..=0xBF).contains(&byte) {
                self.text_byte(byte, report);
                return;
            }
            let n = self.utf8_tail.len();
            self.utf8_tail.clear();
            self.flush_text_now(report);
            self.emit(StreamEvent::InvalidBytes(n), report);
        }
        match byte {
            0x1B => {
                self.flush_text_now(report);
                self.state = State::Esc;
            }
            0x9B => {
                // C1 CSI.
                self.flush_text_now(report);
                self.state = State::Csi {
                    params: Vec::new(),
                    intermediates: Vec::new(),
                    oversized: false,
                };
            }
            0x9D | 0x90 | 0x9F | 0x9E | 0x98 => {
                self.flush_text_now(report);
                let kind = match byte {
                    0x9D => StringKind::Osc,
                    0x90 => StringKind::Dcs,
                    0x9F => StringKind::Apc,
                    0x9E => StringKind::Pm,
                    _ => StringKind::Sos,
                };
                self.state = State::Str {
                    kind,
                    payload: Vec::new(),
                    dropped: 0,
                    oversized: false,
                };
            }
            0x00..=0x1F | 0x7F => {
                self.flush_text_now(report);
                self.emit(StreamEvent::Control(byte), report);
            }
            0x80..=0x9F => {
                // Other C1 controls: report as controls.
                self.flush_text_now(report);
                self.emit(StreamEvent::Control(byte), report);
            }
            _ => self.text_byte(byte, report),
        }
    }

    /// Append a printable byte, validating UTF-8 incrementally.
    /// A split character is held in `utf8_tail`; bytes proven
    /// invalid are counted and dropped (never emitted as text,
    /// so downstream `from_utf8` on text events always succeeds).
    fn text_byte(&mut self, byte: u8, report: &mut FeedReport) {
        if self.utf8_tail.is_empty() && byte < 0x80 {
            self.text.push(byte);
            if self.text.len() >= MAX_TEXT_PENDING {
                self.flush_text_now(report);
            }
            return;
        }
        self.utf8_tail.push(byte);
        match std::str::from_utf8(&self.utf8_tail) {
            Ok(_) => {
                let tail = std::mem::take(&mut self.utf8_tail);
                self.text.extend_from_slice(&tail);
                if self.text.len() >= MAX_TEXT_PENDING {
                    self.flush_text_now(report);
                }
            }
            Err(e) if e.error_len().is_none() && self.utf8_tail.len() < 4 => {
                // Possibly incomplete; wait for more bytes.
            }
            Err(e) => {
                let valid = e.valid_up_to();
                if valid > 0 {
                    let good: Vec<u8> = self.utf8_tail.drain(..valid).collect();
                    self.text.extend_from_slice(&good);
                }
                let bad = e.error_len().unwrap_or(self.utf8_tail.len()).max(1);
                let bad = bad.min(self.utf8_tail.len());
                self.utf8_tail.drain(..bad);
                self.flush_text_now(report);
                self.emit(StreamEvent::InvalidBytes(bad), report);
                // Any remainder may start a new character; replay
                // it through the same validation.
                let rest = std::mem::take(&mut self.utf8_tail);
                for b in rest {
                    self.text_byte(b, report);
                }
            }
        }
    }

    /// Bytes dropped past a string cap belong in the stats
    /// even when the string aborts instead of completing.
    fn note_aborted_dropped(&mut self) {
        let dropped = match &self.state {
            State::Str { dropped, .. } | State::StrEsc { dropped, .. } => *dropped,
            _ => 0,
        };
        self.stats.dropped_payload_bytes = self
            .stats
            .dropped_payload_bytes
            .saturating_add(dropped as u64);
    }

    fn abort(&mut self, reason: AbortReason, report: &mut FeedReport) {
        let what = self.state.what();
        let buffered = self.state.buffered();
        self.note_aborted_dropped();
        self.state = State::Ground;
        self.emit(
            StreamEvent::Aborted {
                what,
                reason,
                buffered,
            },
            report,
        );
    }

    fn step(&mut self, byte: u8, report: &mut FeedReport) {
        // CAN/SUB abort any open sequence (ECMA-48).
        if (byte == 0x18 || byte == 0x1A) && self.state != State::Ground {
            self.abort(AbortReason::Cancelled, report);
            return;
        }
        // DEL inside an escape/CSI sequence is ignored
        // (ECMA-48 padding), not an abort: `CSI 3 1 DEL m`
        // is SGR red in every real terminal, and aborting
        // would desynchronise classification from execution.
        if byte == 0x7F
            && matches!(
                self.state,
                State::Esc | State::EscIntermediates { .. } | State::Csi { .. }
            )
        {
            return;
        }
        match std::mem::replace(&mut self.state, State::Ground) {
            State::Ground => self.ground(byte, report),
            State::Esc => self.esc(byte, report),
            State::EscIntermediates {
                mut buf,
                mut oversized,
            } => match byte {
                0x20..=0x2F => {
                    if buf.len() >= MAX_ESC_INTERMEDIATES {
                        // Oversized is documented as emitted
                        // once per unit; the flag enforces it
                        // (previously every extra intermediate
                        // re-emitted it).
                        if !oversized {
                            oversized = true;
                            self.emit(
                                StreamEvent::Oversized {
                                    what: "escape",
                                    cap: MAX_ESC_INTERMEDIATES,
                                },
                                report,
                            );
                        }
                        self.stats.dropped_payload_bytes =
                            self.stats.dropped_payload_bytes.saturating_add(1);
                        // Drop the rest of this escape by staying
                        // in intermediates with a full buffer;
                        // final byte still completes it.
                    } else {
                        buf.push(byte);
                    }
                    self.state = State::EscIntermediates { buf, oversized };
                }
                0x30..=0x7E => {
                    let kind = crate::vt::classify_escape(&buf, byte);
                    self.emit(
                        StreamEvent::Escape {
                            kind,
                            intermediates: buf,
                            final_byte: byte,
                            truncated: oversized,
                        },
                        report,
                    );
                }
                0x1B => {
                    self.state = State::EscIntermediates { buf, oversized };
                    self.abort(AbortReason::InterruptedByEsc, report);
                    self.state = State::Esc;
                }
                _ => {
                    self.state = State::EscIntermediates { buf, oversized };
                    self.abort(AbortReason::InvalidByte, report);
                    self.ground(byte, report);
                }
            },
            State::Csi {
                mut params,
                mut intermediates,
                mut oversized,
            } => match byte {
                0x30..=0x3F if intermediates.is_empty() => {
                    if params.len() >= MAX_CSI_PENDING {
                        if !oversized {
                            oversized = true;
                            self.emit(
                                StreamEvent::Oversized {
                                    what: "csi",
                                    cap: MAX_CSI_PENDING,
                                },
                                report,
                            );
                        }
                        self.stats.dropped_payload_bytes =
                            self.stats.dropped_payload_bytes.saturating_add(1);
                    } else {
                        params.push(byte);
                    }
                    self.state = State::Csi {
                        params,
                        intermediates,
                        oversized,
                    };
                }
                0x20..=0x2F => {
                    if intermediates.len() < MAX_ESC_INTERMEDIATES {
                        intermediates.push(byte);
                    } else {
                        if !oversized {
                            oversized = true;
                            self.emit(
                                StreamEvent::Oversized {
                                    what: "csi",
                                    cap: MAX_ESC_INTERMEDIATES,
                                },
                                report,
                            );
                        }
                        self.stats.dropped_payload_bytes =
                            self.stats.dropped_payload_bytes.saturating_add(1);
                    }
                    self.state = State::Csi {
                        params,
                        intermediates,
                        oversized,
                    };
                }
                0x40..=0x7E => {
                    let private_marker = params
                        .first()
                        .copied()
                        .filter(|b| matches!(b, b'?' | b'>' | b'=' | b'<'));
                    let kind = classify_csi(&params, &intermediates, byte);
                    self.emit(
                        StreamEvent::Csi {
                            kind,
                            private_marker,
                            params,
                            intermediates,
                            final_byte: byte,
                            truncated: oversized,
                        },
                        report,
                    );
                }
                0x1B => {
                    self.state = State::Csi {
                        params,
                        intermediates,
                        oversized,
                    };
                    self.abort(AbortReason::InterruptedByEsc, report);
                    self.state = State::Esc;
                }
                _ => {
                    self.state = State::Csi {
                        params,
                        intermediates,
                        oversized,
                    };
                    self.abort(AbortReason::InvalidByte, report);
                    self.ground(byte, report);
                }
            },
            State::Str {
                kind,
                mut payload,
                mut dropped,
                mut oversized,
            } => match byte {
                0x07 if kind == StringKind::Osc => {
                    self.complete_string(kind, payload, dropped, report)
                }
                0x9C => self.complete_string(kind, payload, dropped, report),
                0x1B => {
                    self.state = State::StrEsc {
                        kind,
                        payload,
                        dropped,
                    };
                }
                _ => {
                    if payload.len() >= MAX_STRING_PENDING {
                        if !oversized {
                            oversized = true;
                            self.emit(
                                StreamEvent::Oversized {
                                    what: kind.name(),
                                    cap: MAX_STRING_PENDING,
                                },
                                report,
                            );
                        }
                        dropped = dropped.saturating_add(1);
                    } else {
                        payload.push(byte);
                    }
                    self.state = State::Str {
                        kind,
                        payload,
                        dropped,
                        oversized,
                    };
                }
            },
            State::StrEsc {
                kind,
                payload,
                dropped,
            } => {
                if byte == b'\\' {
                    self.complete_string(kind, payload, dropped, report);
                } else {
                    // Not ST: the string is aborted and this ESC
                    // starts a fresh escape with `byte` as its
                    // next byte (xterm resync behaviour).
                    self.state = State::Str {
                        kind,
                        payload,
                        dropped,
                        oversized: false,
                    };
                    self.abort(AbortReason::InterruptedByEsc, report);
                    self.state = State::Esc;
                    self.step(byte, report);
                }
            }
        }
    }

    fn esc(&mut self, byte: u8, report: &mut FeedReport) {
        match byte {
            b'[' => {
                self.state = State::Csi {
                    params: Vec::new(),
                    intermediates: Vec::new(),
                    oversized: false,
                }
            }
            b']' | b'P' | b'_' | b'^' | b'X' => {
                let kind = match byte {
                    b']' => StringKind::Osc,
                    b'P' => StringKind::Dcs,
                    b'_' => StringKind::Apc,
                    b'^' => StringKind::Pm,
                    _ => StringKind::Sos,
                };
                self.state = State::Str {
                    kind,
                    payload: Vec::new(),
                    dropped: 0,
                    oversized: false,
                };
            }
            0x20..=0x2F => {
                self.state = State::EscIntermediates {
                    buf: vec![byte],
                    oversized: false,
                };
            }
            0x30..=0x7E => {
                self.emit(
                    StreamEvent::Escape {
                        kind: crate::vt::classify_escape(&[], byte),
                        intermediates: Vec::new(),
                        final_byte: byte,
                        truncated: false,
                    },
                    report,
                );
            }
            0x1B => {
                // ESC ESC: first is aborted, second stays open.
                self.state = State::Esc;
                self.emit(
                    StreamEvent::Aborted {
                        what: "escape",
                        reason: AbortReason::InterruptedByEsc,
                        buffered: 0,
                    },
                    report,
                );
            }
            _ => {
                self.emit(
                    StreamEvent::Aborted {
                        what: "escape",
                        reason: AbortReason::InvalidByte,
                        buffered: 0,
                    },
                    report,
                );
                self.ground(byte, report);
            }
        }
    }

    fn complete_string(
        &mut self,
        kind: StringKind,
        payload: Vec<u8>,
        dropped: usize,
        report: &mut FeedReport,
    ) {
        let (seq_kind, osc_command) = if kind == StringKind::Osc {
            let cmd = parse_osc_command(&payload);
            (osc_kind(cmd, &payload), cmd)
        } else {
            (kind.sequence_kind(), None)
        };
        self.emit(
            StreamEvent::Str {
                kind: seq_kind,
                string_kind: kind,
                osc_command,
                payload,
                dropped,
            },
            report,
        );
    }
}

/// Numeric OSC command (`52` in `52;c;…`), saturating; `None`
/// when the payload does not start with a command number.
/// The number must be delimited (end of payload or `;`):
/// `52abc` is not OSC 52. Leading zeros are skipped properly,
/// so `00052;c;…` is still the clipboard command and cannot
/// be padded into a lower-risk classification.
pub fn parse_osc_command(payload: &[u8]) -> Option<u32> {
    crate::proof3::split_osc_bytes(payload).map(|(value, _)| value)
}

fn osc_kind(command: Option<u32>, payload: &[u8]) -> SequenceKind {
    // The shared OSC table in `vt` (proof round 4): this
    // used to be a second copy that knew neither the
    // leap-era numbers nor query forms.
    let (kind, parsed, _subform) = crate::vt::classify_osc_payload(payload);
    debug_assert_eq!(parsed, command);
    kind
}

/// Classify a completed CSI by final byte + private marker:
/// delegates to the shared table in `vt` so streaming and
/// one-shot verdicts cannot diverge (proof round 4).
/// `params` includes the private marker when present.
pub fn classify_csi(params: &[u8], intermediates: &[u8], final_byte: u8) -> SequenceKind {
    let private = params
        .first()
        .copied()
        .filter(|b| matches!(b, b'?' | b'>' | b'=' | b'<'));
    let body = &params[usize::from(private.is_some())..];
    crate::vt::classify_csi(private, body, intermediates, final_byte)
}

/// Counts-only summary, safe for agent/audit surfaces: no payload
/// or text content.
pub fn summary(stats: &StreamStats) -> String {
    format!(
        "vt stream: {} byte(s) in {} chunk(s), {} text byte(s), {} control(s), \
         {} csi, {} string(s), {} escape(s), {} invalid byte(s), {} oversized, \
         {} aborted, {} dropped payload byte(s), {} sensitive",
        stats.bytes_fed,
        stats.chunks_fed,
        stats.text_bytes,
        stats.controls,
        stats.csi,
        stats.strings,
        stats.escapes,
        stats.invalid_bytes,
        stats.oversized,
        stats.aborted,
        stats.dropped_payload_bytes,
        stats.sensitive,
    )
}

/// Feed `input` in fixed-size chunks and return the classification
/// stream — the chunk-boundary invariance probe used by tests and
/// available to hosts validating a policy layer.
pub fn classify_in_chunks(input: &[u8], chunk: usize) -> Vec<SequenceKind> {
    // Sub-chunk internally so neither the per-feed byte cap
    // nor the per-feed event cap can silently drop units from
    // the classification stream: at most one event per byte
    // (plus oversized/abort companions), so 4096 stays well
    // under MAX_EVENTS_PER_FEED.
    let chunk = chunk.clamp(1, 4096);
    let mut stream = VtStream::new();
    let mut kinds = Vec::new();
    for part in input.chunks(chunk) {
        for event in stream.feed(part).events {
            // Text segmentation is chunk-dependent by design.
            if event.kind() != SequenceKind::Text {
                kinds.push(event.kind());
            }
        }
    }
    for event in stream.finish().events {
        if event.kind() != SequenceKind::Text {
            kinds.push(event.kind());
        }
    }
    kinds
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(chunks: &[&[u8]]) -> (Vec<StreamEvent>, StreamStats) {
        let mut s = VtStream::new();
        let mut events = Vec::new();
        for c in chunks {
            events.extend(s.feed(c).events);
        }
        events.extend(s.finish().events);
        (events, s.stats())
    }

    #[test]
    fn split_csi_and_osc_reassemble() {
        let (events, _) = feed_all(&[b"hi\x1b[3", b"1mred\x1b]52;c;QUJD", b"\x07done"]);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Csi {
                kind: SequenceKind::Sgr,
                final_byte: b'm',
                ..
            }
        )));
        let osc = events
            .iter()
            .find(|e| matches!(e, StreamEvent::Str { .. }))
            .unwrap();
        match osc {
            StreamEvent::Str {
                kind,
                osc_command,
                payload,
                ..
            } => {
                assert_eq!(*kind, SequenceKind::Clipboard);
                assert_eq!(*osc_command, Some(52));
                assert_eq!(payload, b"52;c;QUJD");
            }
            _ => unreachable!(),
        }
        assert_eq!(osc.risk(), Risk::Sensitive);
    }

    #[test]
    fn split_st_and_split_utf8() {
        // ESC at end of chunk, '\' at start of next; 'é' split.
        let (events, stats) = feed_all(&[b"caf\xc3", b"\xa9 \x1b]0;t\x1b", b"\\x"]);
        assert_eq!(stats.invalid_bytes, 0);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Str {
                kind: SequenceKind::Title,
                ..
            }
        )));
        let text: Vec<u8> = events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::Text(b) => Some(b.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(String::from_utf8(text).unwrap(), "café x");
    }

    #[test]
    fn chunk_boundary_invariance() {
        let input: &[u8] = b"a\x1b[?25l\x1b]8;;https://x.example\x1b\\link\x1b]8;;\x1b\\\x1b[6n\x1b(B\x07\x9b31m\xc3\xa9\xffz";
        let whole = classify_in_chunks(input, input.len());
        for chunk in [1usize, 2, 3, 5, 7, 16] {
            assert_eq!(classify_in_chunks(input, chunk), whole, "chunk={chunk}");
        }
        assert!(whole.contains(&SequenceKind::Query));
        assert!(whole.contains(&SequenceKind::Hyperlink));
        assert!(whole.contains(&SequenceKind::Charset));
        assert!(whole.contains(&SequenceKind::InvalidBytes));
    }

    #[test]
    fn oversized_emitted_once_per_unit() {
        // Regression (Glint review): escape intermediates past
        // the cap re-emitted Oversized for every byte.
        let mut s = VtStream::new();
        let mut input = vec![0x1B];
        input.extend(std::iter::repeat(b'(').take(64));
        input.push(b'B');
        let report = s.feed(&input);
        assert_eq!(
            report
                .events
                .iter()
                .filter(|e| matches!(e, StreamEvent::Oversized { .. }))
                .count(),
            1
        );
        assert_eq!(s.stats().oversized, 1);
        // Same for a CSI intermediate flood.
        let mut s = VtStream::new();
        let mut input = b"\x1b[".to_vec();
        input.extend(std::iter::repeat(b' ').take(64));
        input.push(b'm');
        let report = s.feed(&input);
        assert_eq!(
            report
                .events
                .iter()
                .filter(|e| matches!(e, StreamEvent::Oversized { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn hostile_string_is_capped_and_counted() {
        let mut s = VtStream::new();
        let mut input = b"\x1b]52;c;".to_vec();
        input.extend(std::iter::repeat(b'A').take(MAX_STRING_PENDING + 5000));
        let report = s.feed(&input);
        assert!(report.pending);
        assert!(s.pending_bytes() <= MAX_STRING_PENDING + 16);
        assert!(report
            .events
            .iter()
            .any(|e| matches!(e, StreamEvent::Oversized { what: "osc", .. })));
        let done = s.feed(b"\x07");
        match &done.events[0] {
            StreamEvent::Str {
                payload, dropped, ..
            } => {
                assert_eq!(payload.len(), MAX_STRING_PENDING);
                assert_eq!(*dropped, 5005); // "52;c;" + 5000 past cap
            }
            other => panic!("expected string, got {other:?}"),
        }
        assert_eq!(s.stats().oversized, 1);
    }

    #[test]
    fn can_sub_and_esc_resync() {
        let (events, stats) = feed_all(&[b"\x1b[31\x18ok\x1b]0;title\x1b[32mgreen"]);
        assert_eq!(stats.aborted, 2);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Aborted {
                reason: AbortReason::Cancelled,
                ..
            }
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Csi {
                kind: SequenceKind::Sgr,
                ..
            }
        )));
    }

    #[test]
    fn csi_param_flood_capped() {
        let mut input = b"\x1b[".to_vec();
        input.extend(std::iter::repeat(b'9').take(100_000));
        input.push(b'm');
        let (events, stats) = feed_all(&[&input]);
        assert_eq!(stats.oversized, 1);
        assert!(stats.dropped_payload_bytes > 99_000);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Csi { params, .. } if params.len() == MAX_CSI_PENDING
        )));
    }

    #[test]
    fn finish_reports_open_sequence() {
        let mut s = VtStream::new();
        s.feed(b"\x1b]52;c;QUJD");
        let report = s.finish();
        assert!(matches!(
            report.events.last(),
            Some(StreamEvent::Aborted {
                what: "osc",
                reason: AbortReason::EndOfStream,
                ..
            })
        ));
        assert!(!s.is_pending());
        // Reusable after finish.
        let again = s.feed(b"ok");
        assert!(again.events.is_empty() || matches!(again.events[0], StreamEvent::Text(_)));
    }

    #[test]
    fn invalid_utf8_counted_not_emitted() {
        let (events, stats) = feed_all(&[b"a\xff\xfe b\xc3\x28c"]);
        assert!(stats.invalid_bytes >= 3);
        for e in &events {
            if let StreamEvent::Text(b) = e {
                assert!(std::str::from_utf8(b).is_ok());
            }
        }
    }

    #[test]
    fn deterministic_fuzz_never_panics_and_stays_bounded() {
        // xorshift PRNG over escape-heavy alphabet, random chunking.
        let alphabet: &[u8] =
            b"\x1b[]P_^X\\07;?0123456789mhltn\x18\x1a\x9b\x9d\x9c\xc3\xa9\xffab \n";
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _round in 0..200 {
            let mut s = VtStream::new();
            let mut fed = 0usize;
            while fed < 4096 {
                let n = (next() % 64) as usize + 1;
                let chunk: Vec<u8> = (0..n)
                    .map(|_| alphabet[(next() as usize) % alphabet.len()])
                    .collect();
                fed += chunk.len();
                let report = s.feed(&chunk);
                assert!(report.events.len() <= MAX_EVENTS_PER_FEED);
                assert!(s.pending_bytes() <= MAX_STRING_PENDING + MAX_TEXT_PENDING + 64);
            }
            s.finish();
            assert!(!s.is_pending());
        }
    }

    #[test]
    fn osc_command_saturates() {
        assert_eq!(parse_osc_command(b"52;c;x"), Some(52));
        assert_eq!(parse_osc_command(b"999999999999;x"), Some(u32::MAX));
        assert_eq!(parse_osc_command(b";x"), None);
        assert_eq!(parse_osc_command(b""), None);
    }

    #[test]
    fn summary_is_counts_only() {
        let (_, stats) = feed_all(&[b"\x1b]52;c;c2VjcmV0\x07hello"]);
        let text = summary(&stats);
        assert!(!text.contains("c2VjcmV0"));
        assert!(!text.contains("hello"));
        assert!(text.contains("1 sensitive"));
    }

    // ---- proof round: seeded/hostile depth ----

    fn text_of(events: &[StreamEvent]) -> Vec<u8> {
        events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::Text(b) => Some(b.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn utf8_continuations_in_c1_range_are_text_not_controls() {
        // Ā = C4 80, Р = D0 90, U+0800 = E0 A0 80,
        // U+10000 = F0 90 80 80: every continuation byte here
        // lies in 0x80..=0x9F, the C1 control range. A ground
        // state that checks C1 before UTF-8 continuation eats
        // the tail of each character and reports a control.
        let input = "ĀР\u{800}\u{10000}z";
        for chunk in [1usize, 2, 3, 5, 64] {
            let mut s = VtStream::new();
            let mut events = Vec::new();
            for part in input.as_bytes().chunks(chunk) {
                events.extend(s.feed(part).events);
            }
            events.extend(s.finish().events);
            assert_eq!(text_of(&events), input.as_bytes(), "chunk={chunk}");
            assert_eq!(s.stats().invalid_bytes, 0, "chunk={chunk}");
            assert_eq!(s.stats().controls, 0, "chunk={chunk}");
        }
        // Overlong / surrogate encodings are invalid bytes, and
        // their continuation bytes must not leak as C1 controls.
        let (events, stats) = feed_all(&[b"\xc0\x80\xed\xa0\x80\xf4\x90\x80\x80"]);
        assert!(stats.invalid_bytes >= 4, "{stats:?}");
        assert!(text_of(&events).is_empty());
    }

    #[test]
    fn split_utf8_interrupted_by_sequence_does_not_join_across_it() {
        // 0xC3 promises a continuation; ESC breaks the promise.
        // The 0xA9 after the CSI is a stray continuation, not
        // the second half of an é spanning the sequence.
        let (events, stats) = feed_all(&[b"\xc3\x1b[31m\xa9"]);
        assert_eq!(stats.invalid_bytes, 2, "{events:?}");
        assert!(text_of(&events).is_empty(), "{events:?}");
        let kinds: Vec<SequenceKind> = events.iter().map(|e| e.kind()).collect();
        assert_eq!(
            kinds,
            vec![
                SequenceKind::InvalidBytes,
                SequenceKind::Sgr,
                SequenceKind::InvalidBytes
            ]
        );
        // Same for an ASCII byte and a C1 introducer breaking
        // the promise: the held lead byte is invalid, in order.
        let (events, stats) = feed_all(&[b"\xc3a"]);
        assert_eq!(stats.invalid_bytes, 1);
        assert_eq!(text_of(&events), b"a");
        // A C1-range byte after a lead byte is its
        // continuation (\u{db} here), not a C1 introducer:
        // UTF-8 context wins, as in the test above.
        let (events, stats) = feed_all(&[b"\xc3\x9b31m"]);
        assert_eq!(stats.invalid_bytes, 0);
        assert_eq!(stats.csi, 0);
        assert_eq!(text_of(&events), "\u{db}31m".as_bytes());
    }

    #[test]
    fn osc_command_needs_delimiter_and_survives_leading_zeros() {
        assert_eq!(parse_osc_command(b"52;c;x"), Some(52));
        assert_eq!(parse_osc_command(b"52"), Some(52));
        assert_eq!(parse_osc_command(b"00052;c;x"), Some(52));
        assert_eq!(parse_osc_command(b"00000000000052;c;x"), Some(52));
        assert_eq!(parse_osc_command(b"0;title"), Some(0));
        // Digits glued to text are not a command number: a
        // clipboard payload must not be *invented* from them,
        // and a real one must not be downgraded by padding.
        assert_eq!(parse_osc_command(b"52abc"), None);
        assert_eq!(parse_osc_command(b"52;c"), Some(52));
        assert_eq!(parse_osc_command(b"999999999999999;x"), Some(u32::MAX));
        let (events, _) = feed_all(&[b"\x1b]00052;c;QUJD\x07"]);
        assert!(matches!(
            &events[0],
            StreamEvent::Str {
                kind: SequenceKind::Clipboard,
                osc_command: Some(52),
                ..
            }
        ));
        assert_eq!(events[0].risk(), Risk::Sensitive);
        // Prefix lookalikes classify by their real meaning.
        for (payload, kind) in [
            (&b"\x1b]9;99;hello\x07"[..], SequenceKind::Notification),
            (&b"\x1b]9;9;/tmp\x07"[..], SequenceKind::WorkingDirectory),
            (&b"\x1b]9;9\x07"[..], SequenceKind::WorkingDirectory),
            (
                // Unknown 1337 sub-command: host command,
                // never stateful-by-default (proof4).
                &b"\x1b]1337;CurrentDirEvil=/tmp\x07"[..],
                SequenceKind::HostCommand,
            ),
            (
                &b"\x1b]1337;CurrentDir=/tmp\x07"[..],
                SequenceKind::WorkingDirectory,
            ),
            (&b"\x1b]117;?\x07"[..], SequenceKind::Color),
            (&b"\x1b]119;?\x07"[..], SequenceKind::Color),
            (&b"\x1b]105;1\x07"[..], SequenceKind::Color),
        ] {
            let (events, _) = feed_all(&[payload]);
            assert_eq!(events[0].kind(), kind, "{payload:?}");
        }
    }

    #[test]
    fn csi_classification_keeps_query_risk() {
        // DECRQM / DECRPM elicit replies: response injection,
        // not a benign state change.
        assert_eq!(classify_csi(b"", b"$", b'p'), SequenceKind::Query);
        assert_eq!(classify_csi(b"", b"$", b'r'), SequenceKind::Query);
        assert_eq!(classify_csi(b"?", b"", b'u'), SequenceKind::Query);
        assert_eq!(classify_csi(b"", b"", b'c'), SequenceKind::Query);
        assert_eq!(classify_csi(b"", b"", b'n'), SequenceKind::Query);
        assert_eq!(classify_csi(b"", b"", b'R'), SequenceKind::Query);
        // A private marker means the final is not ECMA SGR.
        assert_eq!(classify_csi(b"?", b"", b'm'), SequenceKind::Mode);
        assert_eq!(classify_csi(b">", b"", b'm'), SequenceKind::Mode);
        assert_eq!(classify_csi(b"", b"", b'm'), SequenceKind::Sgr);
        // DECSCUSR is CSI Ps SP q; plain q is not.
        assert_eq!(classify_csi(b"5", b" ", b'q'), SequenceKind::Cursor);
        assert_eq!(classify_csi(b"", b"", b's'), SequenceKind::Edit);
        // Kitty keyboard push is mode state, not a benign edit.
        assert_eq!(classify_csi(b">1", b"", b'u'), SequenceKind::Mode);
        let (events, stats) = feed_all(&[b"\x1b[$p\x1b[?25m"]);
        assert_eq!(stats.sensitive, 1, "{events:?}");
        assert_eq!(events[0].risk(), Risk::Sensitive);
    }

    #[test]
    fn dropped_bytes_are_counted_on_every_oversized_path() {
        // CSI intermediate flood: every dropped byte counts,
        // not just the one that crossed the cap.
        let mut input = b"\x1b[".to_vec();
        input.extend(std::iter::repeat(b' ').take(64));
        input.push(b'm');
        let (_, stats) = feed_all(&[&input]);
        assert_eq!(stats.oversized, 1);
        assert_eq!(
            stats.dropped_payload_bytes,
            64 - MAX_ESC_INTERMEDIATES as u64
        );
        // ESC intermediate flood likewise.
        let mut input = vec![0x1B];
        input.extend(std::iter::repeat(b'(').take(64));
        input.push(b'B');
        let (_, stats) = feed_all(&[&input]);
        assert_eq!(
            stats.dropped_payload_bytes,
            64 - MAX_ESC_INTERMEDIATES as u64
        );
        // An oversized string aborted by CAN still reports the
        // bytes it dropped; aborting is not a way to launder
        // the count.
        let mut input = b"\x1b]0;".to_vec();
        input.extend(std::iter::repeat(b'A').take(MAX_STRING_PENDING + 100));
        input.push(0x18);
        let (events, stats) = feed_all(&[&input]);
        assert_eq!(stats.oversized, 1);
        assert_eq!(stats.aborted, 1);
        assert_eq!(stats.dropped_payload_bytes, 102, "{events:?}");
    }

    #[test]
    fn classify_in_chunks_is_dense_and_large_chunk_safe() {
        // More completed units than one feed returns, and a
        // chunk size past the per-feed byte cap: neither may
        // silently lose classifications.
        let mut input = Vec::new();
        for _ in 0..20_000 {
            input.extend_from_slice(b"\x1b[31m");
        }
        let whole = classify_in_chunks(&input, usize::MAX);
        assert_eq!(whole.len(), 20_000);
        assert_eq!(classify_in_chunks(&input, 1), whole);
        assert_eq!(classify_in_chunks(&input, 65_536), whole);
    }

    #[test]
    fn seeded_token_corpus_chunk_invariance() {
        // Deterministic token soup: text (incl. C1-range
        // continuations), CSI queries, OSCs, aborts, invalid
        // bytes, split-prone introducers.
        let tokens: &[&[u8]] = &[
            "ĀР".as_bytes(),
            b"\x1b[?25l",
            b"\x1b[$p",
            b"\x1b]00052;c;QUJD\x07",
            b"\x1b]9;99;hi\x07",
            b"\x1b(B",
            b"\xff\xc3",
            b"\xa9",
            b"\x18",
            b"\x9b31m",
            b"\x1b]8;;https://x.example\x1b\\",
            b"plain ",
            b"\xc3\xa9",
            b"\x07",
            b"\x1b[5 q",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _round in 0..40 {
            let mut input = Vec::new();
            for _ in 0..120 {
                input.extend_from_slice(tokens[(next() as usize) % tokens.len()]);
            }
            let whole = classify_in_chunks(&input, input.len().max(1));
            for chunk in [1usize, 2, 3, 7, 31] {
                assert_eq!(
                    classify_in_chunks(&input, chunk),
                    whole,
                    "chunk={chunk} input={input:?}"
                );
            }
            // Text + invalid accounting is chunk-invariant too.
            let collect = |chunk: usize| {
                let mut s = VtStream::new();
                let mut events = Vec::new();
                for part in input.chunks(chunk) {
                    events.extend(s.feed(part).events);
                }
                events.extend(s.finish().events);
                (
                    text_of(&events),
                    s.stats().invalid_bytes,
                    s.stats().controls,
                )
            };
            assert_eq!(collect(1), collect(input.len().max(1)));
            // Text events are always valid UTF-8.
            let (text, _, _) = collect(3);
            assert!(std::str::from_utf8(&text).is_ok());
        }
    }
    #[test]
    fn del_inside_sequence_is_padding_not_abort() {
        let (events, _) = feed_all(&[b"\x1b[3\x7f1m\x1b(\x7fB"]);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Csi {
                kind: SequenceKind::Sgr,
                params,
                ..
            } if params == b"31"
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Escape {
                kind: SequenceKind::Charset,
                ..
            }
        )));
        assert!(!events
            .iter()
            .any(|e| matches!(e, StreamEvent::Aborted { .. })));
    }

    // ---- #766: chunk-boundary equivalence of the full state ----

    /// Everything observable about a stream after a feed
    /// schedule: the event stream with adjacent text runs
    /// coalesced (segmentation is the only thing allowed to
    /// differ), the stats minus `chunks_fed`, and the internal
    /// pending state before `finish`.
    #[derive(Debug, PartialEq, Eq)]
    struct Observed {
        events: Vec<StreamEvent>,
        stats: StreamStats,
        state_before_finish: State,
        text_before_finish: Vec<u8>,
        tail_before_finish: Vec<u8>,
        pending_before_finish: bool,
    }

    fn coalesce(events: Vec<StreamEvent>) -> Vec<StreamEvent> {
        let mut out: Vec<StreamEvent> = Vec::new();
        for e in events {
            if let (Some(StreamEvent::Text(prev)), StreamEvent::Text(b)) = (out.last_mut(), &e) {
                prev.extend_from_slice(b);
                continue;
            }
            out.push(e);
        }
        out
    }

    /// Feed `input` cut at the given (sorted) split offsets.
    fn observe(input: &[u8], cuts: &[usize]) -> Observed {
        let mut s = VtStream::new();
        let mut events = Vec::new();
        let mut start = 0;
        for cut in cuts.iter().copied().chain(std::iter::once(input.len())) {
            let report = s.feed(&input[start..cut]);
            assert_eq!(report.events_dropped, 0);
            assert_eq!(report.dropped_chunk_bytes, 0);
            assert_eq!(report.pending, s.is_pending());
            events.extend(report.events);
            start = cut;
        }
        let state_before_finish = s.state.clone();
        let text_before_finish = s.text.clone();
        let tail_before_finish = s.utf8_tail.clone();
        let pending_before_finish = s.is_pending();
        let fin = s.finish();
        assert!(!fin.pending && !s.is_pending());
        events.extend(fin.events);
        let mut stats = s.stats();
        stats.chunks_fed = 0;
        Observed {
            events: coalesce(events),
            stats,
            state_before_finish,
            text_before_finish,
            tail_before_finish,
            pending_before_finish,
        }
    }

    fn byte_at_a_time(len: usize) -> Vec<usize> {
        (1..len).collect()
    }

    /// ≥20 sequences covering CSI (incl. C1, private, flood,
    /// DEL padding), OSC (BEL/ST/C1 ST, clipboard, hyperlink),
    /// DCS/APC/PM/SOS, ESC intermediates, aborts, UTF-8 of
    /// every length and grapheme clusters (ZWJ, combining
    /// marks, regional-indicator flags, VS16, skin tone).
    fn corpus() -> Vec<Vec<u8>> {
        let mut c: Vec<Vec<u8>> = vec![
            b"\x1b[31m".to_vec(),
            b"\x1b[38;2;255;128;0mX\x1b[0m".to_vec(),
            b"\x1b[?1049h\x1b[?25l".to_vec(),
            b"\x9b1;2H".to_vec(),
            b"\x1b[5 q".to_vec(),
            b"\x1b[$p\x1b[6n\x1b[c".to_vec(),
            b"\x1b[3\x7f1m".to_vec(),
            b"\x1b]0;title\x07".to_vec(),
            b"\x1b]2;window\x1b\\".to_vec(),
            b"\x1b]52;c;QUJDREVG\x07".to_vec(),
            b"\x9d52;c;QUJD\x9c".to_vec(),
            b"\x1b]8;id=1;https://x.example/\x1b\\link\x1b]8;;\x1b\\".to_vec(),
            b"\x1bP1$r0m\x1b\\".to_vec(),
            b"\x1bPq#0;2;0;0;0#0~~@@\x1b\\".to_vec(),
            b"\x1b_Gf=24,s=1,v=1;AAAA\x1b\\".to_vec(),
            b"\x1b^privacy\x1b\\\x1bXsos\x1b\\".to_vec(),
            b"\x1b(B\x1b)0\x1b#8\x1bc\x1b7\x1b8".to_vec(),
            b"\x1b[31\x18ok\x1b]0;t\x1a!".to_vec(),
            b"\x1b]0;abc\x1b[32mgreen".to_vec(),
            b"\x1b\x1b[1m\x1b\x01".to_vec(),
            "caf\u{e9} \u{20ac} \u{1f600}".as_bytes().to_vec(),
            // Family (ZWJ), e + combining acute, flag, VS16,
            // skin tone, Hangul jamo cluster.
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}e\u{301}\u{1f1f9}\u{1f1f7}\u{2764}\u{fe0f}\u{1f44d}\u{1f3fd}\u{1100}\u{1161}\u{11a8}"
                .as_bytes()
                .to_vec(),
            "\u{100}\u{420}\u{800}\u{10000}\u{10ffff}".as_bytes().to_vec(),
            b"a\xff\xfeb\xc3(c\xe2\x82d\xf0\x9f\x98".to_vec(),
            b"\xc3\x1b[31m\xa9".to_vec(),
            b"\x1b]0;\xc3\xa9t\xff\xe2\x82\x07".to_vec(),
            b"\x1b[3\xff1m".to_vec(),
            b"\x1b(\xc3\xa9".to_vec(),
        ];
        // Caps crossed mid-corpus: CSI param flood, ESC
        // intermediate flood, OSC payload past the string cap.
        let mut flood = b"\x1b[".to_vec();
        flood.extend(std::iter::repeat(b'9').take(MAX_CSI_PENDING + 10));
        flood.push(b'm');
        c.push(flood);
        let mut esc = vec![0x1B];
        esc.extend(std::iter::repeat(b'(').take(MAX_ESC_INTERMEDIATES + 4));
        esc.push(b'B');
        c.push(esc);
        c
    }

    #[test]
    fn corpus_every_split_point_is_state_equal() {
        let corpus = corpus();
        assert!(corpus.len() >= 20);
        for seq in &corpus {
            // Each sequence alone, and wrapped in text so the
            // split also lands next to coalescible runs.
            let mut wrapped = b"pre ".to_vec();
            wrapped.extend_from_slice(seq);
            wrapped.extend_from_slice(" post\u{e9}".as_bytes());
            for input in [seq.clone(), wrapped] {
                let whole = observe(&input, &[]);
                for cut in 1..input.len() {
                    assert_eq!(observe(&input, &[cut]), whole, "cut={cut} input={input:?}");
                }
                assert_eq!(
                    observe(&input, &byte_at_a_time(input.len())),
                    whole,
                    "byte-at-a-time input={input:?}"
                );
                // A text event is never invalid UTF-8.
                for e in &whole.events {
                    if let StreamEvent::Text(b) = e {
                        assert!(std::str::from_utf8(b).is_ok(), "{input:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn corpus_concatenation_seeded_multi_split_is_state_equal() {
        // Whole-corpus soup with several random cuts per round
        // (in-test xorshift, fixed seed): boundaries between
        // sequences and inside them at once.
        let corpus = corpus();
        let mut seed = 0x766_0766_d1ce_5eedu64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _round in 0..60 {
            let mut input = Vec::new();
            for _ in 0..12 {
                input.extend_from_slice(&corpus[(next() as usize) % corpus.len()]);
            }
            let whole = observe(&input, &[]);
            for _ in 0..8 {
                let k = (next() % 6) as usize + 1;
                let mut cuts: Vec<usize> = (0..k)
                    .map(|_| (next() as usize) % input.len().max(1))
                    .filter(|&c| c > 0)
                    .collect();
                cuts.sort_unstable();
                cuts.dedup();
                assert_eq!(observe(&input, &cuts), whole, "cuts={cuts:?}");
            }
            assert_eq!(observe(&input, &byte_at_a_time(input.len())), whole);
        }
    }

    #[test]
    fn oversized_string_split_everywhere_near_the_cap() {
        // The string cap is the one boundary where a pending
        // counter, not just a byte, carries across chunks.
        let mut input = b"\x1b]52;c;".to_vec();
        input.extend(std::iter::repeat(b'A').take(MAX_STRING_PENDING + 3));
        input.extend_from_slice(b"\x1b\\tail");
        let whole = observe(&input, &[]);
        assert_eq!(whole.stats.oversized, 1);
        assert_eq!(whole.stats.dropped_payload_bytes, 5 + 3);
        let cap_at = 7 + MAX_STRING_PENDING;
        for cut in cap_at.saturating_sub(8)..input.len() {
            assert_eq!(observe(&input, &[cut]), whole, "cut={cut}");
        }
    }

    #[test]
    fn invalid_utf8_mid_sequence_has_defined_behaviour() {
        // Inside a string payload, bytes are opaque: invalid
        // UTF-8 is kept verbatim (the consumer decides), never
        // counted as ground-state invalid bytes, and does not
        // terminate the string.
        let input = b"\x1b]0;\xc3\xa9t\xff\xe2\x82\x07";
        let o = observe(input, &byte_at_a_time(input.len()));
        assert_eq!(
            o.events,
            vec![StreamEvent::Str {
                kind: SequenceKind::Title,
                string_kind: StringKind::Osc,
                osc_command: Some(0),
                payload: b"0;\xc3\xa9t\xff\xe2\x82".to_vec(),
                dropped: 0,
            }]
        );
        assert_eq!(o.stats.invalid_bytes, 0);
        // Inside CSI parameters, a non-ASCII byte aborts the
        // CSI as InvalidByte and is then judged in ground state
        // (0xFF: one invalid byte); the rest is plain text.
        let input = b"\x1b[3\xff1m";
        let o = observe(input, &byte_at_a_time(input.len()));
        assert_eq!(
            o.events,
            vec![
                StreamEvent::Aborted {
                    what: "csi",
                    reason: AbortReason::InvalidByte,
                    buffered: 1,
                },
                StreamEvent::InvalidBytes(1),
                StreamEvent::Text(b"1m".to_vec()),
            ]
        );
        // Inside ESC (after the introducer), a UTF-8 lead byte
        // aborts the escape and starts a character in ground.
        let input = b"\x1b(\xc3\xa9";
        let o = observe(input, &byte_at_a_time(input.len()));
        assert_eq!(
            o.events,
            vec![
                StreamEvent::Aborted {
                    what: "escape",
                    reason: AbortReason::InvalidByte,
                    buffered: 1,
                },
                StreamEvent::Text("\u{e9}".as_bytes().to_vec()),
            ]
        );
        // A split character interrupted by a sequence: the held
        // lead is invalid before the CSI, the stray
        // continuation after it is invalid too.
        let input = b"\xc3\x1b[31m\xa9";
        let o = observe(input, &byte_at_a_time(input.len()));
        let kinds: Vec<SequenceKind> = o.events.iter().map(|e| e.kind()).collect();
        assert_eq!(
            kinds,
            vec![
                SequenceKind::InvalidBytes,
                SequenceKind::Sgr,
                SequenceKind::InvalidBytes
            ]
        );
    }

    #[test]
    fn every_truncated_final_sequence_finishes_without_panic() {
        // Every proper prefix of every corpus entry, fed whole
        // and byte-at-a-time, then `finish`: no panic, nothing
        // left pending, and an open unit at the cut is reported
        // as exactly one EndOfStream abort or as the held UTF-8
        // tail's invalid bytes, never silently dropped.
        for seq in corpus() {
            for end in 0..seq.len() {
                let prefix = &seq[..end];
                let whole = observe(prefix, &[]);
                assert_eq!(observe(prefix, &byte_at_a_time(prefix.len())), whole);
                let eos = whole
                    .events
                    .iter()
                    .filter(|e| {
                        matches!(
                            e,
                            StreamEvent::Aborted {
                                reason: AbortReason::EndOfStream,
                                ..
                            }
                        )
                    })
                    .count();
                let open_seq = whole.state_before_finish != State::Ground;
                assert_eq!(eos, usize::from(open_seq), "prefix={prefix:?}");
                if !whole.tail_before_finish.is_empty() {
                    assert!(
                        whole
                            .events
                            .contains(&StreamEvent::InvalidBytes(whole.tail_before_finish.len())),
                        "prefix={prefix:?}"
                    );
                }
                // Proof 13: buffered text also counts as pending.
                assert_eq!(
                    whole.pending_before_finish,
                    open_seq
                        || !whole.tail_before_finish.is_empty()
                        || !whole.text_before_finish.is_empty()
                );
                // Reusable after finish: a fresh unit parses.
                let mut s = VtStream::new();
                s.feed(prefix);
                s.finish();
                let after = s.feed(b"\x1b[1m");
                assert!(matches!(
                    after.events.as_slice(),
                    [StreamEvent::Csi {
                        kind: SequenceKind::Sgr,
                        ..
                    }]
                ));
            }
        }
    }
}
