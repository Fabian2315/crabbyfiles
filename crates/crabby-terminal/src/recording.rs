//! Session recording: asciicast v2 export, import, and replay
//! planning.
//!
//! The plain-text transcript export answers "what did the
//! screen say"; a recording answers "what happened, when" —
//! for sharing a repro, reviewing an agent's terminal work, or
//! replaying a session. This module records timestamped output
//! / input / resize / marker events and serializes them as
//! [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/)
//! (one JSON header line, then `[time, code, data]` lines), and
//! parses such files back with hostile-input discipline.
//!
//! Safety rules, because a recording is an export of a live
//! shell session:
//!
//! - Input events are **omitted by default** and can be
//!   redacted to a fixed placeholder; recording raw keystrokes
//!   would capture passwords typed at prompts. Only an explicit
//!   host opt-in records input verbatim.
//! - OSC 52 clipboard sequences are scrubbed from recorded
//!   output (the payload is clipboard content, not screen
//!   content), as are OSC 8 hyperlink targets' query strings
//!   are left alone but the sequence itself is screen-relevant
//!   and kept.
//! - Events and total bytes are capped; past the cap recording
//!   stops and says so (`truncated`) instead of growing without
//!   bound or silently dropping the middle.
//! - Header fields (title, command) are sanitized and capped;
//!   environment is limited to `TERM` unless the host adds
//!   entries explicitly — a full environment dump leaks paths
//!   and tokens.

/// Events kept in one recording.
pub const MAX_EVENTS: usize = 200_000;
/// Total recorded event-data bytes kept.
pub const MAX_RECORDING_BYTES: usize = 16 * 1024 * 1024;
/// Bytes accepted by [`parse_asciicast`].
pub const MAX_CAST_BYTES: usize = 32 * 1024 * 1024;
/// Characters kept in header title/command.
pub const MAX_HEADER_CHARS: usize = 256;
/// Most header fields accepted (proof 17: a flood of
/// distinct tiny fields was copied whole and
/// duplicate-scanned quadratically).
pub const MAX_HEADER_FIELDS: usize = 64;
/// Placeholder substituted for redacted input events.
pub const REDACTED_INPUT: &str = "[input redacted]";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputPolicy {
    /// Do not record input events at all (default).
    Omit,
    /// Record that input happened, never what it was.
    Redact,
    /// Record keystrokes verbatim. Host opt-in only: this
    /// captures passwords typed at prompts.
    Record,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Output,
    Input,
    Resize,
    Marker,
}

impl EventKind {
    pub fn code(self) -> char {
        match self {
            EventKind::Output => 'o',
            EventKind::Input => 'i',
            EventKind::Resize => 'r',
            EventKind::Marker => 'm',
        }
    }
    fn from_code(c: char) -> Option<EventKind> {
        Some(match c {
            'o' => EventKind::Output,
            'i' => EventKind::Input,
            'r' => EventKind::Resize,
            'm' => EventKind::Marker,
            _ => return None,
        })
    }
}

#[derive(Clone, PartialEq)]
pub struct CastEvent {
    /// Milliseconds since recording start.
    pub time_ms: u64,
    pub kind: EventKind,
    pub data: String,
}

#[derive(Clone, PartialEq)]
pub struct CastHeader {
    pub width: u32,
    pub height: u32,
    /// Unix seconds, when known.
    pub timestamp: Option<i64>,
    pub title: String,
    pub command: String,
    /// `(key, value)` pairs; hosts should keep this to TERM.
    pub env: Vec<(String, String)>,
}

/// Debug never carries recorded content (proof15):
/// derived Debug printed event data (keystrokes under
/// `InputPolicy::Record`), pending output, header
/// command, and env values into any log/audit dump.
/// Counts, kinds, and lengths only.
impl std::fmt::Debug for CastEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CastEvent")
            .field("time_ms", &self.time_ms)
            .field("kind", &self.kind)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl std::fmt::Debug for CastHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CastHeader")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("timestamp", &self.timestamp)
            .field("title_len", &self.title.len())
            .field("command_len", &self.command.len())
            .field("env_entries", &self.env.len().min(1024))
            .finish()
    }
}

impl CastHeader {
    pub fn new(width: u32, height: u32) -> CastHeader {
        CastHeader {
            width: width.clamp(1, 1000),
            height: height.clamp(1, 1000),
            timestamp: None,
            title: String::new(),
            command: String::new(),
            env: vec![("TERM".into(), "xterm-256color".into())],
        }
    }
}

fn sanitize_header(text: &str) -> String {
    // Examined bound: an all-stripped hostile field was
    // scanned whole (proof 18).
    text.chars()
        .take(8192)
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(MAX_HEADER_CHARS)
        .collect()
}

/// Normalise C1 OSC introducer/terminator spellings
/// (U+009D / U+009C) to their ESC forms so the VT scanner
/// classifies them: a clipboard payload in C1 spelling was
/// recorded verbatim (proof 20). Only inside an OSC is
/// U+009C a terminator; elsewhere it is plain text.
fn normalise_c1_osc(text: &str) -> String {
    if !text.contains(['\u{9d}', '\u{9c}']) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut in_osc = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{9d}' => {
                out.push_str("\u{1b}]");
                in_osc = true;
            }
            '\u{9c}' if in_osc => {
                out.push_str("\u{1b}\\");
                in_osc = false;
            }
            '\u{1b}' => {
                out.push(c);
                match chars.peek() {
                    Some(']') => {
                        out.push(chars.next().unwrap());
                        in_osc = true;
                    }
                    Some('\\') if in_osc => {
                        out.push(chars.next().unwrap());
                        in_osc = false;
                    }
                    _ => in_osc = false,
                }
            }
            '\u{07}' if in_osc => {
                out.push(c);
                in_osc = false;
            }
            _ => out.push(c),
        }
    }
    out
}

/// Scrub one window (bounded: the caller windows input at
/// 64 KiB, so scan limits and the sequence list are bounded
/// per window instead of scaling with the whole chunk,
/// proof 20). Returns (scrubbed, unterminated tail held
/// for the next window, still-dropping-clipboard flag).
/// A clipboard tail past the hold cap is dropped
/// incrementally: only the dropping state is carried, not
/// its payload.
fn scrub_partial(
    output: &str,
    final_chunk: bool,
    mut dropping: bool,
) -> (String, String, bool, bool) {
    const WINDOW: usize = 64 * 1024;
    const HOLD_CAP: usize = 8192;
    // proof21: an over-cap non-clipboard string tail was held
    // whole and re-copied/rescanned every window (quadratic).
    // Past the hold cap it streams: emitted window by window
    // for a final chunk (scrub_osc52 pass-through), discarded
    // window by window for the recorder (which latches
    // truncation on the overlong flag), scanning only for the
    // terminator/abort that ends the string.
    #[derive(Clone, Copy, PartialEq)]
    enum Stream {
        None,
        /// Inside an OSC (bel terminates) or DCS/APC/PM/SOS.
        String {
            bel: bool,
        },
        /// Inside a CSI parameter/intermediate run.
        Csi,
    }
    let mut stream = Stream::None;
    let mut overlong = false;
    let mut out = String::new();
    let mut pending = String::new();
    let mut offset = 0usize;
    while offset < output.len() || (offset == 0 && output.is_empty()) {
        let mut end = (offset + WINDOW).min(output.len());
        while end > offset && !output.is_char_boundary(end) {
            end -= 1;
        }
        if end == offset {
            end = output.len();
        }
        let is_final_window = end == output.len();
        let mut rest = &output[offset..end];
        offset = end;
        if dropping || stream != Stream::None {
            // Inside a dropped clipboard string, or streaming
            // an over-cap string/CSI: scan only for its end.
            let bytes = rest.as_bytes();
            let mut resume = None;
            let mut emit_upto = 0usize;
            let mut i = 0usize;
            while i < bytes.len() {
                let done = match stream {
                    Stream::Csi => match bytes[i] {
                        0x40..=0x7E => Some((i + 1, i + 1)),
                        0x1B | 0x18 | 0x1A => Some((i, i)),
                        0x00..=0x1F => Some((i, i)),
                        _ => None,
                    },
                    _ => match bytes[i] {
                        0x07 if dropping || stream == Stream::String { bel: true } => {
                            Some((i + 1, i + 1))
                        }
                        0x1B => {
                            if bytes.get(i + 1) == Some(&b'\\') {
                                Some((i + 2, i + 2))
                            } else if i + 1 == bytes.len() && !is_final_window {
                                // Split terminator/abort: hold
                                // the ESC for the next window.
                                Some((i, i))
                            } else {
                                Some((i, i))
                            }
                        }
                        0x18 | 0x1A => Some((i, i)),
                        0xC2 if bytes.get(i + 1) == Some(&0x9C) => Some((i + 2, i + 2)),
                        _ => None,
                    },
                };
                match done {
                    Some((emit, at)) => {
                        emit_upto = emit;
                        resume = Some(at);
                        break;
                    }
                    None => i += 1,
                }
            }
            match resume {
                Some(at) => {
                    if !dropping && final_chunk {
                        out.push_str(&rest[..emit_upto]);
                    }
                    let held_esc = at < rest.len()
                        && rest.as_bytes()[at] == 0x1B
                        && emit_upto == at
                        && at + 1 == rest.len()
                        && !is_final_window;
                    dropping = false;
                    stream = Stream::None;
                    if held_esc {
                        pending = "\u{1b}".to_string();
                        if is_final_window {
                            break;
                        }
                        continue;
                    }
                    rest = &rest[at..];
                }
                None => {
                    if !dropping && final_chunk {
                        out.push_str(rest);
                    }
                    if is_final_window {
                        break;
                    }
                    continue;
                }
            }
        }
        let combined = normalise_c1_osc(&format!("{pending}{rest}"));
        pending = String::new();
        let bytes = combined.as_bytes();
        let report = crate::vt::scan_with_limits(
            bytes,
            crate::vt::ScanLimits {
                max_input_bytes: bytes.len(),
                max_string_bytes: bytes.len(),
                max_csi_param_bytes: bytes.len(),
                max_sequences: bytes.len().saturating_add(1),
            },
        );
        for (index, sequence) in report.sequences.iter().enumerate() {
            let is_last = index + 1 == report.sequences.len();
            if is_last && sequence.truncated && sequence.end == bytes.len() {
                let tail = &combined[sequence.start..];
                if sequence.kind == crate::vt::SequenceKind::Clipboard {
                    if tail.len() > HOLD_CAP && !(is_final_window && final_chunk) {
                        dropping = true;
                    } else if !(is_final_window && final_chunk) {
                        pending = tail.to_string();
                    }
                    // Final chunk: unterminated clipboard is
                    // dropped from its start.
                } else if is_final_window && final_chunk {
                    out.push_str(tail);
                } else if tail.len() > HOLD_CAP && !is_final_window {
                    // Over-cap string/CSI tail: stream it
                    // (proof21) instead of holding it whole.
                    let intro = tail.as_bytes().get(1).copied();
                    stream = match intro {
                        Some(b']') => Stream::String { bel: true },
                        Some(b'P' | b'X' | b'^' | b'_') => Stream::String { bel: false },
                        Some(b'[') => Stream::Csi,
                        _ => Stream::None,
                    };
                    if stream == Stream::None {
                        pending = tail.to_string();
                    } else if final_chunk {
                        out.push_str(tail);
                    } else {
                        overlong = true;
                    }
                } else {
                    pending = tail.to_string();
                }
                continue;
            }
            if sequence.kind == crate::vt::SequenceKind::Clipboard {
                continue;
            }
            out.push_str(&String::from_utf8_lossy(sequence.bytes(bytes)));
        }
        if is_final_window {
            break;
        }
    }
    (out, pending, dropping, overlong)
}

/// Remove OSC 52 sequences (clipboard set/query) from output
/// being recorded. Handles both ST (`ESC \\`) and BEL
/// terminators; an unterminated OSC 52 at end of chunk is
/// dropped from its start. Other OSC sequences pass through.
///
/// Implemented on the `crate::vt` scanner rather than a byte
/// pattern, so variants a pattern misses — `OSC 52` with no
/// `;Pc;Pd` body, an OSC 52 aborted by a following sequence —
/// are still recognised as clipboard access and dropped.
/// The scan is windowed (64 KiB) with split sequences held
/// across windows, so a hostile chunk cannot force a
/// sequence list proportional to its whole length, and an
/// over-cap clipboard payload is dropped incrementally
/// rather than buffered (proof 20).
pub fn scrub_osc52(output: &str) -> String {
    scrub_partial(output, true, false).0
}

/// A bounded in-memory recorder. Times are caller-supplied
/// monotonic milliseconds; the recorder stores offsets from
/// its start time and clamps non-monotonic stamps to the last
/// event's time so the cast stays ordered.
#[derive(Clone)]
pub struct Recorder {
    header: CastHeader,
    input_policy: InputPolicy,
    started_ms: u64,
    events: Vec<CastEvent>,
    /// Unterminated escape/string tail held across output
    /// chunks so a split OSC 52 cannot leak its payload tail
    /// as plain text in the next chunk (proof round 11).
    pending_output: String,
    /// Inside an over-cap clipboard string whose payload is
    /// being dropped incrementally (proof 20).
    pending_clipboard_drop: bool,
    data_bytes: usize,
    last_time_ms: u64,
    pub truncated: bool,
    pub dropped_events: usize,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder")
            .field("header", &self.header)
            .field("input_policy", &self.input_policy)
            .field("events", &self.events.len())
            .field("pending_output_len", &self.pending_output.len())
            .field("data_bytes", &self.data_bytes)
            .field("truncated", &self.truncated)
            .field("dropped_events", &self.dropped_events)
            .finish()
    }
}

impl Recorder {
    pub fn new(mut header: CastHeader, input_policy: InputPolicy, started_ms: u64) -> Recorder {
        // A forged header must still export a cast our own
        // parser accepts: geometry in range, timestamp sane,
        // title/command sanitised, env deduplicated/capped
        // (export previously emitted width 0 and duplicate
        // env keys, which parse_asciicast then rejected).
        header.width = header.width.clamp(1, 1000);
        header.height = header.height.clamp(1, 1000);
        header.timestamp = header
            .timestamp
            .filter(|ts| (0..=253_402_300_799).contains(ts));
        header.title = sanitize_header(&header.title);
        header.command = sanitize_header(&header.command);
        let mut env: Vec<(String, String)> = Vec::new();
        // Examine a bounded prefix: a forged env vec was
        // drained and scanned whole (proof 18).
        header.env.truncate(64);
        for (key, value) in header.env.drain(..) {
            let key = sanitize_header(&key);
            if key.is_empty()
                || key.chars().any(|c| c.is_whitespace() || c == '=')
                || env.iter().any(|(k, _)| *k == key)
            {
                continue;
            }
            if env.len() >= 16 {
                break;
            }
            env.push((key, sanitize_header(&value)));
        }
        header.env = env;
        Recorder {
            header,
            input_policy,
            started_ms,
            events: Vec::new(),
            pending_output: String::new(),
            pending_clipboard_drop: false,
            data_bytes: 0,
            last_time_ms: 0,
            truncated: false,
            dropped_events: 0,
        }
    }

    pub fn events(&self) -> &[CastEvent] {
        &self.events
    }
    pub fn header(&self) -> &CastHeader {
        &self.header
    }

    fn push(&mut self, now_ms: u64, kind: EventKind, data: String) -> bool {
        if self.truncated {
            // Recording stopped at the cap; resuming would
            // silently drop the middle of the cast.
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }
        let offset = now_ms
            .saturating_sub(self.started_ms)
            .max(self.last_time_ms);
        // The parser refuses event times past seven days;
        // recording one exports an unparseable cast
        // (proof25). Latch truncation like the byte cap.
        if offset > 7 * 24 * 60 * 60 * 1000
            || self.events.len() >= MAX_EVENTS
            || self.data_bytes.saturating_add(json_escaped_len(&data)) > MAX_RECORDING_BYTES
        {
            self.truncated = true;
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }
        self.last_time_ms = offset;
        self.data_bytes += json_escaped_len(&data);
        self.events.push(CastEvent {
            time_ms: offset,
            kind,
            data,
        });
        true
    }

    /// Record program output. OSC 52 is scrubbed; empty output
    /// is not an event.
    pub fn record_output(&mut self, now_ms: u64, output: &str) -> bool {
        if output.is_empty() && self.pending_output.is_empty() && !self.pending_clipboard_drop {
            return false;
        }
        if self.truncated {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }
        // Scrub first (windowed, proof 20), cap on what
        // would actually be recorded: a huge chunk that
        // scrubs to nothing previously latched truncation on
        // its raw length and poisoned the rest of the cast.
        // A split sequence is reassembled via the held tail
        // so its payload cannot leak as text (proof 11).
        let mut combined = std::mem::take(&mut self.pending_output);
        combined.push_str(output);
        let (scrubbed, tail, dropping, overlong) =
            scrub_partial(&combined, false, self.pending_clipboard_drop);
        self.pending_clipboard_drop = dropping;
        if overlong || tail.len() > 8192 {
            // A non-clipboard string that never terminates
            // cannot be held forever; stop recording rather
            // than leak or grow — but keep the complete
            // ready prefix already scrubbed (proof 20; it
            // was discarded with the tail).
            self.truncated = true;
            self.dropped_events = self.dropped_events.saturating_add(1);
            self.pending_output = String::new();
            if scrubbed.is_empty() {
                return false;
            }
            // push() refuses once truncated, so record the
            // ready prefix directly under the byte cap.
            let offset = now_ms
                .saturating_sub(self.started_ms)
                .max(self.last_time_ms);
            if offset > 7 * 24 * 60 * 60 * 1000
                || self.data_bytes.saturating_add(json_escaped_len(&scrubbed)) > MAX_RECORDING_BYTES
                || self.events.len() >= MAX_EVENTS
            {
                return false;
            }
            self.last_time_ms = offset;
            self.data_bytes += json_escaped_len(&scrubbed);
            self.events.push(CastEvent {
                time_ms: offset,
                kind: EventKind::Output,
                data: scrubbed,
            });
            return true;
        }
        self.pending_output = tail;
        if scrubbed.is_empty() {
            return false;
        }
        self.push(now_ms, EventKind::Output, scrubbed)
    }

    /// Record user input per the input policy.
    pub fn record_input(&mut self, now_ms: u64, input: &str) -> bool {
        if input.is_empty() {
            return false;
        }
        match self.input_policy {
            InputPolicy::Omit => false,
            InputPolicy::Redact => self.push(now_ms, EventKind::Input, REDACTED_INPUT.into()),
            InputPolicy::Record => {
                if self.truncated
                    || self.data_bytes.saturating_add(json_escaped_len(input)) > MAX_RECORDING_BYTES
                {
                    // Refuse before cloning the whole input.
                    self.truncated = true;
                    self.dropped_events = self.dropped_events.saturating_add(1);
                    false
                } else {
                    self.push(now_ms, EventKind::Input, input.to_string())
                }
            }
        }
    }

    /// Record a resize as asciicast `r` data (`"colsxrows"`).
    pub fn record_resize(&mut self, now_ms: u64, cols: u32, rows: u32) -> bool {
        // Refuse out-of-domain geometry instead of clamping
        // it into a different size (proof 18).
        if !(1..=1000).contains(&cols) || !(1..=1000).contains(&rows) {
            return false;
        }
        self.push(now_ms, EventKind::Resize, format!("{cols}x{rows}"))
    }

    /// Record a named marker (asciicast `m`), e.g. a command
    /// boundary from shell integration.
    pub fn record_marker(&mut self, now_ms: u64, label: &str) -> bool {
        let label = sanitize_header(label);
        if label.is_empty() {
            return false;
        }
        self.push(now_ms, EventKind::Marker, label)
    }

    /// Serialize as asciicast v2 (JSON lines). Truncation,
    /// dropped events and a held unterminated tail are
    /// signalled in the header instead of vanishing from
    /// the export (proof 18).
    pub fn export_asciicast(&self) -> String {
        let mut out = String::new();
        let mut header = header_json(&self.header);
        // proof21: mid-clipboard-string dropping state was
        // invisible here and in summary(): both claimed a
        // complete cast while output was being discarded.
        if self.truncated
            || self.dropped_events > 0
            || !self.pending_output.is_empty()
            || self.pending_clipboard_drop
        {
            header.pop(); // closing brace
            header.push_str(&format!(
                ",\"crabby_truncated\":{},\"crabby_dropped_events\":{},\"crabby_pending_bytes\":{},\"crabby_pending_clipboard_drop\":{}}}",
                self.truncated || self.pending_clipboard_drop,
                self.dropped_events,
                self.pending_output.len(),
                self.pending_clipboard_drop
            ));
        }
        out.push_str(&header);
        out.push('\n');
        for event in &self.events {
            out.push_str(&event_json(event));
            out.push('\n');
        }
        out
    }

    pub fn summary(&self) -> CastSummary {
        let mut summary = summarize(&self.events);
        summary.truncated = self.truncated || self.pending_clipboard_drop;
        summary.dropped_events = self.dropped_events;
        summary.pending_bytes = self.pending_output.len();
        summary
    }
}

/// Length of `text` after JSON escaping: control bytes
/// expand to `\u00XX` (6x), so the recording cap must be
/// charged on the escaped size or the export exceeds
/// MAX_CAST_BYTES and our own parser refuses it (proof25).
fn json_escaped_len(text: &str) -> usize {
    text.chars()
        .map(|c| match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{08}' | '\u{0c}' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum()
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn header_json(header: &CastHeader) -> String {
    let mut out = format!(
        "{{\"version\":2,\"width\":{},\"height\":{}",
        header.width, header.height
    );
    if let Some(ts) = header.timestamp {
        out.push_str(&format!(",\"timestamp\":{ts}"));
    }
    let title = sanitize_header(&header.title);
    if !title.is_empty() {
        out.push_str(&format!(",\"title\":\"{}\"", json_escape(&title)));
    }
    let command = sanitize_header(&header.command);
    if !command.is_empty() {
        out.push_str(&format!(",\"command\":\"{}\"", json_escape(&command)));
    }
    if !header.env.is_empty() {
        out.push_str(",\"env\":{");
        for (i, (k, v)) in header.env.iter().take(16).enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\"{}\":\"{}\"",
                json_escape(&sanitize_header(k)),
                json_escape(&sanitize_header(v))
            ));
        }
        out.push('}');
    }
    out.push('}');
    out
}

fn event_json(event: &CastEvent) -> String {
    // Seconds with millisecond precision, asciicast style.
    format!(
        "[{}.{:03},\"{}\",\"{}\"]",
        event.time_ms / 1000,
        event.time_ms % 1000,
        event.kind.code(),
        json_escape(&event.data)
    )
}

/// Aggregate facts about a cast, for a replay UI / review.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CastSummary {
    pub duration_ms: u64,
    pub output_events: usize,
    pub input_events: usize,
    pub resize_events: usize,
    pub markers: usize,
    pub output_bytes: usize,
    /// Longest gap between consecutive events (idle time).
    pub longest_idle_ms: u64,
    /// Recording stopped at a cap; `summarize` also sets
    /// this when the slice itself exceeds MAX_EVENTS.
    pub truncated: bool,
    pub dropped_events: usize,
    /// Unterminated output tail held, not yet recorded.
    pub pending_bytes: usize,
}

pub fn summarize(events: &[CastEvent]) -> CastSummary {
    let mut s = CastSummary {
        truncated: events.len() > MAX_EVENTS,
        dropped_events: events.len().saturating_sub(MAX_EVENTS),
        ..Default::default()
    };
    let mut prev: Option<u64> = None;
    for e in events.iter().take(MAX_EVENTS) {
        s.duration_ms = s.duration_ms.max(e.time_ms);
        if let Some(p) = prev {
            s.longest_idle_ms = s.longest_idle_ms.max(e.time_ms.saturating_sub(p));
        }
        prev = Some(e.time_ms);
        match e.kind {
            EventKind::Output => {
                s.output_events += 1;
                s.output_bytes = s.output_bytes.saturating_add(e.data.len());
            }
            EventKind::Input => s.input_events += 1,
            EventKind::Resize => s.resize_events += 1,
            EventKind::Marker => s.markers += 1,
        }
    }
    s
}

/// Produce a replay timeline with idle gaps compressed to at
/// most `max_idle_ms` (asciinema's `--idle-time-limit`).
/// Event order and data are unchanged; times only move earlier.
pub fn compress_idle(events: &[CastEvent], max_idle_ms: u64) -> Vec<CastEvent> {
    // Bounded: a forged event slice was cloned whole.
    let events = &events[..events.len().min(MAX_EVENTS)];
    let mut out = Vec::with_capacity(events.len());
    let mut shift: u64 = 0;
    let mut prev_original: Option<u64> = None;
    let mut prev_out: u64 = 0;
    for e in events {
        if let Some(prev) = prev_original {
            let gap = e.time_ms.saturating_sub(prev);
            if gap > max_idle_ms {
                shift = shift.saturating_add(gap - max_idle_ms);
            }
        }
        prev_original = Some(e.time_ms);
        // Non-monotonic input must not produce a timeline
        // that runs backwards (proof 18).
        let time_ms = e.time_ms.saturating_sub(shift).max(prev_out);
        prev_out = time_ms;
        out.push(CastEvent {
            time_ms,
            kind: e.kind,
            data: e.data.clone(),
        });
    }
    out
}

/// A parsed asciicast.
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedCast {
    pub header: CastHeader,
    pub events: Vec<CastEvent>,
    /// Event lines with unknown codes, skipped.
    pub skipped_events: usize,
    /// The export declared itself truncated
    /// (`crabby_truncated`): reimporting it previously kept
    /// no trace, a round-trip false-ready (proof21).
    pub truncated: bool,
    /// Declared dropped-event count (`crabby_dropped_events`).
    pub dropped_events: usize,
    /// Declared held-tail bytes (`crabby_pending_bytes`).
    pub pending_bytes: usize,
    /// Declared mid-clipboard-string dropping state.
    pub pending_clipboard_drop: bool,
}

/// Parse asciicast v2 text. Hostile-input discipline: total
/// size and event count capped, header must claim version 2
/// with sane geometry, event times must be finite and are
/// clamped to non-decreasing, string escapes (including
/// `\uXXXX` surrogate pairs) are decoded, and any malformed
/// line is an error rather than a silent partial cast.
pub fn parse_asciicast(text: &str) -> Result<ParsedCast, String> {
    if text.len() > MAX_CAST_BYTES {
        return Err("cast exceeds size cap".into());
    }
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines.next().ok_or("empty cast")?;
    let (header, declared) = parse_header(header_line)?;
    let mut events = Vec::new();
    let mut skipped = 0usize;
    let mut last_ms = 0u64;
    for line in lines {
        if events.len() >= MAX_EVENTS {
            return Err("cast exceeds event cap".into());
        }
        let (time_ms, code, data) = parse_event_line(line)?;
        match EventKind::from_code(code) {
            Some(kind) => {
                let time_ms = time_ms.max(last_ms);
                last_ms = time_ms;
                events.push(CastEvent {
                    time_ms,
                    kind,
                    data,
                });
            }
            None => skipped += 1,
        }
    }
    Ok(ParsedCast {
        header,
        events,
        skipped_events: skipped,
        truncated: declared.0,
        dropped_events: declared.1,
        pending_bytes: declared.2,
        pending_clipboard_drop: declared.3,
    })
}

/// Split a flat JSON object line into (key, raw-value)
/// pairs, honouring string escapes so a key spelled inside
/// a string *value* is never mistaken for a real field
/// (proof round 6: substring search let a title spoof
/// `version`/`width`). Nested objects/arrays are returned
/// as raw slices for the caller to ignore.
fn header_fields(line: &str) -> Option<Vec<(String, String)>> {
    let bytes = line.as_bytes();
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let mut fields = Vec::new();
    let mut i = 1usize;
    let skip_ws = |mut i: usize| {
        while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
            i += 1;
        }
        i
    };
    i = skip_ws(i);
    if bytes.get(i) == Some(&b'}') {
        return Some(fields);
    }
    loop {
        if fields.len() >= MAX_HEADER_FIELDS {
            return None;
        }
        i = skip_ws(i);
        let (key, used) = parse_json_string(&line[i..])?;
        if key.len() > MAX_HEADER_CHARS {
            return None;
        }
        i += used;
        i = skip_ws(i);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i = skip_ws(i + 1);
        // Raw value: string, or a balanced {...}/[...] run,
        // or a bare literal up to ',' / '}'.
        let start = i;
        match bytes.get(i) {
            Some(b'"') => {
                let (_, used) = parse_json_string(&line[i..])?;
                i += used;
            }
            Some(b'{') | Some(b'[') => {
                let mut depth = 0usize;
                let mut in_str = false;
                let mut escaped = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if in_str {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth = depth.checked_sub(1)?;
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    i += 1;
                }
                if depth != 0 {
                    return None;
                }
            }
            Some(_) => {
                while i < bytes.len() && !matches!(bytes[i], b',' | b'}') {
                    i += 1;
                }
            }
            None => return None,
        }
        fields.push((key, line[start..i].trim().to_string()));
        i = skip_ws(i);
        match bytes.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => {
                if skip_ws(i + 1) == bytes.len() {
                    return Some(fields);
                }
                return None;
            }
            _ => return None,
        }
    }
}

fn parse_header(line: &str) -> Result<(CastHeader, (bool, usize, usize, bool)), String> {
    let line = line.trim();
    let fields = header_fields(line).ok_or("header is not a JSON object")?;
    // Duplicate keys are ambiguous evidence (which copy did
    // the recorder mean?), not last-wins.
    {
        let mut seen = std::collections::HashSet::new();
        for (key, _) in &fields {
            if !seen.insert(key.as_str()) {
                // Length only: the key is hostile text and
                // was echoed whole into the error (proof 17).
                return Err(format!("duplicate header key ({} bytes)", key.len()));
            }
        }
    }
    let get = |key: &str| {
        fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    // Header numbers are JSON integers in canonical spelling:
    // `8e1`, `2.0`, `+2` and `080` are not width/version
    // values any recorder emits, and f64 parsing saturated a
    // `1e30` timestamp to i64::MAX instead of refusing it.
    let integer = |key: &str| -> Option<i64> {
        let raw = get(key)?;
        let digits = raw.strip_prefix('-').unwrap_or(raw);
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
        {
            return None;
        }
        raw.parse().ok()
    };
    let version = integer("version").ok_or("header missing/invalid version")?;
    if version != 2 {
        return Err(format!("unsupported asciicast version {version}"));
    }
    let width = integer("width").ok_or("header missing/invalid width")?;
    let height = integer("height").ok_or("header missing/invalid height")?;
    if !(1..=1000).contains(&width) || !(1..=1000).contains(&height) {
        return Err("header geometry out of range".into());
    }
    let mut header = CastHeader::new(width as u32, height as u32);
    header.timestamp = match get("timestamp") {
        None => None,
        Some(_) => {
            let ts = integer("timestamp").ok_or("header timestamp is not an integer")?;
            if !(0..=253_402_300_799).contains(&ts) {
                return Err("header timestamp out of range".into());
            }
            Some(ts)
        }
    };
    // Wrong-typed title/command refuse, not default to "".
    let text_field = |key: &str| -> Result<String, String> {
        match get(key) {
            None => Ok(String::new()),
            Some(raw) => {
                let (value, used) =
                    parse_json_string(raw).ok_or(format!("header {key} is not a string"))?;
                if used != raw.len() {
                    return Err(format!("header {key} has trailing content"));
                }
                Ok(sanitize_header(&value))
            }
        }
    };
    header.title = text_field("title")?;
    header.command = text_field("command")?;
    // Declared truncation metadata (proof21): wrong-typed
    // values refuse rather than defaulting to "complete".
    let declared_bool = |key: &str| -> Result<bool, String> {
        match get(key) {
            None => Ok(false),
            Some("true") => Ok(true),
            Some("false") => Ok(false),
            Some(_) => Err(format!("header {key} is not a boolean")),
        }
    };
    let declared_count = |key: &str, cap: i64| -> Result<usize, String> {
        match get(key) {
            None => Ok(0),
            Some(_) => {
                let value = integer(key).ok_or(format!("header {key} is not an integer"))?;
                if !(0..=cap).contains(&value) {
                    return Err(format!("header {key} out of range"));
                }
                Ok(value as usize)
            }
        }
    };
    let declared = (
        declared_bool("crabby_truncated")?,
        declared_count("crabby_dropped_events", MAX_EVENTS as i64)?,
        declared_count("crabby_pending_bytes", MAX_RECORDING_BYTES as i64)?,
        declared_bool("crabby_pending_clipboard_drop")?,
    );
    // Env is intentionally not imported: replay does not need
    // the recorder's environment, and echoing it back into a
    // UI invites leaking whatever the file contains.
    header.env.clear();
    Ok((header, declared))
}

/// Parse a JSON string at the start of `input`; returns the
/// decoded string and bytes consumed (including quotes).
fn parse_json_string(input: &str) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                i += 2;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let cp = parse_hex4(bytes.get(i..i + 4)?)?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&cp) {
                            // High surrogate: expect \uDC00–\uDFFF.
                            if bytes.get(i) == Some(&b'\\') && bytes.get(i + 1) == Some(&b'u') {
                                let lo = parse_hex4(bytes.get(i + 2..i + 6)?)?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    i += 6;
                                    let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(char::from_u32(c)?);
                                    continue;
                                }
                            }
                            return None; // lone surrogate
                        }
                        out.push(char::from_u32(cp)?);
                    }
                    _ => return None,
                }
            }
            b if b < 0x20 => return None, // raw control in string
            _ => {
                let ch = input[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        if out.len() > MAX_RECORDING_BYTES {
            return None;
        }
    }
    None // unterminated
}

fn parse_hex4(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 4 {
        return None;
    }
    let mut value = 0u32;
    for &b in bytes {
        value = value * 16 + (b as char).to_digit(16)?;
    }
    Some(value)
}

/// Strict JSON number grammar (no `+1`, `01`, `1.`, `.5`).
fn is_json_number(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
                i += 1;
            }
        }
        _ => return false,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
        while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
        while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            i += 1;
        }
    }
    i == bytes.len()
}

/// Parse `[time, "code", "data"]`.
fn parse_event_line(line: &str) -> Result<(u64, char, String), String> {
    let line = line.trim();
    let rest = line
        .strip_prefix('[')
        .ok_or("event line is not an array")?
        .trim_start();
    let comma = rest.find(',').ok_or("event missing time")?;
    let raw_secs = rest[..comma].trim();
    if !is_json_number(raw_secs) {
        return Err("event time is not a JSON number".into());
    }
    let secs: f64 = raw_secs.parse().map_err(|_| "event time is not a number")?;
    if !secs.is_finite() || secs < 0.0 || secs > 86_400.0 * 7.0 {
        return Err("event time out of range".into());
    }
    let time_ms = (secs * 1000.0).round() as u64;
    let rest = rest[comma + 1..].trim_start();
    let (code, used) = parse_json_string(rest).ok_or("event code is not a string")?;
    let mut code_chars = code.chars();
    let code = match (code_chars.next(), code_chars.next()) {
        (Some(c), None) => c,
        _ => return Err("event code must be one character".into()),
    };
    let rest = rest[used..]
        .trim_start()
        .strip_prefix(',')
        .ok_or("event missing data")?
        .trim_start();
    let (data, used) = parse_json_string(rest).ok_or("event data is not a string")?;
    let tail = rest[used..].trim();
    if tail != "]" {
        return Err("event line has trailing content".into());
    }
    Ok((time_ms, code, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorder(policy: InputPolicy) -> Recorder {
        let mut header = CastHeader::new(80, 24);
        header.title = "demo".into();
        header.timestamp = Some(1_700_000_000);
        Recorder::new(header, policy, 10_000)
    }

    #[test]
    fn export_parse_roundtrip() {
        let mut rec = recorder(InputPolicy::Redact);
        rec.record_output(10_000, "$ ls\r\n");
        rec.record_input(10_500, "secret-password");
        rec.record_output(11_250, "file.txt\r\n\u{1b}[31mred\u{1b}[0m 🦀\n");
        rec.record_resize(12_000, 120, 40);
        rec.record_marker(12_100, "command: ls");
        let cast = rec.export_asciicast();
        assert!(cast.starts_with("{\"version\":2,\"width\":80,\"height\":24"));
        assert!(!cast.contains("secret-password"));
        let parsed = parse_asciicast(&cast).unwrap();
        assert_eq!(parsed.header.title, "demo");
        assert_eq!(parsed.header.timestamp, Some(1_700_000_000));
        assert_eq!(parsed.events.len(), 5);
        assert_eq!(parsed.events[0].time_ms, 0);
        assert_eq!(parsed.events[2].time_ms, 1250);
        assert_eq!(
            parsed.events[2].data,
            "file.txt\r\n\u{1b}[31mred\u{1b}[0m 🦀\n"
        );
        assert_eq!(parsed.events[3].data, "120x40");
        assert_eq!(parsed.skipped_events, 0);
    }

    #[test]
    fn input_policies() {
        let mut omit = recorder(InputPolicy::Omit);
        assert!(!omit.record_input(10_000, "ls\n"));
        assert!(omit.events().is_empty());
        let mut redact = recorder(InputPolicy::Redact);
        assert!(redact.record_input(10_000, "hunter2"));
        assert_eq!(redact.events()[0].data, REDACTED_INPUT);
        let mut record = recorder(InputPolicy::Record);
        assert!(record.record_input(10_000, "ls\n"));
        assert_eq!(record.events()[0].data, "ls\n");
    }

    #[test]
    fn osc52_scrubbed_from_output() {
        assert_eq!(
            scrub_osc52("before\u{1b}]52;c;aGVsbG8=\u{1b}\\after"),
            "beforeafter"
        );
        assert_eq!(scrub_osc52("a\u{1b}]52;p;?\u{07}b"), "ab");
        // Unterminated tail dropped, other OSC kept.
        assert_eq!(scrub_osc52("keep\u{1b}]52;c;partial"), "keep");
        assert_eq!(
            scrub_osc52("\u{1b}]8;;https://example.com\u{1b}\\link"),
            "\u{1b}]8;;https://example.com\u{1b}\\link"
        );
        assert_eq!(scrub_osc52("héllo 🦀"), "héllo 🦀");
        // Variants a byte-pattern scrubber missed: no ;Pc;Pd body,
        // and an OSC 52 aborted by a following sequence.
        assert_eq!(scrub_osc52("a\u{1b}]52\u{07}b"), "ab");
        assert_eq!(
            scrub_osc52("a\u{1b}]52;c;partial\u{1b}[31mred"),
            "a\u{1b}[31mred"
        );
        let mut rec = recorder(InputPolicy::Omit);
        assert!(!rec.record_output(10_000, "\u{1b}]52;c;aGk=\u{07}"));
        assert!(rec.events().is_empty());
    }

    #[test]
    fn caps_and_monotonic_time() {
        let mut rec = recorder(InputPolicy::Omit);
        rec.record_output(11_000, "a");
        rec.record_output(10_500, "b"); // clock skew clamps
        assert_eq!(rec.events()[1].time_ms, 1000);
        let big = "x".repeat(MAX_RECORDING_BYTES + 1);
        assert!(!rec.record_output(12_000, &big));
        assert!(rec.truncated);
        assert_eq!(rec.dropped_events, 1);
    }

    #[test]
    fn summary_and_idle_compression() {
        let events = vec![
            CastEvent {
                time_ms: 0,
                kind: EventKind::Output,
                data: "ab".into(),
            },
            CastEvent {
                time_ms: 100,
                kind: EventKind::Input,
                data: "x".into(),
            },
            CastEvent {
                time_ms: 10_100,
                kind: EventKind::Output,
                data: "cd".into(),
            },
            CastEvent {
                time_ms: 10_200,
                kind: EventKind::Marker,
                data: "m".into(),
            },
        ];
        let s = summarize(&events);
        assert_eq!(s.duration_ms, 10_200);
        assert_eq!(s.output_bytes, 4);
        assert_eq!(s.longest_idle_ms, 10_000);
        let compressed = compress_idle(&events, 500);
        let times: Vec<u64> = compressed.iter().map(|e| e.time_ms).collect();
        assert_eq!(times, vec![0, 100, 600, 700]);
        // No-op when gaps already fit.
        assert_eq!(compress_idle(&events, 60_000), events);
    }

    #[test]
    fn parse_rejects_hostile_casts() {
        assert!(parse_asciicast("").is_err());
        assert!(parse_asciicast("{\"version\":1,\"width\":80,\"height\":24}").is_err());
        assert!(parse_asciicast("{\"version\":2,\"width\":0,\"height\":24}").is_err());
        assert!(parse_asciicast("{\"version\":2,\"width\":80}").is_err());
        let head = "{\"version\":2,\"width\":80,\"height\":24}\n";
        assert!(parse_asciicast(&format!("{head}[\"x\",\"o\",\"hi\"]")).is_err());
        assert!(parse_asciicast(&format!("{head}[-1,\"o\",\"hi\"]")).is_err());
        assert!(parse_asciicast(&format!("{head}[0,\"oo\",\"hi\"]")).is_err());
        assert!(parse_asciicast(&format!("{head}[0,\"o\",\"unterminated]")).is_err());
        assert!(parse_asciicast(&format!("{head}[0,\"o\",\"hi\"] extra")).is_err());
        assert!(parse_asciicast(&format!("{head}[0,\"o\",\"bad\\q\"]")).is_err());
        assert!(parse_asciicast(&format!("{head}[0,\"o\",\"lone\\ud800\"]")).is_err());
        // Unknown codes are skipped and counted, not fatal.
        let parsed =
            parse_asciicast(&format!("{head}[0,\"x\",\"future\"]\n[1.5,\"o\",\"hi\"]")).unwrap();
        assert_eq!(parsed.skipped_events, 1);
        assert_eq!(parsed.events[0].time_ms, 1500);
        // Out-of-order times clamp to non-decreasing.
        let parsed = parse_asciicast(&format!("{head}[2,\"o\",\"a\"]\n[1,\"o\",\"b\"]")).unwrap();
        assert_eq!(parsed.events[1].time_ms, 2000);
    }

    #[test]
    fn parse_decodes_escapes_and_surrogates() {
        let head = "{\"version\":2,\"width\":80,\"height\":24,\"title\":\"a\\u00e9\"}\n";
        let parsed = parse_asciicast(&format!(
            "{head}[0.25,\"o\",\"\\u001b[31m\\ud83e\\udd80\\n\"]"
        ))
        .unwrap();
        assert_eq!(parsed.header.title, "aé");
        assert_eq!(parsed.events[0].data, "\u{1b}[31m🦀\n");
        assert_eq!(parsed.events[0].time_ms, 250);
    }
}
