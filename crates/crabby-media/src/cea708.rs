//! CEA-708 (DTVCC) closed-caption decoding, pure Rust.
//!
//! Carriage decoded here, bottom up: `cc_data` triplets
//! (marker bits, `cc_valid`, `cc_type`, two data bytes, as in
//! ATSC A/53 user data and in the `ccdata` section of a
//! SMPTE 334-2 Caption Distribution Packet) are reassembled
//! into DTVCC packets (`cc_type` 3 starts a packet, 2
//! continues it), each packet is split into service blocks
//! (services 1-6 in the block header, 7-63 via the extended
//! service number), and each service's byte stream is run
//! through the caption command interpreter: `DF0`-`DF7`
//! DefineWindow, `CW0`-`CW7` SetCurrentWindow,
//! `CLW`/`DSW`/`HDW`/`TGW`/`DLW` window bitmaps, `SWA`
//! SetWindowAttributes, `SPA`/`SPC`/`SPL` pen attributes,
//! colour and location, `DLY`/`DLC`/`RST`, the C0 codes
//! (NUL/ETX/BS/FF/CR/HCR, EXT1, P16) and the G0 (ASCII with
//! the music note at `0x7F`), G1 (Latin-1), G2 and G3
//! character sets. Commands split across service blocks or
//! packets are buffered per service and resumed, as the
//! stream model requires. The MP4 `c708` sample walk that
//! feeds this decoder lives in [`crate::mp4`].
//!
//! Cues are plain text, like CEA-608 in [`crate::cea608`]:
//! window/pen colours, fonts, edges, opacity, justification
//! and anchor geometry are parsed and stored but not
//! rendered, and rows are trimmed and joined with `\n` in
//! anchor order. A cue runs from when its text first became
//! visible to when it was hidden, cleared, deleted or
//! replaced; text appended to a visible window (paint-on,
//! roll-up) extends the open cue instead of fragmenting it,
//! and a scroll that drops the top line closes the cue the
//! viewer saw and opens the scrolled one. A caption still
//! visible at stream end is emitted with an unknown end.
//! All services are decoded; [`Cea708Decoder::finish`]
//! returns service 1 when it produced cues, else the
//! lowest-numbered service that did, and names the rest so
//! the caller can warn instead of silently merging
//! languages into one cue sheet.
//!
//! Honest limits: CEA-608 compatibility triplets
//! (`cc_type` 0/1) are counted and skipped, never merged
//! (a `c608` track decodes those); P16 two-byte characters,
//! undefined G2/G3 code points, C2/C3 extension commands
//! (including the variable-length `EXT1 0x90`-`0x9F` form)
//! and reserved C0/C1 codes are skipped by their defined
//! lengths and counted, not rendered; `DLY` buffers the
//! service stream until the delay expires (a `DLC`/`RST` at
//! the head of the buffered stream cancels it, but they are
//! not scanned for inside buffered text); print/scroll
//! directions other than left-to-right / bottom-to-top and
//! word-boundary wrapping are parsed but text is laid out
//! left-to-right wrapping at the column boundary; an
//! invisible text tag (`SPA` tag 15) or transparent
//! foreground (`SPC`) advances the pen with a space.
//! Matroska defines no CEA-708 subtitle CodecID, so no MKV
//! track is probed as CEA-708; this decoder is wired to
//! the MP4/MOV `c708` sample entry, and its triplet entry
//! point is container-agnostic for any future carriage.

use std::collections::BTreeMap;

/// Windows per service.
const WINDOWS: usize = 8;
/// Grid caps: `SPL` addresses rows 0-15 and columns 0-63,
/// so no window grid ever needs to grow past these.
const MAX_ROWS: usize = 16;
const MAX_COLS: usize = 64;
/// Retained-cue cap per service (see cea608): excess cues
/// are dropped (first wins) and counted.
pub(crate) const MAX_CAPTION_CUES: usize = 200_000;
/// Per-service pending-stream cap. The standard's minimum
/// service input buffer is 128 bytes; this bound only stops
/// a corrupt or endlessly delayed stream from buffering
/// without limit.
const MAX_PENDING_BYTES: usize = 4096;

/// One decoded caption: `(start_secs, end_secs, text)`.
/// `end_secs` is `None` when the caption was still visible
/// at stream end.
pub(crate) type Cea708Cue = (f64, Option<f64>, String);

/// Result of [`Cea708Decoder::finish`]: the selected
/// service's cues plus the other services that produced
/// cues but were not selected.
pub(crate) struct Cea708Result {
    pub(crate) service: Option<u8>,
    pub(crate) cues: Vec<Cea708Cue>,
    pub(crate) other_services: Vec<u8>,
    /// Cues dropped past [`MAX_CAPTION_CUES`], all services.
    pub(crate) dropped_cues: usize,
    /// Totals including counts only known at finish
    /// (truncated packet/pending command, delayed-stream
    /// codes): a counter read before finishing misses them.
    pub(crate) malformed: usize,
    pub(crate) unimplemented: usize,
    pub(crate) skipped_608: usize,
}

#[derive(Clone, Default)]
struct PenAttributes {
    /// SPA text tag; 15 means invisible text.
    text_tag: u8,
    /// SPA pen size / offset / font / edge, parsed and
    /// stored; plain-text cues do not render them.
    #[allow(dead_code)]
    size: u8,
    #[allow(dead_code)]
    offset: u8,
    #[allow(dead_code)]
    font: u8,
    #[allow(dead_code)]
    edge_type: u8,
    #[allow(dead_code)]
    italic: bool,
    #[allow(dead_code)]
    underline: bool,
    /// SPC foreground opacity; 3 means transparent.
    fg_opacity: u8,
    /// SPC colours (6-bit RGB each), parsed, not rendered.
    #[allow(dead_code)]
    fg_color: u8,
    #[allow(dead_code)]
    bg_opacity: u8,
    #[allow(dead_code)]
    bg_color: u8,
    #[allow(dead_code)]
    edge_color: u8,
}

#[derive(Clone)]
struct Window {
    visible: bool,
    priority: u8,
    row_lock: bool,
    col_lock: bool,
    relative_anchor: bool,
    anchor_vertical: u8,
    anchor_horizontal: u8,
    anchor_id: u8,
    window_style: u8,
    pen_style: u8,
    /// SWA fields: justification / scroll / print
    /// direction / word wrap, parsed; only the defaults
    /// (left, bottom-to-top, left-to-right) are laid out.
    justify: u8,
    scroll_direction: u8,
    print_direction: u8,
    word_wrap: bool,
    pen: PenAttributes,
    pen_row: usize,
    pen_col: usize,
    /// Character grid, `rows.len()` rows of equal length.
    rows: Vec<Vec<char>>,
}

impl Window {
    fn new(row_count: usize, col_count: usize) -> Self {
        Self {
            visible: false,
            priority: 0,
            row_lock: false,
            col_lock: false,
            relative_anchor: false,
            anchor_vertical: 0,
            anchor_horizontal: 0,
            anchor_id: 0,
            window_style: 1,
            pen_style: 1,
            justify: 0,
            scroll_direction: 3, // bottom-to-top
            print_direction: 0,  // left-to-right
            word_wrap: false,
            pen: PenAttributes::default(),
            pen_row: 0,
            pen_col: 0,
            rows: vec![vec![' '; col_count]; row_count],
        }
    }

    fn col_count(&self) -> usize {
        self.rows.first().map_or(0, |row| row.len())
    }

    fn clear(&mut self) {
        for row in &mut self.rows {
            row.fill(' ');
        }
        self.pen_row = 0;
        self.pen_col = 0;
    }

    /// Grow (never shrink below the pen) the grid to cover
    /// `row`/`col`, within the SPL addressing caps.
    fn ensure_cell(&mut self, row: usize, col: usize) {
        let want_rows = (row + 1).min(MAX_ROWS);
        let want_cols = (col + 1).min(MAX_COLS);
        if want_cols > self.col_count() {
            for existing in &mut self.rows {
                existing.resize(want_cols, ' ');
            }
        }
        while self.rows.len() < want_rows {
            self.rows.push(vec![' '; self.col_count().max(want_cols)]);
        }
    }

    fn resize(&mut self, row_count: usize, col_count: usize) {
        let row_count = row_count.clamp(1, MAX_ROWS);
        let col_count = col_count.clamp(1, MAX_COLS);
        for row in &mut self.rows {
            row.resize(col_count, ' ');
        }
        self.rows.resize(row_count, vec![' '; col_count]);
        self.pen_row = self.pen_row.min(row_count - 1);
        self.pen_col = self.pen_col.min(col_count - 1);
    }

    fn scroll_up(&mut self) {
        if self.rows.len() > 1 {
            self.rows.remove(0);
            let cols = self.col_count();
            self.rows.push(vec![' '; cols]);
        } else if let Some(row) = self.rows.first_mut() {
            row.fill(' ');
        }
    }

    /// Advance the pen one column, wrapping to the next row
    /// and scrolling at the bottom row, so text is preserved
    /// rather than clipped at the defined column count.
    fn advance(&mut self) {
        self.pen_col += 1;
        if self.pen_col >= self.col_count().max(1) {
            self.pen_col = 0;
            self.carriage_return();
        }
    }

    fn carriage_return(&mut self) {
        self.pen_col = 0;
        if self.pen_row + 1 < self.rows.len() {
            self.pen_row += 1;
        } else {
            self.scroll_up();
            self.pen_row = self.rows.len().saturating_sub(1);
        }
    }

    fn write_char(&mut self, ch: char) {
        self.ensure_cell(self.pen_row, self.pen_col);
        let (row, col) = (self.pen_row, self.pen_col);
        if let Some(cell) = self.rows.get_mut(row).and_then(|r| r.get_mut(col)) {
            *cell = ch;
        }
        self.advance();
    }

    /// Window text: non-empty rows, trimmed, top to bottom.
    fn text(&self) -> String {
        self.rows
            .iter()
            .map(|row| row.iter().collect::<String>().trim().to_string())
            .filter(|row| !row.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Anchor position normalised to percent, for ordering
    /// visible windows in cue text.
    fn anchor_percent(&self) -> (f64, f64) {
        if self.relative_anchor {
            (self.anchor_vertical as f64, self.anchor_horizontal as f64)
        } else {
            // Absolute grid: 75 rows, up to 210 columns.
            (
                self.anchor_vertical as f64 * 100.0 / 75.0,
                self.anchor_horizontal as f64 * 100.0 / 210.0,
            )
        }
    }
}

#[derive(Default)]
struct Service {
    windows: [Option<Window>; WINDOWS],
    current: Option<usize>,
    /// Stream bytes not yet consumed: an incomplete command
    /// at a block boundary, or text buffered by `DLY`.
    pending: Vec<u8>,
    /// When a `DLY` suspension expires.
    delay_until: Option<f64>,
    /// Currently visible text and when it first appeared.
    displayed: String,
    displayed_since: Option<f64>,
    cues: Vec<Cea708Cue>,
    dropped_cues: usize,
}

impl Service {
    fn visible_text(&self) -> String {
        let mut visible: Vec<(f64, f64, usize, String)> = self
            .windows
            .iter()
            .enumerate()
            .filter_map(|(index, window)| {
                let window = window.as_ref().filter(|w| w.visible)?;
                let text = window.text();
                if text.is_empty() {
                    return None;
                }
                let (vertical, horizontal) = window.anchor_percent();
                Some((vertical, horizontal, index, text))
            })
            .collect();
        visible.sort_by(|a, b| {
            a.0.partial_cmp(&b.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| a.2.cmp(&b.2))
        });
        visible
            .into_iter()
            .map(|(_, _, _, text)| text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Reconcile the visible text with the open cue after a
    /// command or character changed the screen at `time`.
    fn snapshot(&mut self, time: f64) {
        let now = self.visible_text();
        if now == self.displayed {
            return;
        }
        let Some(since) = self.displayed_since else {
            // Nothing was open; `now` is non-empty here
            // because it differs from the empty display.
            self.displayed = now;
            self.displayed_since = Some(time);
            return;
        };
        if time <= since {
            // Changes within the instant the cue appeared
            // were never seen as a separate caption; the
            // newest text is the caption.
            self.displayed = now;
            if self.displayed.is_empty() {
                self.displayed_since = None;
            }
            return;
        }
        if !now.is_empty() && now.starts_with(self.displayed.as_str()) {
            // Paint-on / roll-up growth: same caption, more
            // of it visible.
            self.displayed = now;
            return;
        }
        let previous = std::mem::replace(&mut self.displayed, now);
        if !previous.is_empty() {
            self.push_cue((since, Some(time), previous));
        }
        self.displayed_since = if self.displayed.is_empty() {
            None
        } else {
            Some(time)
        };
    }

    fn push_cue(&mut self, cue: Cea708Cue) {
        if self.cues.len() >= MAX_CAPTION_CUES {
            self.dropped_cues += 1;
            return;
        }
        self.cues.push(cue);
    }

    fn finish(&mut self) {
        if !self.displayed.is_empty() {
            if let Some(since) = self.displayed_since {
                let text = std::mem::take(&mut self.displayed);
                self.push_cue((since, None, text));
            }
        }
        self.displayed_since = None;
    }
}

/// Stateful CEA-708 decoder. Feed `cc_data` triplets (or a
/// whole CDP / A/53 `cc_data` structure) with presentation
/// times, then [`Cea708Decoder::finish`].
#[derive(Default)]
pub(crate) struct Cea708Decoder {
    services: BTreeMap<u8, Service>,
    /// DTVCC packet being reassembled and its declared total
    /// length in bytes (header included).
    packet: Vec<u8>,
    packet_expected: Option<usize>,
    packet_sequence: Option<u8>,
    /// CEA-608 compatibility triplets (`cc_type` 0/1)
    /// skipped.
    pub(crate) skipped_608: usize,
    /// Commands/characters skipped by their defined length
    /// but not rendered (P16, C2/C3, reserved codes,
    /// undefined G2/G3 points, non-default print/scroll
    /// directions).
    pub(crate) unimplemented: usize,
    /// Malformed packets/blocks/structures dropped, orphan
    /// continuation triplets, sequence gaps, truncated
    /// commands at stream end, and characters written with
    /// no current window.
    pub(crate) malformed: usize,
    /// Last usable presentation time (see cea608).
    last_time: f64,
}

impl Cea708Decoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Feed one `cc_data` triplet at `time_secs`. The marker
    /// bits are the caller's to validate; `cc_valid` false
    /// triplets are padding.
    pub(crate) fn feed_triplet(&mut self, valid: bool, cc_type: u8, b1: u8, b2: u8, time: f64) {
        let time = if time.is_finite() && time >= 0.0 {
            self.last_time = time;
            time
        } else {
            self.last_time
        };
        if !valid {
            // Padding; a packet still short of its declared
            // length at padding is truncated, not complete.
            if self.packet_expected.is_some() && (cc_type == 2 || cc_type == 3) {
                self.malformed += 1;
                self.packet.clear();
                self.packet_expected = None;
            }
            return;
        }
        match cc_type {
            0 | 1 => self.skipped_608 += 1,
            3 => {
                if self.packet_expected.is_some() {
                    // Previous packet never completed.
                    self.malformed += 1;
                }
                let sequence = b1 >> 6;
                if let Some(previous) = self.packet_sequence {
                    if sequence != (previous + 1) & 0x03 {
                        self.malformed += 1; // sequence gap
                    }
                }
                self.packet_sequence = Some(sequence);
                let size_code = (b1 & 0x3F) as usize;
                // Packet data is `size_code * 2 - 1` bytes;
                // size code 0 means 64, for a 128-byte packet.
                let total = if size_code == 0 { 128 } else { size_code * 2 };
                self.packet.clear();
                self.packet.push(b1);
                self.packet.push(b2);
                self.packet_expected = Some(total);
                self.maybe_process_packet(time);
            }
            2 => {
                if self.packet_expected.is_none() {
                    self.malformed += 1; // orphan continuation
                    return;
                }
                self.packet.push(b1);
                self.packet.push(b2);
                self.maybe_process_packet(time);
            }
            _ => self.malformed += 1,
        }
    }

    fn maybe_process_packet(&mut self, time: f64) {
        let Some(expected) = self.packet_expected else {
            return;
        };
        if self.packet.len() < expected {
            return;
        }
        if self.packet.len() > expected {
            self.malformed += 1;
            self.packet.clear();
            self.packet_expected = None;
            return;
        }
        let packet = std::mem::take(&mut self.packet);
        self.packet_expected = None;
        self.process_packet(&packet, time);
    }

    /// Split a complete DTVCC packet into service blocks.
    /// Blocks never cross packet boundaries, so a block
    /// claiming bytes past the packet is malformed and the
    /// rest of the packet is dropped.
    fn process_packet(&mut self, packet: &[u8], time: f64) {
        // packet[0] is the sequence/size header.
        let mut pos = 1usize;
        while pos < packet.len() {
            let header = packet[pos];
            pos += 1;
            let service_number = header >> 5;
            let block_size = (header & 0x1F) as usize;
            if service_number == 0 {
                if block_size == 0 {
                    break; // null service block: padding
                }
                self.malformed += 1;
                pos += block_size.min(packet.len() - pos);
                continue;
            }
            let service = if service_number == 7 {
                let Some(extended) = packet.get(pos) else {
                    self.malformed += 1;
                    break;
                };
                pos += 1;
                extended & 0x3F
            } else {
                service_number
            };
            if service == 0 {
                self.malformed += 1;
                pos += block_size.min(packet.len() - pos);
                continue;
            }
            let Some(block) = packet.get(pos..pos + block_size) else {
                self.malformed += 1;
                break;
            };
            pos += block_size;
            self.feed_service_bytes(service, block, time);
        }
    }

    /// Append bytes to a service's stream and process every
    /// complete code, honouring an active `DLY`.
    fn feed_service_bytes(&mut self, service_number: u8, bytes: &[u8], time: f64) {
        // Split the counters out so the service borrow and
        // the counter updates do not fight.
        let mut unimplemented = 0usize;
        let mut malformed = 0usize;
        {
            let service = self.services.entry(service_number).or_default();
            // Bytes buffered by an expired DLY take effect
            // at the expiry instant, not at the arrival of
            // the packet that happens to flush them.
            if let Some(until) = service.delay_until {
                if time >= until {
                    process_service(service, until, &mut unimplemented, &mut malformed);
                }
            }
            if service.pending.len() + bytes.len() > MAX_PENDING_BYTES {
                malformed += 1;
                service.pending.clear();
                service.delay_until = None;
            }
            service.pending.extend_from_slice(bytes);
            process_service(service, time, &mut unimplemented, &mut malformed);
        }
        self.unimplemented += unimplemented;
        self.malformed += malformed;
    }

    /// Feed an ATSC A/53 `cc_data` structure: flags/`cc_count`
    /// byte, `em_data`, `cc_count` triplets, marker byte.
    /// Returns `Err` when the framing does not validate, so
    /// the caller can drop the sample instead of guessing.
    pub(crate) fn feed_a53_cc_data(&mut self, payload: &[u8], time: f64) -> Result<(), String> {
        let (triplets, consumed) = parse_a53_cc_data(payload)?;
        if consumed != payload.len() {
            return Err("trailing bytes after A/53 cc_data structure".to_string());
        }
        for (valid, cc_type, b1, b2) in triplets {
            self.feed_triplet(valid, cc_type, b1, b2, time);
        }
        Ok(())
    }

    /// Feed a SMPTE 334-2 Caption Distribution Packet.
    /// Header, optional time-code / `ccdata` / service-info
    /// sections and the footer checksum are validated; a
    /// packet that does not validate is an `Err`, never
    /// half-decoded.
    pub(crate) fn feed_cdp(&mut self, payload: &[u8], time: f64) -> Result<(), String> {
        let (triplets, consumed) = parse_cdp(payload)?;
        if consumed != payload.len() {
            return Err("trailing bytes after Caption Distribution Packet".to_string());
        }
        for (valid, cc_type, b1, b2) in triplets {
            self.feed_triplet(valid, cc_type, b1, b2, time);
        }
        Ok(())
    }

    /// Feed one `c708` sample payload's caption data (the
    /// contents of a `ccdp` atom, or a bare sample): a CDP,
    /// several concatenated CDPs, an A/53 `cc_data`
    /// structure, or raw `cc_data` triplets whose marker
    /// bits all validate. Concatenated CDPs spread evenly
    /// across `duration_secs`; a single packet is stamped at
    /// `start_secs`, matching the one-CDP-per-picture
    /// carriage. Anything else is an `Err`.
    pub(crate) fn feed_ccdp_payload(
        &mut self,
        payload: &[u8],
        start_secs: f64,
        duration_secs: f64,
    ) -> Result<(), String> {
        let start_secs = if start_secs.is_finite() && start_secs >= 0.0 {
            start_secs
        } else {
            self.last_time
        };
        let duration_secs = if duration_secs.is_finite() && duration_secs >= 0.0 {
            duration_secs
        } else {
            0.0
        };
        let payload = payload.strip_prefix(b"ccdp").unwrap_or(payload);
        if payload.starts_with(&[0x96, 0x69]) {
            // One or more concatenated CDPs.
            let mut packets: Vec<Vec<Triplet>> = Vec::new();
            let mut rest = payload;
            while !rest.is_empty() {
                let (triplets, consumed) = parse_cdp(rest)?;
                packets.push(triplets);
                rest = &rest[consumed..];
            }
            let count = packets.len();
            for (i, triplets) in packets.into_iter().enumerate() {
                let time = if count > 1 && duration_secs > 0.0 {
                    start_secs + duration_secs * i as f64 / count as f64
                } else {
                    start_secs
                };
                for (valid, cc_type, b1, b2) in triplets {
                    self.feed_triplet(valid, cc_type, b1, b2, time);
                }
            }
            return Ok(());
        }
        if parse_a53_cc_data(payload)
            .map(|(_, consumed)| consumed == payload.len())
            .unwrap_or(false)
        {
            return self.feed_a53_cc_data(payload, start_secs);
        }
        // Raw triplets: every marker field must be all ones,
        // which random payload bytes will not satisfy.
        if !payload.is_empty()
            && payload.len() % 3 == 0
            && payload.chunks_exact(3).all(|t| t[0] & 0xF8 == 0xF8)
        {
            for triplet in payload.chunks_exact(3) {
                self.feed_triplet(
                    triplet[0] & 0x04 != 0,
                    triplet[0] & 0x03,
                    triplet[1],
                    triplet[2],
                    start_secs,
                );
            }
            return Ok(());
        }
        Err("payload is not a CDP, A/53 cc_data structure, or cc_data triplets".to_string())
    }

    /// End of stream: flush delayed service streams at their
    /// delay expiry, count truncated pending commands, close
    /// still-visible captions with an unknown end, and
    /// select the service whose cues the caller shows.
    pub(crate) fn finish(mut self) -> Cea708Result {
        if self.packet_expected.is_some() {
            self.malformed += 1;
            self.packet.clear();
            self.packet_expected = None;
        }
        let mut unimplemented = 0usize;
        let mut malformed = 0usize;
        for service in self.services.values_mut() {
            // A flushed stream may itself contain another
            // DLY; keep expiring delays until it drains.
            while let Some(until) = service.delay_until.take() {
                process_service(service, until, &mut unimplemented, &mut malformed);
            }
            if !service.pending.is_empty() {
                // A command or character cut off by the end
                // of the stream.
                malformed += 1;
                service.pending.clear();
            }
            service.finish();
        }
        self.unimplemented += unimplemented;
        self.malformed += malformed;
        let with_cues: Vec<u8> = self
            .services
            .iter()
            .filter(|(_, service)| !service.cues.is_empty())
            .map(|(number, _)| *number)
            .collect();
        let selected = if with_cues.contains(&1) {
            Some(1)
        } else {
            with_cues.first().copied()
        };
        let other_services: Vec<u8> = with_cues
            .into_iter()
            .filter(|number| Some(*number) != selected)
            .collect();
        let dropped_cues: usize = self
            .services
            .values()
            .map(|service| service.dropped_cues)
            .sum();
        let cues = selected
            .and_then(|number| self.services.remove(&number))
            .map(|service| service.cues)
            .unwrap_or_default();
        Cea708Result {
            service: selected,
            cues,
            other_services,
            dropped_cues,
            malformed: self.malformed,
            unimplemented: self.unimplemented,
            skipped_608: self.skipped_608,
        }
    }
}

type Triplet = (bool, u8, u8, u8);

fn parse_triplets(bytes: &[u8]) -> Result<Vec<Triplet>, String> {
    // The five marker bits must be all ones (as the raw
    // triplet path already required): accepting a triplet
    // without them decodes bytes that are not cc_data.
    if bytes.chunks_exact(3).any(|t| t[0] & 0xF8 != 0xF8) {
        return Err("cc_data triplet marker bits are not all ones".to_string());
    }
    Ok(bytes
        .chunks_exact(3)
        .map(|t| (t[0] & 0x04 != 0, t[0] & 0x03, t[1], t[2]))
        .collect())
}

/// Parse an A/53 `cc_data` structure, returning its
/// triplets and the byte count consumed.
fn parse_a53_cc_data(payload: &[u8]) -> Result<(Vec<Triplet>, usize), String> {
    let Some(&flags) = payload.first() else {
        return Err("empty A/53 cc_data structure".to_string());
    };
    let process_cc = flags & 0x40 != 0;
    let cc_count = (flags & 0x1F) as usize;
    // flags, em_data, triplets, marker.
    let total = 2 + cc_count * 3 + 1;
    if payload.len() < total {
        return Err(format!(
            "A/53 cc_data declares {cc_count} triplets but the payload is short"
        ));
    }
    if payload[1] != 0xFF {
        return Err("A/53 cc_data em_data byte is not 0xFF".to_string());
    }
    if payload[total - 1] != 0xFF {
        return Err("A/53 cc_data marker byte is not 0xFF".to_string());
    }
    let triplets = if process_cc {
        parse_triplets(&payload[2..2 + cc_count * 3])?
    } else {
        Vec::new()
    };
    Ok((triplets, total))
}

/// Parse a SMPTE 334-2 CDP, returning the `ccdata`
/// section's triplets and the byte count consumed (the
/// declared `cdp_length`).
fn parse_cdp(payload: &[u8]) -> Result<(Vec<Triplet>, usize), String> {
    if payload.len() < 11 || !payload.starts_with(&[0x96, 0x69]) {
        return Err("Caption Distribution Packet does not start with 0x9669".to_string());
    }
    let length = payload[2] as usize;
    if length < 11 || length > payload.len() {
        return Err(format!(
            "Caption Distribution Packet length {length} does not fit the payload"
        ));
    }
    let packet = &payload[..length];
    // The checksum makes the whole packet sum to zero mod 256.
    if packet.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
        return Err("Caption Distribution Packet checksum mismatch".to_string());
    }
    // Header: identifier(2), length, frame rate/reserved,
    // section flags, sequence counter(2). Footer: 0x74,
    // sequence counter(2), checksum.
    if packet[length - 4] != 0x74 {
        return Err("Caption Distribution Packet footer is not 0x74".to_string());
    }
    let flags = packet[4];
    let ccdata_present = flags & 0x40 != 0;
    let mut seen_ccdata = false;
    let mut seen_timecode = false;
    let mut triplets = Vec::new();
    let mut pos = 7usize;
    let sections_end = length - 4;
    while pos < sections_end {
        let section = packet[pos];
        match section {
            0x71 => {
                if seen_timecode {
                    return Err("CDP has duplicate time-code sections".to_string());
                }
                seen_timecode = true;
                // Time-code section: identifier + 4 bytes.
                if pos + 5 > sections_end {
                    return Err("CDP time-code section overruns the packet".to_string());
                }
                pos += 5;
            }
            0x72 => {
                if seen_ccdata {
                    // A second ccdata section must not
                    // silently overwrite the first's triplets.
                    return Err("CDP has duplicate ccdata sections".to_string());
                }
                seen_ccdata = true;
                let Some(&count_byte) = packet.get(pos + 1) else {
                    return Err("CDP ccdata section is truncated".to_string());
                };
                let cc_count = (count_byte & 0x1F) as usize;
                let end = pos + 2 + cc_count * 3;
                if end > sections_end {
                    return Err("CDP ccdata section overruns the packet".to_string());
                }
                triplets = parse_triplets(&packet[pos + 2..end])?;
                pos = end;
            }
            0x73 => {
                // Service-info section runs to the footer;
                // its language/service listing is not needed
                // to decode the caption stream.
                pos = sections_end;
            }
            other => {
                return Err(format!("unknown CDP section identifier 0x{other:02X}"));
            }
        }
    }
    if pos != sections_end {
        return Err("CDP sections do not end at the footer".to_string());
    }
    if ccdata_present != seen_ccdata {
        // Header flag and sections disagree: decoding
        // either reading would guess at the carriage.
        return Err("CDP ccdata flag disagrees with its sections".to_string());
    }
    Ok((triplets, length))
}

/// Process every complete code in a service's pending
/// stream at `time`, leaving an incomplete trailing code
/// (or a `DLY`-suspended stream) buffered.
fn process_service(
    service: &mut Service,
    time: f64,
    unimplemented: &mut usize,
    malformed: &mut usize,
) {
    loop {
        if service.pending.is_empty() {
            return;
        }
        if let Some(until) = service.delay_until {
            if time < until {
                // Suspended. A DLC/RST at the head of the
                // buffered stream cancels the delay;
                // anything else waits for expiry.
                match service.pending[0] {
                    0x8E => {
                        service.pending.drain(..1);
                        service.delay_until = None;
                        continue;
                    }
                    0x8F => {
                        service.pending.drain(..1);
                        service.delay_until = None;
                        reset_service(service);
                        service.snapshot(time);
                        continue;
                    }
                    _ => return,
                }
            }
            service.delay_until = None;
        }
        let Some(code_len) = code_length(&service.pending) else {
            return; // incomplete code; wait for more bytes
        };
        if code_len == 0 {
            // A code whose length cannot be determined
            // (reserved C1): drop the buffered stream and
            // resynchronise at the next service block.
            *unimplemented += 1;
            *malformed += 1;
            service.pending.clear();
            return;
        }
        let code: Vec<u8> = service.pending.drain(..code_len).collect();
        execute(service, &code, time, unimplemented, malformed);
        service.snapshot(time);
    }
}

fn reset_service(service: &mut Service) {
    service.windows = Default::default();
    service.current = None;
    service.delay_until = None;
}

/// Total byte length of the code at the head of `pending`,
/// `None` when more bytes are needed to know or to complete
/// it, and `Some(0)` for a reserved code with no defined
/// length.
fn code_length(pending: &[u8]) -> Option<usize> {
    let first = pending[0];
    let total = match first {
        // C0: EXT1 and the reserved 0x11-0x17 carry one
        // following byte; P16 and 0x19-0x1F carry two.
        0x10..=0x17 => {
            if first != 0x10 {
                2
            } else {
                // EXT1: the second byte selects the set.
                let second = *pending.get(1)?;
                match second {
                    // C2: 0/1/2/3 parameter bytes by range.
                    0x00..=0x07 => 2,
                    0x08..=0x0F => 3,
                    0x10..=0x17 => 4,
                    0x18..=0x1F => 5,
                    // G2 character.
                    0x20..=0x7F => 2,
                    // C3 fixed-length forms.
                    0x80..=0x87 => 6,
                    0x88..=0x8F => 7,
                    // C3 variable-length: a type/length byte
                    // whose low five bits count the bytes
                    // that follow it.
                    0x90..=0x9F => {
                        let length_byte = *pending.get(2)?;
                        3 + (length_byte & 0x1F) as usize
                    }
                    // G3 character.
                    0xA0..=0xFF => 2,
                }
            }
        }
        0x18..=0x1F => 3,
        // C1 caption commands.
        0x80..=0x87 => 1,              // CW0-CW7
        0x88..=0x8D => 2,              // CLW/DSW/HDW/TGW/DLW/DLY
        0x8E..=0x8F => 1,              // DLC/RST
        0x90 => 3,                     // SPA
        0x91 => 4,                     // SPC
        0x92 => 3,                     // SPL
        0x93..=0x96 => return Some(0), // reserved, no length
        0x97 => 5,                     // SWA
        0x98..=0x9F => 7,              // DF0-DF7
        // G0/G1 characters and the defined C0 codes.
        _ => 1,
    };
    (pending.len() >= total).then_some(total)
}

/// Execute one complete code (command with its parameters,
/// or a single character) against a service.
fn execute(
    service: &mut Service,
    code: &[u8],
    time: f64,
    unimplemented: &mut usize,
    malformed: &mut usize,
) {
    match code[0] {
        // G0: ASCII, with 0x7F as the music note.
        0x20..=0x7F => {
            let ch = if code[0] == 0x7F {
                '♪'
            } else {
                code[0] as char
            };
            write_text(service, ch, malformed);
        }
        // G1: Latin-1.
        0xA0..=0xFF => write_text(service, code[0] as char, malformed),
        // C0 defined codes.
        0x00 | 0x03 => {} // NUL / ETX flush
        0x08 => {
            // BS: step back and erase that cell.
            if let Some(window) = current_window(service) {
                window.pen_col = window.pen_col.saturating_sub(1);
                let (row, col) = (window.pen_row, window.pen_col);
                if let Some(cell) = window.rows.get_mut(row).and_then(|r| r.get_mut(col)) {
                    *cell = ' ';
                }
            }
        }
        0x0C => {
            // FF: clear the current window, pen to (0,0).
            if let Some(window) = current_window(service) {
                window.clear();
            }
        }
        0x0D => {
            if let Some(window) = current_window(service) {
                window.carriage_return();
            }
        }
        0x0E => {
            // HCR: clear the pen row, pen to its start.
            if let Some(window) = current_window(service) {
                let row = window.pen_row;
                if let Some(cells) = window.rows.get_mut(row) {
                    cells.fill(' ');
                }
                window.pen_col = 0;
            }
        }
        0x10 => execute_extended(service, code, unimplemented, malformed),
        // Reserved C0 with defined skip lengths (P16 at
        // 0x18 included): counted, not rendered.
        0x01 | 0x02 | 0x04..=0x07 | 0x09..=0x0B | 0x0F | 0x11..=0x1F => {
            *unimplemented += 1;
        }
        // C1 commands.
        0x80..=0x87 => {
            let index = (code[0] - 0x80) as usize;
            if service.windows[index].is_some() {
                service.current = Some(index);
            } else {
                service.current = None;
                *malformed += 1;
            }
        }
        0x88..=0x8C => {
            let bitmap = code[1];
            for index in 0..WINDOWS {
                if bitmap & (1 << index) == 0 {
                    continue;
                }
                match code[0] {
                    0x88 => {
                        if let Some(window) = &mut service.windows[index] {
                            window.clear();
                        }
                    }
                    0x89 => {
                        if let Some(window) = &mut service.windows[index] {
                            window.visible = true;
                        }
                    }
                    0x8A => {
                        if let Some(window) = &mut service.windows[index] {
                            window.visible = false;
                        }
                    }
                    0x8B => {
                        if let Some(window) = &mut service.windows[index] {
                            window.visible = !window.visible;
                        }
                    }
                    _ => {
                        service.windows[index] = None;
                        if service.current == Some(index) {
                            service.current = None;
                        }
                    }
                }
            }
        }
        0x8D => {
            // DLY: suspend for tenths of a second.
            if code[1] > 0 {
                service.delay_until = Some(time + code[1] as f64 / 10.0);
            }
        }
        0x8E => service.delay_until = None, // DLC
        0x8F => reset_service(service),     // RST
        0x90 => {
            // SPA: text tag / offset / pen size, then
            // italic / underline / edge type / font tag.
            if let Some(window) = current_window(service) {
                window.pen.text_tag = code[1] >> 4;
                window.pen.offset = (code[1] >> 2) & 0x03;
                window.pen.size = code[1] & 0x03;
                window.pen.italic = code[2] & 0x80 != 0;
                window.pen.underline = code[2] & 0x40 != 0;
                window.pen.edge_type = (code[2] >> 3) & 0x07;
                window.pen.font = code[2] & 0x07;
            }
        }
        0x91 => {
            // SPC: foreground / background / edge colour
            // with opacities.
            if let Some(window) = current_window(service) {
                window.pen.fg_opacity = code[1] >> 6;
                window.pen.fg_color = code[1] & 0x3F;
                window.pen.bg_opacity = code[2] >> 6;
                window.pen.bg_color = code[2] & 0x3F;
                window.pen.edge_color = code[3] & 0x3F;
            }
        }
        0x92 => {
            // SPL: pen row (4 bits) and column (6 bits).
            if let Some(window) = current_window(service) {
                let row = (code[1] & 0x0F) as usize;
                let col = (code[2] & 0x3F) as usize;
                window.ensure_cell(row, col);
                window.pen_row = row.min(MAX_ROWS - 1);
                window.pen_col = col.min(MAX_COLS - 1);
            }
        }
        0x97 => {
            // SWA: fill, border, then justification /
            // scroll / print direction / word wrap, then
            // the display effect (dropped).
            if let Some(window) = current_window(service) {
                window.justify = code[3] & 0x03;
                window.scroll_direction = (code[3] >> 2) & 0x03;
                window.print_direction = (code[3] >> 4) & 0x03;
                window.word_wrap = code[3] & 0x40 != 0;
                if window.print_direction != 0 || window.scroll_direction != 3 {
                    *unimplemented += 1;
                }
            }
        }
        0x98..=0x9F => define_window(service, (code[0] - 0x98) as usize, &code[1..]),
        // Reserved C1 codes are refused in code_length.
        _ => *unimplemented += 1,
    }
}

fn current_window(service: &mut Service) -> Option<&mut Window> {
    let index = service.current?;
    service.windows[index].as_mut()
}

fn write_text(service: &mut Service, ch: char, malformed: &mut usize) {
    let Some(window) = current_window(service) else {
        *malformed += 1;
        return;
    };
    // Invisible text tag or transparent foreground: the pen
    // advances but nothing is shown.
    let ch = if window.pen.text_tag == 15 || window.pen.fg_opacity == 3 {
        ' '
    } else {
        ch
    };
    window.write_char(ch);
}

/// EXT1-prefixed codes: G2/G3 characters render, C2/C3
/// extension commands are skipped by length and counted.
fn execute_extended(
    service: &mut Service,
    code: &[u8],
    unimplemented: &mut usize,
    malformed: &mut usize,
) {
    match code[1] {
        0x20..=0x7F => match g2_char(code[1]) {
            Some(ch) => write_text(service, ch, malformed),
            None => *unimplemented += 1,
        },
        0xA0 => {
            // G3's one defined character, the [CC] icon.
            for ch in "[CC]".chars() {
                write_text(service, ch, malformed);
            }
        }
        _ => *unimplemented += 1,
    }
}

/// G2 extended characters; undefined points return `None`.
fn g2_char(code: u8) -> Option<char> {
    Some(match code {
        0x20 => ' ',        // transparent space
        0x21 => '\u{00A0}', // non-breaking transparent space
        0x25 => '…',
        0x2A => 'Š',
        0x2C => 'Œ',
        0x30 => '█', // solid block
        0x31 => '‘',
        0x32 => '’',
        0x33 => '“',
        0x34 => '”',
        0x35 => '•',
        0x39 => '™',
        0x3A => 'š',
        0x3C => 'œ',
        0x3D => '℠',
        0x3F => 'Ÿ',
        0x76 => '⅛',
        0x77 => '⅜',
        0x78 => '⅝',
        0x79 => '⅞',
        0x7A => '│',
        0x7B => '┐',
        0x7C => '└',
        0x7D => '─',
        0x7E => '┘',
        0x7F => '┌',
        _ => return None,
    })
}

/// DF0-DF7: create or redefine a window and make it
/// current. Redefinition keeps the window's text; a style
/// ID of 0 keeps the existing style (style 1 for a new
/// window).
fn define_window(service: &mut Service, index: usize, params: &[u8]) {
    let row_count = (params[3] & 0x0F) as usize + 1;
    let col_count = (params[4] & 0x3F) as usize + 1;
    let window_style = (params[5] >> 3) & 0x07;
    let pen_style = params[5] & 0x07;
    let is_new = service.windows[index].is_none();
    let window = service.windows[index].get_or_insert_with(|| Window::new(row_count, col_count));
    window.priority = params[0] & 0x07;
    window.col_lock = params[0] & 0x08 != 0;
    window.row_lock = params[0] & 0x10 != 0;
    window.visible = params[0] & 0x20 != 0;
    window.relative_anchor = params[1] & 0x80 != 0;
    window.anchor_vertical = params[1] & 0x7F;
    window.anchor_horizontal = params[2];
    window.anchor_id = params[3] >> 4;
    if window_style != 0 || is_new {
        window.window_style = if window_style == 0 { 1 } else { window_style };
        apply_window_style(window);
    }
    if pen_style != 0 || is_new {
        window.pen_style = if pen_style == 0 { 1 } else { pen_style };
    }
    window.resize(row_count, col_count);
    service.current = Some(index);
}

/// Predefined window styles, reduced to the fields plain
/// text layout cares about: justification and word wrap.
fn apply_window_style(window: &mut Window) {
    // 1 pop-up, 2 pop-up transparent, 3 pop-up centred,
    // 4 roll-up, 5 roll-up transparent, 6 roll-up centred,
    // 7 ticker tape.
    window.justify = if matches!(window.window_style, 3 | 6) {
        2
    } else {
        0
    };
    window.word_wrap = matches!(window.window_style, 4 | 5 | 6);
    window.print_direction = if window.window_style == 7 { 2 } else { 0 };
    window.scroll_direction = if window.window_style == 7 { 1 } else { 3 };
}

/// Spec-built fixture builders shared by this module's
/// tests and the MP4/subtitle integration tests.
#[cfg(test)]
pub(crate) mod test_fixtures {
    /// One service block: header byte(s) plus at most 31
    /// bytes of stream data.
    pub(crate) fn service_block(service: u8, data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= 31, "service block data is at most 31 bytes");
        let mut out = Vec::new();
        if service <= 6 {
            out.push((service << 5) | data.len() as u8);
        } else {
            out.push(0xE0 | data.len() as u8);
            out.push(service);
        }
        out.extend_from_slice(data);
        out
    }

    /// Service blocks carrying one service's stream, split
    /// at the 31-byte block limit.
    pub(crate) fn service_blocks(service: u8, stream: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in stream.chunks(31) {
            out.extend(service_block(service, chunk));
        }
        if stream.is_empty() {
            out.extend(service_block(service, &[]));
        }
        out
    }

    /// A DTVCC packet (header + service blocks, null-block
    /// padded to the odd packet-data length) as `cc_data`
    /// triplets: type 3 first, then type 2.
    pub(crate) fn dtvcc_triplets(sequence: u8, blocks: &[u8]) -> Vec<[u8; 3]> {
        let mut packet_data = blocks.to_vec();
        if packet_data.len() % 2 == 0 {
            packet_data.push(0x00); // null service block header
        }
        assert!(packet_data.len() <= 127, "DTVCC packet data cap");
        let size_code = ((packet_data.len() + 1) / 2) as u8;
        let mut packet = vec![(sequence << 6) | size_code];
        packet.extend_from_slice(&packet_data);
        packet
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| {
                let cc_type = if i == 0 { 3 } else { 2 };
                [0xF8 | 0x04 | cc_type, pair[0], pair[1]]
            })
            .collect()
    }

    /// Triplets carrying one service's stream in one packet.
    pub(crate) fn stream_triplets(sequence: u8, service: u8, stream: &[u8]) -> Vec<[u8; 3]> {
        dtvcc_triplets(sequence, &service_blocks(service, stream))
    }

    /// A SMPTE 334-2 CDP wrapping `triplets`, with a valid
    /// footer checksum.
    pub(crate) fn cdp(triplets: &[[u8; 3]]) -> Vec<u8> {
        // Header(7) + ccdata section(2 + 3n) + footer(4).
        let length = 7 + 2 + triplets.len() * 3 + 4;
        let mut out = vec![
            0x96,
            0x69,
            length as u8,
            0x4F, // 29.97 fps + reserved
            0x40, // ccdata present
            0x00,
            0x01, // header sequence counter
            0x72,
            0xE0 | triplets.len() as u8,
        ];
        for triplet in triplets {
            out.extend_from_slice(triplet);
        }
        out.extend_from_slice(&[0x74, 0x00, 0x01]);
        let checksum = out.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        out.push(0u8.wrapping_sub(checksum));
        out
    }

    /// An A/53 `cc_data` structure wrapping `triplets`.
    pub(crate) fn a53(triplets: &[[u8; 3]]) -> Vec<u8> {
        let mut out = vec![0xC0 | triplets.len() as u8, 0xFF];
        for triplet in triplets {
            out.extend_from_slice(triplet);
        }
        out.push(0xFF);
        out
    }

    /// DF0 for a hidden window: `rows` x `cols`, anchored
    /// lower-centre at 90%/50% relative.
    pub(crate) fn define_window0(rows: u8, cols: u8) -> Vec<u8> {
        vec![
            0x98,
            0x18, // row+column lock, hidden, priority 0
            0x80 | 90,
            50,
            (7 << 4) | (rows - 1),
            cols - 1,
            0x09, // window style 1, pen style 1
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;

    fn feed_stream(decoder: &mut Cea708Decoder, sequence: u8, service: u8, stream: &[u8], t: f64) {
        for triplet in stream_triplets(sequence, service, stream) {
            decoder.feed_triplet(true, triplet[0] & 0x03, triplet[1], triplet[2], t);
        }
    }

    #[test]
    fn pop_on_window_displays_then_hides() {
        // Define hidden window 0, clear it, pen attributes,
        // text with G1/G2 characters, display at t=2, hide
        // at t=5. The load packet at t=0 must not start the
        // cue.
        let mut load = define_window0(2, 32);
        load.extend([0x88, 0x01]); // CLW window 0
        load.extend([0x97, 0x00, 0x00, 0x0E, 0x00]); // SWA centred
        load.extend([0x92, 0x00, 0x00]); // SPL row 0 col 0
        load.extend([0x90, 0x05, 0x00]); // SPA standard
        load.extend_from_slice(b"caf\xE9 "); // G1 é
        load.extend([0x10, 0x35]); // G2 bullet
        load.extend_from_slice(b" open");
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 1, &load, 0.0);
        feed_stream(&mut decoder, 1, 1, &[0x89, 0x01], 2.0); // DSW
        feed_stream(&mut decoder, 2, 1, &[0x8A, 0x01], 5.0); // HDW
        let result = decoder.finish();
        assert_eq!(result.service, Some(1));
        assert_eq!(
            result.cues,
            vec![(2.0, Some(5.0), "café • open".to_string())]
        );
        assert!(result.other_services.is_empty());
    }

    #[test]
    fn roll_up_growth_and_scroll_snapshots() {
        // Visible 2-row window; text grows in place, CR
        // moves to row 2, the next CR scrolls row 1 away,
        // DLW ends the caption.
        let mut define = define_window0(2, 32);
        define[1] |= 0x20; // visible
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 1, &define, 0.0);
        feed_stream(&mut decoder, 1, 1, b"One", 1.0);
        feed_stream(&mut decoder, 2, 1, &[0x0D], 2.0); // CR
        feed_stream(&mut decoder, 3, 1, b"Two", 2.0);
        feed_stream(&mut decoder, 0, 1, &[0x0D], 4.0); // CR scrolls
        feed_stream(&mut decoder, 1, 1, b"Three", 4.0);
        feed_stream(&mut decoder, 2, 1, &[0x8C, 0x01], 7.0); // DLW
        let result = decoder.finish();
        assert_eq!(
            result.cues,
            vec![
                (1.0, Some(4.0), "One\nTwo".to_string()),
                (4.0, Some(7.0), "Two\nThree".to_string()),
            ]
        );
    }

    #[test]
    fn extended_service_and_service_selection() {
        // Service 2 and extended service 40 both caption;
        // with no service 1 the lowest service wins and the
        // other is named, never merged.
        let mut load = define_window0(1, 32);
        load.extend_from_slice(b"Dos");
        load.extend([0x89, 0x01]);
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 2, &load, 1.0);
        let mut other = define_window0(1, 32);
        other.extend_from_slice(b"Extended");
        other.extend([0x89, 0x01]);
        feed_stream(&mut decoder, 1, 40, &other, 1.0);
        feed_stream(&mut decoder, 2, 2, &[0x8A, 0x01], 3.0);
        feed_stream(&mut decoder, 3, 40, &[0x8A, 0x01], 3.0);
        let result = decoder.finish();
        assert_eq!(result.service, Some(2));
        assert_eq!(result.cues, vec![(1.0, Some(3.0), "Dos".to_string())]);
        assert_eq!(result.other_services, vec![40]);
    }

    #[test]
    fn commands_split_across_blocks_and_packets() {
        // A DefineWindow split across two service blocks in
        // separate packets, then text, still decodes.
        let mut stream = define_window0(1, 32);
        stream.extend_from_slice(b"Split");
        stream.extend([0x89, 0x01]);
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 1, &stream[..3], 0.0);
        feed_stream(&mut decoder, 1, 1, &stream[3..], 1.0);
        feed_stream(&mut decoder, 2, 1, &[0x8A, 0x01], 4.0);
        let result = decoder.finish();
        assert_eq!(result.cues, vec![(1.0, Some(4.0), "Split".to_string())]);
    }

    #[test]
    fn delay_buffers_until_expiry_or_cancel() {
        let mut load = define_window0(1, 32);
        load[1] |= 0x20; // visible
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 1, &load, 0.0);
        // DLY 2.0 s, then text in the same stream: the text
        // is buffered, not shown at t=1.
        let mut delayed = vec![0x8D, 20];
        delayed.extend_from_slice(b"Later");
        feed_stream(&mut decoder, 1, 1, &delayed, 1.0);
        // A packet after expiry flushes it at t=3 (1 + 2).
        feed_stream(&mut decoder, 2, 1, &[0x03], 5.0); // ETX
        feed_stream(&mut decoder, 3, 1, &[0x8A, 0x01], 6.0);
        let result = decoder.finish();
        assert_eq!(result.cues, vec![(3.0, Some(6.0), "Later".to_string())]);
    }

    #[test]
    fn unimplemented_codes_skip_by_defined_lengths() {
        // P16, a C2 code, a C3 fixed code, a C3 variable
        // code and an undefined G2 point sit between real
        // text; the text around them survives intact.
        let mut stream = define_window0(1, 32);
        stream[1] |= 0x20;
        stream.extend_from_slice(b"A");
        stream.extend([0x18, 0x12, 0x34]); // P16
        stream.extend([0x10, 0x08, 0x00]); // C2 +1
        stream.extend([0x10, 0x80, 1, 2, 3, 4]); // C3 +4
        stream.extend([0x10, 0x90, 0x03, 9, 9, 9]); // C3 variable, 3 bytes
        stream.extend([0x10, 0x22]); // undefined G2
        stream.extend_from_slice(b"B\x7F"); // B + music note
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 1, &stream, 1.0);
        assert_eq!(decoder.unimplemented, 5);
        feed_stream(&mut decoder, 1, 1, &[0x8A, 0x01], 2.0);
        let result = decoder.finish();
        assert_eq!(result.cues, vec![(1.0, Some(2.0), "AB♪".to_string())]);
    }

    #[test]
    fn cdp_and_a53_framing_and_608_skip() {
        // One CDP carrying a 608 compatibility triplet plus
        // the DTVCC packet; the 608 bytes are counted, not
        // merged. A bad checksum is refused whole.
        let mut stream = define_window0(1, 32);
        stream.extend_from_slice(b"CDP");
        stream.extend([0x89, 0x01]);
        let mut triplets = vec![[0xFC, 0x94, 0x2F]]; // CC1 EOC
        triplets.extend(stream_triplets(0, 1, &stream));
        let packet = cdp(&triplets);
        let mut decoder = Cea708Decoder::new();
        decoder.feed_cdp(&packet, 2.0).unwrap();
        assert_eq!(decoder.skipped_608, 1);
        let mut corrupt = packet.clone();
        corrupt[10] ^= 0xFF;
        assert!(decoder.feed_cdp(&corrupt, 3.0).is_err());
        decoder
            .feed_a53_cc_data(&a53(&stream_triplets(1, 1, &[0x8A, 0x01])), 5.0)
            .unwrap();
        let result = decoder.finish();
        assert_eq!(result.cues, vec![(2.0, Some(5.0), "CDP".to_string())]);
    }

    #[test]
    fn malformed_packets_are_counted_not_panicked() {
        let mut decoder = Cea708Decoder::new();
        // Orphan continuation, then a packet abandoned by a
        // new start, then a truncated packet at stream end.
        decoder.feed_triplet(true, 2, 0x41, 0x42, 0.0);
        decoder.feed_triplet(true, 3, 0x08, 0x21, 0.0); // declares 8 bytes
        decoder.feed_triplet(true, 3, 0x42, 0x22, 1.0); // abandons it
        decoder.feed_triplet(true, 2, 0x89, 0x01, 1.0); // completes DSW packet
        decoder.feed_triplet(true, 3, 0x08, 0x21, 2.0); // never completes
        assert!(decoder.malformed >= 2);
        let result = decoder.finish();
        assert!(result.cues.is_empty());
    }

    #[test]
    fn mutated_payloads_never_panic() {
        // Deterministic byte mutations of a valid CDP and
        // of raw triplet streams: framing validation drops
        // what it cannot prove, the decoder counts the
        // rest, and nothing panics or buffers without bound.
        let mut stream = define_window0(2, 32);
        stream.extend_from_slice(b"Mutate me");
        stream.extend([0x89, 0x01]);
        let valid = cdp(&stream_triplets(0, 1, &stream));
        let mut state = 0x1234_5678u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for round in 0..200 {
            let mut mutated = valid.clone();
            for _ in 0..(next() % 8 + 1) {
                let index = (next() as usize) % mutated.len();
                mutated[index] = next() as u8;
            }
            let mut decoder = Cea708Decoder::new();
            let _ = decoder.feed_ccdp_payload(&mutated, round as f64, 1.0);
            for triplet in mutated.chunks_exact(3) {
                decoder.feed_triplet(
                    triplet[0] & 0x04 != 0,
                    triplet[0] & 0x03,
                    triplet[1],
                    triplet[2],
                    round as f64,
                );
            }
            let _ = decoder.finish();
        }
        // Truncations of the valid packet at every length.
        for cut in 0..valid.len() {
            let mut decoder = Cea708Decoder::new();
            let _ = decoder.feed_ccdp_payload(&valid[..cut], 0.0, 1.0);
            let _ = decoder.finish();
        }
    }

    #[test]
    fn reset_and_toggle_and_clear() {
        let mut load = define_window0(1, 32);
        load.extend_from_slice(b"Shown");
        load.extend([0x89, 0x01]); // DSW
        let mut decoder = Cea708Decoder::new();
        feed_stream(&mut decoder, 0, 1, &load, 1.0);
        feed_stream(&mut decoder, 1, 1, &[0x8B, 0x01], 3.0); // TGW off
        feed_stream(&mut decoder, 2, 1, &[0x8B, 0x01], 4.0); // TGW on
        feed_stream(&mut decoder, 3, 1, &[0x8F], 6.0); // RST
        let result = decoder.finish();
        assert_eq!(
            result.cues,
            vec![
                (1.0, Some(3.0), "Shown".to_string()),
                (4.0, Some(6.0), "Shown".to_string()),
            ]
        );
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::test_fixtures::*;
    use super::*;
    #[test]
    fn proof2_nonfinite_timestamps_never_reach_cues() {
        let mut load = define_window0(1, 32);
        load[1] |= 0x20;
        load.extend_from_slice(b"Hi");
        let mut decoder = Cea708Decoder::new();
        for triplet in stream_triplets(0, 1, &load) {
            decoder.feed_triplet(true, triplet[0] & 0x03, triplet[1], triplet[2], f64::NAN);
        }
        for triplet in stream_triplets(1, 1, &[0x8A, 0x01]) {
            decoder.feed_triplet(true, triplet[0] & 0x03, triplet[1], triplet[2], 5.0);
        }
        let result = decoder.finish();
        assert_eq!(result.cues.len(), 1, "{:?}", result.cues);
        assert!(result.cues[0].0.is_finite() && result.cues[0].0 >= 0.0);
        assert_eq!(result.cues[0].1, Some(5.0));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn proof3_caption_cue_flood_is_capped_and_counted() {
        // Toggle one visible window: one cue per hide. The
        // service must cap retained cues and count excess.
        let mut decoder = Cea708Decoder::new();
        {
            let service = decoder.services.entry(1).or_default();
            let mut window = Window::new(1, 4);
            window.visible = true;
            window.rows[0][0] = 'A';
            service.windows[0] = Some(window);
            service.current = Some(0);
            for i in 0..=MAX_CAPTION_CUES {
                service.windows[0].as_mut().unwrap().visible = true;
                service.snapshot((2 * i) as f64);
                service.windows[0].as_mut().unwrap().visible = false;
                service.snapshot((2 * i + 1) as f64);
            }
        }
        let result = decoder.finish();
        assert_eq!(result.cues.len(), MAX_CAPTION_CUES);
        assert!(result.dropped_cues > 0, "excess cues counted");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::test_fixtures::*;
    use super::*;
    #[test]
    fn proof14_finish_malformed_counts_are_in_result() {
        // A DTVCC packet cut off by stream end is only
        // counted malformed inside finish; the result must
        // carry it (callers read counters before finish).
        let mut d = Cea708Decoder::new();
        // Type-3 start declaring a 10-byte packet, then end.
        d.feed_triplet(true, 3, 0x05, 0x20, 0.0);
        let result = d.finish();
        assert!(result.malformed >= 1, "truncated packet counted");
    }
    #[test]
    fn proof14_cdp_duplicate_ccdata_section_refused() {
        // Two ccdata sections: the second must not silently
        // overwrite (lose) the first section's triplets.
        let triplets = stream_triplets(0, 1, b"Hi");
        let mut packet = cdp(&triplets);
        // Rebuild with the ccdata section duplicated.
        let section_len = 2 + triplets.len() * 3;
        let section: Vec<u8> = packet[7..7 + section_len].to_vec();
        let mut rebuilt = packet[..7].to_vec();
        rebuilt.extend_from_slice(&section);
        rebuilt.extend_from_slice(&section);
        rebuilt.extend_from_slice(&[0x74, 0x00, 0x01]);
        let length = rebuilt.len() + 1;
        rebuilt[2] = length as u8;
        let sum = rebuilt.iter().fold(0u8, |s, b| s.wrapping_add(*b));
        rebuilt.push(0u8.wrapping_sub(sum));
        packet = rebuilt;
        let mut d = Cea708Decoder::new();
        assert!(
            d.feed_cdp(&packet, 0.0).is_err(),
            "duplicate ccdata section must refuse, not overwrite"
        );
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::test_fixtures::{a53, cdp};
    use super::*;
    #[test]
    fn proof30_a53_marker_bits_validated() {
        let mut d = Cea708Decoder::new();
        // Triplet marker bits 00000 instead of 11111.
        let payload = a53(&[[0x07, 0x00, 0x00]]);
        assert!(d.feed_a53_cc_data(&payload, 0.0).is_err());
        let mut d = Cea708Decoder::new();
        assert!(d.feed_cdp(&cdp(&[[0x07, 0x00, 0x00]]), 0.0).is_err());
    }
}
