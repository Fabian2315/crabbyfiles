//! CEA-608 closed-caption decoding for QuickTime `c608`
//! caption tracks (handler `clcp`), pure Rust.
//!
//! A `c608` sample is a sequence of atoms; the `cdat` atom
//! carries field-1 byte pairs (CC1/CC2) and `cdt2` field-2
//! pairs (CC3/CC4/XDS), one pair per video frame. The atom
//! walk lives in [`crate::mp4`]; this module is the caption
//! state machine the pairs feed, in presentation order.
//!
//! What is real here: the primary data channel of the field
//! fed in (CC1 from `cdat`, CC3 from a `cdt2`-only track),
//! parity masking, doubled-control-code suppression, the
//! 15x32 displayed/non-displayed memories, pop-on
//! (RCL/EOC/ENM/EDM), roll-up 2-4 rows (RU2-4/CR), paint-on
//! (RDC), preamble address codes (row + indent), mid-row
//! codes and flash-on as spacing attributes, tab offsets,
//! backspace/delete-to-end-of-row, and the basic (with its
//! nine substitutions), special (`11 30`-`11 3F`) and
//! extended Western European (`12`/`13 20`-`3F`, replacing
//! the fallback character before them) character sets.
//! Colour/italic/underline attributes are parsed for
//! positioning and then dropped: cues are plain text.
//!
//! Cue boundaries follow what a viewer saw: a pop-on cue
//! runs from its EOC to the EDM or next EOC that replaced
//! it; a roll-up screen is snapshotted at each CR (and at
//! EDM/stream end); a paint-on caption runs from its first
//! displayed character to its EDM/EOC. A caption still on
//! screen at stream end is emitted with an unknown end.
//!
//! What is not: the second data channel (CC2/CC4), XDS,
//! and text mode (TR/RTD content is not rendered as
//! captions) are counted and skipped, never merged into
//! the primary channel's cues. CEA-708 (`c708`/`ccdp`
//! Caption Distribution Packets) is a different decoder;
//! see [`crate::cea708`].

/// Rows/columns of the CEA-608 caption grid.
const ROWS: usize = 15;
const COLS: usize = 32;

/// One decoded caption: `(start_secs, end_secs, text)`.
/// `end_secs` is `None` when the caption was still
/// displayed at stream end (or its erase carried no usable
/// later timestamp).
pub(crate) type Cea608Cue = (f64, Option<f64>, String);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    PopOn,
    RollUp(usize),
    PaintOn,
    Text,
}

#[derive(Clone)]
struct Grid {
    cells: [[char; COLS]; ROWS],
}

impl Grid {
    fn new() -> Self {
        Self {
            cells: [[' '; COLS]; ROWS],
        }
    }
    fn clear(&mut self) {
        self.cells = [[' '; COLS]; ROWS];
    }
    /// Displayed text: non-empty rows, trimmed, top to
    /// bottom. Indent/positioning is not preserved in cue
    /// text (the cue sheet has no position model).
    fn text(&self) -> String {
        self.cells
            .iter()
            .map(|row| row.iter().collect::<String>().trim().to_string())
            .filter(|row| !row.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Retained-cue cap for one caption decoder: a flip-flop
/// caption stream (write/erase per frame) must not
/// accumulate cues without bound. Excess cues are dropped
/// (first wins) and counted in `dropped_cues`.
pub(crate) const MAX_CAPTION_CUES: usize = 200_000;

/// Result of [`Cea608Decoder::finish`]: cues plus every
/// skip/drop counter, including a drop caused by the
/// finish flush itself (a still-displayed caption past
/// the cue cap), which a counter read before finishing
/// would miss.
pub(crate) struct Cea608Result {
    pub(crate) cues: Vec<Cea608Cue>,
    pub(crate) dropped_cues: usize,
    pub(crate) skipped_channel2: usize,
    pub(crate) skipped_other: usize,
}

/// Stateful CEA-608 decoder for one caption channel.
/// Feed byte pairs with their presentation times via
/// [`Cea608Decoder::feed_pair`], then
/// [`Cea608Decoder::finish`].
pub(crate) struct Cea608Decoder {
    displayed: Grid,
    hidden: Grid,
    mode: Mode,
    /// Cursor in the write memory (hidden for pop-on,
    /// displayed otherwise), 0-based row/column.
    row: usize,
    col: usize,
    /// Roll-up base (bottom) row, set by PAC; row 15
    /// (index 14) until a PAC says otherwise.
    base_row: usize,
    /// When the current displayed text first appeared.
    displayed_since: Option<f64>,
    cues: Vec<Cea608Cue>,
    /// Last primary-channel control pair, for doubled-code
    /// suppression (encoders send control codes twice).
    last_control: Option<(u8, u8)>,
    /// Last cell written, so an extended character can
    /// replace its fallback predecessor.
    last_write: Option<(bool, usize, usize)>,
    /// Last usable presentation time; non-finite/negative
    /// stamps reuse it so cues never carry NaN/inf times.
    last_time: f64,
    /// Pairs skipped because they belong to the second
    /// data channel (CC2/CC4).
    pub(crate) skipped_channel2: usize,
    /// Pairs skipped as XDS / text-mode / unrecognised
    /// control data.
    pub(crate) skipped_other: usize,
    /// Cues dropped past [`MAX_CAPTION_CUES`].
    pub(crate) dropped_cues: usize,
}

impl Default for Cea608Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Cea608Decoder {
    pub(crate) fn new() -> Self {
        Self {
            displayed: Grid::new(),
            hidden: Grid::new(),
            mode: Mode::PopOn,
            row: ROWS - 1,
            col: 0,
            base_row: ROWS - 1,
            displayed_since: None,
            cues: Vec::new(),
            last_control: None,
            last_write: None,
            last_time: 0.0,
            skipped_channel2: 0,
            skipped_other: 0,
            dropped_cues: 0,
        }
    }

    /// Feed one byte pair (parity bits may be set; they are
    /// masked) at presentation time `time_secs`.
    pub(crate) fn feed_pair(&mut self, b1: u8, b2: u8, time_secs: f64) {
        let time_secs = if time_secs.is_finite() && time_secs >= 0.0 {
            self.last_time = time_secs;
            time_secs
        } else {
            self.last_time
        };
        let c1 = b1 & 0x7F;
        let c2 = b2 & 0x7F;
        if c1 == 0 && c2 == 0 {
            return; // padding pair
        }
        if c1 < 0x10 {
            // XDS (field 2) or stray control data; never
            // caption text on the primary channel.
            self.skipped_other += 1;
            return;
        }
        if c1 >= 0x20 {
            // Basic characters, one or two per pair.
            self.last_control = None;
            self.write_char(basic_char(c1), time_secs);
            if c2 >= 0x20 {
                self.write_char(basic_char(c2), time_secs);
            } else if c2 != 0 {
                // A control byte in the second slot is not
                // padding: count it, never silently drop it.
                self.skipped_other += 1;
            }
            return;
        }
        // Control range 0x10..=0x1F; bit 3 is the data
        // channel. Only channel 1 is decoded.
        if c1 & 0x08 != 0 {
            self.skipped_channel2 += 1;
            return;
        }
        // Character codes in the control range are not
        // doubled by encoders, so they bypass suppression:
        // two identical special characters are two glyphs.
        if c1 == 0x11 && (0x30..=0x3F).contains(&c2) {
            self.last_control = None;
            self.write_char(special_char(c2), time_secs);
            return;
        }
        if (c1 == 0x12 || c1 == 0x13) && (0x20..=0x3F).contains(&c2) {
            self.last_control = None;
            self.write_extended(extended_char(c1, c2), time_secs);
            return;
        }
        if self.last_control == Some((c1, c2)) {
            return; // doubled control code
        }
        self.last_control = Some((c1, c2));
        if c1 == 0x11 && (0x20..=0x2F).contains(&c2) {
            // Mid-row code: colour/italic/underline change,
            // rendered as the spacing attribute it is. The
            // spacing cell is not a fallback character, so a
            // following extended char writes at the cursor.
            self.write_char(' ', time_secs);
            self.last_write = None;
        } else if (c1 == 0x14 || c1 == 0x15) && (0x20..=0x2F).contains(&c2) {
            // ENM/EDM/EOC/BS/DER/mode changes erase, swap or
            // move past the fallback cell: an extended char
            // after any misc control must not resurrect or
            // corrupt the cell written before it.
            self.last_write = None;
            self.misc_control(c2, time_secs);
        } else if c1 == 0x17 && (0x21..=0x23).contains(&c2) {
            // Tab offset 1-3 columns; cursor moved away from
            // the fallback cell.
            self.last_write = None;
            self.col = (self.col + (c2 - 0x20) as usize).min(COLS - 1);
        } else if (0x40..=0x7F).contains(&c2) && !(c1 == 0x10 && c2 >= 0x60) {
            self.preamble_address(c1, c2);
        } else {
            self.skipped_other += 1;
        }
    }

    /// End of stream: emit a caption still on screen with
    /// an unknown end, and return every decoded cue in
    /// display order.
    pub(crate) fn finish(mut self) -> Cea608Result {
        self.flush_displayed(None);
        Cea608Result {
            cues: self.cues,
            dropped_cues: self.dropped_cues,
            skipped_channel2: self.skipped_channel2,
            skipped_other: self.skipped_other,
        }
    }

    fn write_target_is_displayed(&self) -> bool {
        self.mode != Mode::PopOn
    }

    fn write_char(&mut self, ch: char, time_secs: f64) {
        if self.mode == Mode::Text {
            self.skipped_other += 1;
            return;
        }
        let displayed = self.write_target_is_displayed();
        let grid = if displayed {
            &mut self.displayed
        } else {
            &mut self.hidden
        };
        grid.cells[self.row][self.col] = ch;
        self.last_write = Some((displayed, self.row, self.col));
        if displayed && ch != ' ' && self.displayed_since.is_none() {
            self.displayed_since = Some(time_secs);
        }
        if displayed && ch == ' ' && self.displayed.text().is_empty() {
            // The last visible character was overwritten:
            // the next caption starts when it appears, not
            // when the erased one did.
            self.displayed_since = None;
        }
        if self.col + 1 < COLS {
            self.col += 1;
        }
    }

    fn write_extended(&mut self, ch: char, time_secs: f64) {
        if self.mode == Mode::Text {
            self.skipped_other += 1;
            return;
        }
        // An extended character replaces the fallback basic
        // character transmitted immediately before it; the
        // cursor does not advance again.
        if let Some((displayed, row, col)) = self.last_write {
            if displayed == self.write_target_is_displayed() {
                let grid = if displayed {
                    &mut self.displayed
                } else {
                    &mut self.hidden
                };
                grid.cells[row][col] = ch;
                if displayed && ch != ' ' && self.displayed_since.is_none() {
                    self.displayed_since = Some(time_secs);
                }
                if displayed && ch == ' ' && self.displayed.text().is_empty() {
                    self.displayed_since = None;
                }
                return;
            }
        }
        self.write_char(ch, time_secs);
    }

    /// Emit the currently displayed text as a cue ending at
    /// `end` (`None` = still displayed / unknown end).
    fn flush_displayed(&mut self, end: Option<f64>) {
        let text = self.displayed.text();
        if text.is_empty() {
            return;
        }
        let Some(start) = self.displayed_since else {
            return;
        };
        // An erase stamped no later than the display start
        // (zero-duration sample) states no usable end.
        let end = end.filter(|end| *end > start);
        if self.cues.len() >= MAX_CAPTION_CUES {
            self.dropped_cues += 1;
            return;
        }
        self.cues.push((start, end, text));
    }

    fn misc_control(&mut self, code: u8, time_secs: f64) {
        match code {
            0x20 => self.mode = Mode::PopOn, // RCL
            0x21 => {
                // BS: step back and erase that cell.
                self.col = self.col.saturating_sub(1);
                let (row, col) = (self.row, self.col);
                if self.write_target_is_displayed() {
                    self.displayed.cells[row][col] = ' ';
                    if self.displayed.text().is_empty() {
                        self.displayed_since = None;
                    }
                } else {
                    self.hidden.cells[row][col] = ' ';
                }
            }
            0x24 => {
                // DER: delete to end of row.
                let (row, col) = (self.row, self.col);
                let grid = if self.write_target_is_displayed() {
                    &mut self.displayed
                } else {
                    &mut self.hidden
                };
                for cell in &mut grid.cells[row][col..] {
                    *cell = ' ';
                }
                if self.write_target_is_displayed() && self.displayed.text().is_empty() {
                    self.displayed_since = None;
                }
            }
            0x25..=0x27 => {
                // RU2/RU3/RU4: roll-up with 2/3/4 rows.
                self.mode = Mode::RollUp((code - 0x23) as usize);
                self.base_row = self.row;
                if self.displayed_since.is_none() && !self.displayed.text().is_empty() {
                    self.displayed_since = Some(time_secs);
                }
            }
            0x28 => {
                self.write_char(' ', time_secs); // FON: spacing attribute
                self.last_write = None;
            }
            0x29 => {
                // RDC: paint-on, writing straight to screen.
                self.mode = Mode::PaintOn;
                if self.displayed_since.is_none() && !self.displayed.text().is_empty() {
                    self.displayed_since = Some(time_secs);
                }
            }
            0x2A | 0x2B => {
                // TR/RTD: text mode replaces caption display;
                // its content is not rendered as captions.
                if self.mode != Mode::Text {
                    self.flush_displayed(Some(time_secs));
                    self.displayed.clear();
                    self.displayed_since = None;
                }
                self.mode = Mode::Text;
            }
            0x2C => {
                // EDM: erase displayed memory.
                self.flush_displayed(Some(time_secs));
                self.displayed.clear();
                self.displayed_since = None;
            }
            0x2D => self.carriage_return(time_secs), // CR
            0x2E => self.hidden.clear(),             // ENM
            0x2F => {
                // EOC: swap memories, forcing pop-on.
                self.flush_displayed(Some(time_secs));
                std::mem::swap(&mut self.displayed, &mut self.hidden);
                self.mode = Mode::PopOn;
                self.displayed_since = (!self.displayed.text().is_empty()).then_some(time_secs);
            }
            // 0x22/0x23 AOF/AON are reserved.
            _ => self.skipped_other += 1,
        }
    }

    fn carriage_return(&mut self, time_secs: f64) {
        let Mode::RollUp(rows) = self.mode else {
            return; // CR only scrolls roll-up (and text) windows
        };
        // Snapshot the screen the viewer saw up to the CR,
        // then scroll the roll-up window up one row.
        self.flush_displayed(Some(time_secs));
        let top = self.base_row + 1 - rows.min(self.base_row + 1);
        for row in top..self.base_row {
            self.displayed.cells[row] = self.displayed.cells[row + 1];
        }
        self.displayed.cells[self.base_row] = [' '; COLS];
        self.row = self.base_row;
        self.col = 0;
        self.last_write = None;
        self.displayed_since = (!self.displayed.text().is_empty()).then_some(time_secs);
    }

    fn preamble_address(&mut self, c1: u8, c2: u8) {
        // Row by first byte (0x10..=0x17) and the second
        // byte's 0x20 bit; 0x10 addresses row 11 either way
        // (its 0x60.. form is rejected by the caller).
        const PAC_ROWS: [[usize; 2]; 8] = [
            [10, 10],
            [0, 1],
            [2, 3],
            [11, 12],
            [13, 14],
            [4, 5],
            [6, 7],
            [8, 9],
        ];
        let row = PAC_ROWS[(c1 - 0x10) as usize][usize::from(c2 & 0x20 != 0)];
        // Attribute field: 0-7 colour/italics (cursor to
        // column 0), 8-15 indent 0/4/.../28.
        let attribute = (c2 >> 1) & 0x0F;
        let col = if attribute >= 8 {
            ((attribute - 8) * 4) as usize
        } else {
            0
        };
        self.row = row;
        self.col = col.min(COLS - 1);
        if matches!(self.mode, Mode::RollUp(_)) {
            self.base_row = row;
        }
        self.last_write = None;
    }
}

/// Basic character set: ASCII with nine substitutions.
fn basic_char(code: u8) -> char {
    match code {
        0x2A => 'á',
        0x5C => 'é',
        0x5E => 'í',
        0x5F => 'ó',
        0x60 => 'ú',
        0x7B => 'ç',
        0x7C => '÷',
        0x7D => 'Ñ',
        0x7E => 'ñ',
        0x7F => '█',
        _ => code as char,
    }
}

/// Special characters (`11 30`-`11 3F`); `11 39` is the
/// transparent space, rendered as a space.
fn special_char(code: u8) -> char {
    const SPECIAL: [char; 16] = [
        '®', '°', '½', '¿', '™', '¢', '£', '♪', 'à', ' ', 'è', 'â', 'ê', 'î', 'ô', 'û',
    ];
    SPECIAL[(code - 0x30) as usize]
}

/// Extended Western European sets (`12`/`13 20`-`3F`).
fn extended_char(c1: u8, code: u8) -> char {
    const EXTENDED_12: [char; 32] = [
        'Á', 'É', 'Ó', 'Ú', 'Ü', 'ü', '‘', '¡', '*', '’', '—', '©', '℠', '•', '“', '”', 'À', 'Â',
        'Ç', 'È', 'Ê', 'Ë', 'ë', 'Î', 'Ï', 'ï', 'Ô', 'Ù', 'ù', 'Û', '«', '»',
    ];
    const EXTENDED_13: [char; 32] = [
        'Ã', 'ã', 'Í', 'Ì', 'ì', 'Ò', 'ò', 'Õ', 'õ', '{', '}', '\\', '^', '_', '|', '∼', 'Ä', 'ä',
        'Ö', 'ö', 'ß', '¥', '¤', '¦', 'Å', 'å', 'Ø', 'ø', '┌', '┐', '└', '┘',
    ];
    let set = if c1 == 0x12 {
        &EXTENDED_12
    } else {
        &EXTENDED_13
    };
    set[(code - 0x20) as usize]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feed pairs one second apart starting at t=0 unless a
    /// test states its own times.
    fn decode(pairs: &[(u8, u8)]) -> Vec<Cea608Cue> {
        let mut decoder = Cea608Decoder::new();
        for (i, (b1, b2)) in pairs.iter().enumerate() {
            decoder.feed_pair(*b1, *b2, i as f64);
        }
        decoder.finish().cues
    }

    fn text_pairs(text: &str) -> Vec<(u8, u8)> {
        let bytes = text.as_bytes();
        let mut pairs: Vec<(u8, u8)> = bytes
            .chunks(2)
            .map(|chunk| (chunk[0], *chunk.get(1).unwrap_or(&0x20)))
            .collect();
        if text.len() % 2 == 1 {
            // The padding space above would be written; use
            // a NUL second byte instead (ignored on decode).
            let last = pairs.len() - 1;
            pairs[last].1 = 0;
        }
        pairs
    }

    #[test]
    fn pop_on_cue_runs_eoc_to_edm_with_doubled_controls() {
        // RCL, PAC row 15 indent 0 (14 70), "Hello", EOC,
        // padding, EDM. Control codes doubled as encoders
        // send them; parity bits set on the text.
        let mut pairs = vec![(0x94, 0x20), (0x94, 0x20), (0x14, 0x70), (0x14, 0x70)];
        pairs.extend(
            text_pairs("Hello")
                .iter()
                .map(|(a, b)| (a | 0x80, b | 0x80)),
        );
        pairs.extend([
            (0x94, 0x2F),
            (0x94, 0x2F),
            (0x80, 0x80),
            (0x94, 0x2C),
            (0x94, 0x2C),
        ]);
        let cues = decode(&pairs);
        // EOC is pair 7, EDM pair 10.
        assert_eq!(cues, vec![(7.0, Some(10.0), "Hello".to_string())]);
    }

    #[test]
    fn pop_on_second_caption_replaces_first_at_eoc() {
        let mut pairs = vec![(0x14, 0x2E), (0x14, 0x20), (0x14, 0x70)];
        pairs.extend(text_pairs("First"));
        pairs.push((0x14, 0x2F)); // EOC at 6
        pairs.extend([(0x14, 0x2E), (0x14, 0x20), (0x14, 0x70)]);
        pairs.extend(text_pairs("Second"));
        pairs.push((0x14, 0x2F)); // EOC at 13
        let cues = decode(&pairs);
        assert_eq!(
            cues,
            vec![
                (6.0, Some(13.0), "First".to_string()),
                (13.0, None, "Second".to_string()),
            ]
        );
    }

    #[test]
    fn roll_up_snapshots_at_each_cr() {
        // RU2, PAC row 15, "One", CR, "Two", CR, EDM.
        let mut pairs = vec![(0x14, 0x25), (0x14, 0x70)];
        pairs.extend(text_pairs("One")); // pairs 2-3
        pairs.push((0x14, 0x2D)); // CR at 4
        pairs.extend(text_pairs("Two")); // pairs 5-6
        pairs.push((0x14, 0x2D)); // CR at 7
        pairs.push((0x14, 0x2C)); // EDM at 8
        let cues = decode(&pairs);
        assert_eq!(
            cues,
            vec![
                (2.0, Some(4.0), "One".to_string()),
                (4.0, Some(7.0), "One\nTwo".to_string()),
                (7.0, Some(8.0), "Two".to_string()),
            ]
        );
    }

    #[test]
    fn paint_on_and_character_sets() {
        // RDC, PAC row 15, basic substitution á (2A),
        // special ♪ (11 37) twice (not deduped), extended
        // Á replacing fallback A (41 then 12 20), mid-row
        // spacing, tab offset, backspace correction.
        let pairs = [
            (0x14, 0x29),
            (0x14, 0x70),
            (0x2A, 0x20),
            (0x11, 0x37),
            (0x11, 0x37),
            (0x20, b'A'),
            (0x12, 0x20),
            (0x11, 0x20), // mid-row white: spacing
            (0x17, 0x21), // tab +1
            (b'X', b'Y'),
            (0x14, 0x21), // BS erases Y
            (b'Z', 0x00),
            (0x14, 0x2C), // EDM at 12
        ];
        let cues = decode(&pairs);
        assert_eq!(cues.len(), 1, "{cues:?}");
        assert_eq!(cues[0].0, 2.0);
        assert_eq!(cues[0].1, Some(12.0));
        assert_eq!(cues[0].2, "á ♪♪ Á  XZ");
    }

    #[test]
    fn channel2_and_xds_are_skipped_not_merged() {
        let mut decoder = Cea608Decoder::new();
        // CC2 pop-on attempt (1C 20 / 1C 2F) and an XDS
        // pair must not touch the CC1 screen.
        for (i, pair) in [(0x1C, 0x20), (b'N', b'o'), (0x1C, 0x2F), (0x01, 0x03)]
            .iter()
            .enumerate()
        {
            decoder.feed_pair(pair.0, pair.1, i as f64);
        }
        assert_eq!(decoder.skipped_channel2, 2);
        assert_eq!(decoder.skipped_other, 1);
        // The 'No' basic text went to hidden pop-on memory
        // and was never displayed.
        assert!(decoder.finish().cues.is_empty());
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    #[test]
    fn proof2_extended_after_enm_does_not_resurrect_erased_cell() {
        // XYAB written, ENM erases hidden memory, extended Á must
        // land at the cursor (col 4), not replace erased B (col 3).
        let mut d = Cea608Decoder::new();
        let pairs = [
            (0x14, 0x20),
            (0x14, 0x70),
            (b'X', b'Y'),
            (b'A', b'B'),
            (0x14, 0x2E),
            (0x12, 0x20),
            (0x14, 0x70),
            (b'Z', 0),
            (0x14, 0x2F),
        ];
        for (i, (a, b)) in pairs.iter().enumerate() {
            d.feed_pair(*a, *b, i as f64);
        }
        let cues = d.finish().cues;
        assert_eq!(cues.len(), 1, "{cues:?}");
        assert_eq!(cues[0].2, "Z   Á", "{cues:?}");
    }
    #[test]
    fn proof2_extended_after_tab_writes_at_cursor() {
        let mut d = Cea608Decoder::new();
        // RDC, PAC, A, tab+3, extended Á, B, EDM
        let pairs = [
            (0x14, 0x29),
            (0x14, 0x70),
            (b'A', 0),
            (0x17, 0x23),
            (0x12, 0x20),
            (b'B', 0),
            (0x14, 0x2C),
        ];
        for (i, (a, b)) in pairs.iter().enumerate() {
            d.feed_pair(*a, *b, i as f64);
        }
        let cues = d.finish().cues;
        assert_eq!(cues.len(), 1, "{cues:?}");
        assert_eq!(cues[0].2, "A   ÁB", "{cues:?}");
    }
    #[test]
    fn proof2_nonfinite_timestamps_never_reach_cues() {
        let mut d = Cea608Decoder::new();
        d.feed_pair(0x14, 0x29, f64::NAN);
        d.feed_pair(0x14, 0x70, f64::NAN);
        d.feed_pair(b'H', b'i', f64::NAN);
        d.feed_pair(0x14, 0x2C, f64::INFINITY);
        let cues = d.finish().cues;
        assert_eq!(cues.len(), 1, "{cues:?}");
        assert!(cues[0].0.is_finite() && cues[0].0 >= 0.0);
        assert!(cues[0]
            .1
            .map(|e| e.is_finite() && e > cues[0].0)
            .unwrap_or(true));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn proof3_caption_cue_flood_is_capped_and_counted() {
        // Paint-on flip-flop: one cue per write+erase pair.
        // The decoder must cap retained cues and count the
        // excess instead of accumulating without bound.
        let mut d = Cea608Decoder::new();
        d.feed_pair(0x14, 0x29, 0.0); // RDC paint-on
        d.feed_pair(0x14, 0x70, 0.0); // PAC row 15
        for i in 0..=MAX_CAPTION_CUES {
            d.feed_pair(b'A', 0, (2 * i) as f64);
            d.feed_pair(0x14, 0x2C, (2 * i + 1) as f64); // EDM
        }
        assert!(d.dropped_cues > 0, "excess cues counted");
        let cues = d.finish().cues;
        assert_eq!(cues.len(), MAX_CAPTION_CUES);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_erased_paint_on_caption_restarts_clock() {
        // Paint-on "A" at t=1, backspace erases it, "B" at
        // t=5: B's cue starts at 5, not at A's appearance.
        let mut d = Cea608Decoder::new();
        d.feed_pair(0x14, 0x29, 0.0); // RDC paint-on
        d.feed_pair(0x14, 0x70, 0.0); // PAC row 15 col 0
        d.feed_pair(b'A', 0, 1.0);
        d.feed_pair(0x14, 0x21, 2.0); // BS erases A
        d.feed_pair(b'B', 0, 5.0);
        d.feed_pair(0x14, 0x2C, 6.0); // EDM
        let result = d.finish();
        assert_eq!(result.cues, vec![(5.0, Some(6.0), "B".to_string())]);
    }
    #[test]
    fn proof14_finish_flush_drop_is_counted_in_result() {
        // A caption still displayed at stream end past the
        // cue cap is dropped by finish itself; that drop
        // must be in the returned result, not lost because
        // the caller read the counter before finishing.
        let mut d = Cea608Decoder::new();
        d.cues = vec![(0.0, Some(1.0), "x".to_string()); MAX_CAPTION_CUES];
        d.feed_pair(0x14, 0x29, 2.0);
        d.feed_pair(0x14, 0x70, 2.0);
        d.feed_pair(b'A', 0, 3.0);
        let result = d.finish();
        assert_eq!(result.cues.len(), MAX_CAPTION_CUES);
        assert_eq!(result.dropped_cues, 1);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_basic_pair_control_second_byte_is_counted() {
        let mut d = Cea608Decoder::new();
        d.feed_pair(b'A', 0x14, 0.0);
        d.feed_pair(b'B', 0x00, 1.0);
        let r = d.finish();
        assert_eq!(r.skipped_other, 1, "control byte silently dropped");
    }
}
