//! Linear-framebuffer text console (GOP).
//!
//! Deliberately minimal: a 5x7 bitmap font (uppercase only; lowercase
//! is folded to uppercase), integer scaling, wrapping, and scrolling
//! by copying pixel rows. This is a boot console, not a terminal: no
//! ANSI escapes, no cursor addressing, no Unicode. The real text
//! stack (shaping, fonts, the Crabby UI engine) is userspace work
//! that sits on top of a GPU driver that does not exist yet; see
//! `../../docs/DRIVERS.md`.
//!
//! The console operates on a `&mut [u32]` pixel slice supplied by the
//! caller, which is what makes it host-testable: tests render into a
//! heap-free stack array and assert on pixels. The boot crate builds
//! that slice from the GOP framebuffer address (the one unsafe step,
//! quarantined there).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// GOP format 0: bytes R,G,B,X -> u32 0xXXBBGGRR on little-endian.
    Rgbx,
    /// GOP format 1: bytes B,G,R,X -> u32 0xXXRRGGBB on little-endian.
    Bgrx,
}

impl PixelFormat {
    pub fn from_gop(v: u32) -> Option<Self> {
        match v {
            0 => Some(PixelFormat::Rgbx),
            1 => Some(PixelFormat::Bgrx),
            _ => None, // bitmask / BltOnly: unsupported, serial-only boot
        }
    }

    pub fn pack(&self, r: u8, g: u8, b: u8) -> u32 {
        match self {
            PixelFormat::Rgbx => (b as u32) << 16 | (g as u32) << 8 | r as u32,
            PixelFormat::Bgrx => (r as u32) << 16 | (g as u32) << 8 | b as u32,
        }
    }
}

pub const GLYPH_W: usize = 5;
pub const GLYPH_H: usize = 7;
/// Character cell size in glyph units, including 1px spacing.
pub const CELL_W: usize = GLYPH_W + 1;
pub const CELL_H: usize = GLYPH_H + 2;

pub struct FramebufferConsole<'a> {
    pixels: &'a mut [u32],
    width: usize,
    height: usize,
    stride: usize,
    scale: usize,
    fg: u32,
    bg: u32,
    col: usize,
    row: usize,
}

impl<'a> FramebufferConsole<'a> {
    /// `pixels.len()` must be at least `stride * height`; extra is
    /// ignored. Returns `None` on impossible geometry instead of
    /// panicking, because early boot has nowhere to panic *to*.
    pub fn new(
        pixels: &'a mut [u32],
        width: usize,
        height: usize,
        stride: usize,
        format: PixelFormat,
    ) -> Option<Self> {
        if width == 0 || height == 0 || stride < width {
            return None;
        }
        if pixels.len() < stride.checked_mul(height)? {
            return None;
        }
        // Pick a scale that keeps text readable on both 800x600 QEMU
        // defaults and 4K panels: aim for ~100 columns.
        let scale = (width / (CELL_W * 100)).clamp(1, 4);
        let fg = format.pack(0xE8, 0xE8, 0xE8);
        let bg = format.pack(0x10, 0x14, 0x1A);
        let mut c = FramebufferConsole {
            pixels,
            width,
            height,
            stride,
            scale,
            fg,
            bg,
            col: 0,
            row: 0,
        };
        if c.cols() == 0 || c.rows() == 0 {
            return None; // geometry that draws nothing is not a console
        }
        c.clear();
        Some(c)
    }

    pub fn cols(&self) -> usize {
        self.width / (CELL_W * self.scale)
    }
    pub fn rows(&self) -> usize {
        self.height / (CELL_H * self.scale)
    }
    pub fn scale(&self) -> usize {
        self.scale
    }

    pub fn clear(&mut self) {
        for y in 0..self.height {
            // Whole stride, not just the visible width: stride
            // padding is framebuffer memory, and firmware
            // pixels left there survive into any full-stride
            // readback.
            let row = &mut self.pixels[y * self.stride..y * self.stride + self.stride];
            row.fill(self.bg);
        }
        self.col = 0;
        self.row = 0;
    }

    fn put_pixel(&mut self, x: usize, y: usize, color: u32) {
        if x < self.width && y < self.height {
            self.pixels[y * self.stride + x] = color;
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        for dy in 0..h {
            for dx in 0..w {
                self.put_pixel(x + dx, y + dy, color);
            }
        }
    }

    fn draw_char_at(&mut self, ch: char, col: usize, row: usize) {
        let glyph = glyph(ch);
        let x0 = col * CELL_W * self.scale;
        let y0 = row * CELL_H * self.scale;
        // Paint the whole cell background first so overwriting (after
        // scroll/wrap) never leaves ghost pixels.
        self.fill_rect(x0, y0, CELL_W * self.scale, CELL_H * self.scale, self.bg);
        for (gy, line) in glyph.iter().enumerate() {
            for (gx, px) in line.bytes().enumerate() {
                if px == b'#' {
                    self.fill_rect(
                        x0 + gx * self.scale,
                        y0 + gy * self.scale,
                        self.scale,
                        self.scale,
                        self.fg,
                    );
                }
            }
        }
    }

    /// Scroll by `rows` text rows in one copy. Per-newline
    /// scrolling made a run of N newlines at the bottom row cost
    /// N whole-framebuffer copies — unbounded log text could hang
    /// the console; a run now costs one copy regardless of length.
    fn scroll_up_rows(&mut self, rows: usize) {
        let cell_h = CELL_H * self.scale;
        if rows == 0 {
            return;
        }
        if self.height <= cell_h || rows >= self.rows().max(1) {
            self.clear();
            return;
        }
        let shift = rows * cell_h;
        let src = shift * self.stride;
        let len = (self.height - shift) * self.stride;
        self.pixels.copy_within(src..src + len, 0);
        for y in (self.height - shift)..self.height {
            let row = &mut self.pixels[y * self.stride..y * self.stride + self.stride];
            row.fill(self.bg);
        }
    }

    fn newline(&mut self) {
        self.newlines(1);
    }

    fn newlines(&mut self, n: usize) {
        self.col = 0;
        let rows = self.rows().max(1);
        let advance = (rows - 1).saturating_sub(self.row);
        if n <= advance {
            self.row += n;
        } else {
            self.scroll_up_rows(n - advance);
            self.row = rows - 1;
        }
    }

    pub fn write_char(&mut self, ch: char) {
        match ch {
            '\n' => self.newline(),
            '\r' => self.col = 0,
            '\t' => {
                // Bounded: filling spaces toward a tab stop past
                // the last column used to wrap col to 0 and loop
                // forever (and on a 0-column console write_char
                // never advances col at all). Advance to the tab
                // stop, or to the next line if it is off-screen.
                if self.cols() == 0 || self.rows() == 0 {
                    return;
                }
                let next = (self.col / 8 + 1) * 8;
                if next >= self.cols() {
                    self.newline();
                } else {
                    while self.col < next {
                        self.write_char(' ');
                    }
                }
            }
            // Backspace/DEL erase the previous cell; other C0
            // controls (ESC, BEL, NUL, ...) are ignored rather
            // than rendered as '?' glyphs that shift the line.
            '\u{8}' | '\u{7f}' => {
                if self.col > 0 {
                    self.col -= 1;
                    self.draw_char_at(' ', self.col, self.row);
                }
            }
            c if c.is_control() => {}
            c => {
                if self.cols() == 0 || self.rows() == 0 {
                    return;
                }
                if self.col >= self.cols() {
                    self.newline();
                }
                self.draw_char_at(c, self.col, self.row);
                self.col += 1;
            }
        }
    }

    pub fn write_str(&mut self, s: &str) {
        // Coalesce newline runs into one batched scroll (see
        // scroll_up_rows); every other char is per-char as before.
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\n' {
                let mut n = 1usize;
                while chars.peek() == Some(&'\n') {
                    chars.next();
                    n += 1;
                }
                self.newlines(n);
            } else {
                self.write_char(ch);
            }
        }
    }
}

impl core::fmt::Write for FramebufferConsole<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        FramebufferConsole::write_str(self, s);
        Ok(())
    }
}

/// 5x7 glyphs, `#` = lit pixel. Lowercase folds to uppercase;
/// anything unknown renders as `?`. Hand-drawn for this prototype
/// (no font license encumbrance, no external asset).
fn glyph(ch: char) -> [&'static str; GLYPH_H] {
    match ch.to_ascii_uppercase() {
        'A' => [
            " ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #",
        ],
        'B' => [
            "#### ", "#   #", "#   #", "#### ", "#   #", "#   #", "#### ",
        ],
        'C' => [
            " ####", "#    ", "#    ", "#    ", "#    ", "#    ", " ####",
        ],
        'D' => [
            "###  ", "#  # ", "#   #", "#   #", "#   #", "#  # ", "###  ",
        ],
        'E' => [
            "#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#####",
        ],
        'F' => [
            "#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#    ",
        ],
        'G' => [
            " ####", "#    ", "#    ", "#  ##", "#   #", "#   #", " ### ",
        ],
        'H' => [
            "#   #", "#   #", "#   #", "#####", "#   #", "#   #", "#   #",
        ],
        'I' => [
            "#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####",
        ],
        'J' => [
            "#####", "    #", "    #", "    #", "    #", "#   #", " ### ",
        ],
        'K' => [
            "#   #", "#  # ", "# #  ", "##   ", "# #  ", "#  # ", "#   #",
        ],
        'L' => [
            "#    ", "#    ", "#    ", "#    ", "#    ", "#    ", "#####",
        ],
        'M' => [
            "#   #", "## ##", "# # #", "# # #", "#   #", "#   #", "#   #",
        ],
        'N' => [
            "#   #", "##  #", "# # #", "#  ##", "#   #", "#   #", "#   #",
        ],
        'O' => [
            " ### ", "#   #", "#   #", "#   #", "#   #", "#   #", " ### ",
        ],
        'P' => [
            "#### ", "#   #", "#   #", "#### ", "#    ", "#    ", "#    ",
        ],
        'Q' => [
            " ### ", "#   #", "#   #", "#   #", "# # #", "#  # ", " ## #",
        ],
        'R' => [
            "#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #",
        ],
        'S' => [
            " ####", "#    ", "#    ", " ### ", "    #", "    #", "#### ",
        ],
        'T' => [
            "#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ",
        ],
        'U' => [
            "#   #", "#   #", "#   #", "#   #", "#   #", "#   #", " ### ",
        ],
        'V' => [
            "#   #", "#   #", "#   #", "#   #", "#   #", " # # ", "  #  ",
        ],
        'W' => [
            "#   #", "#   #", "#   #", "# # #", "# # #", "## ##", "#   #",
        ],
        'X' => [
            "#   #", " # # ", "  #  ", "  #  ", "  #  ", " # # ", "#   #",
        ],
        'Y' => [
            "#   #", "#   #", " # # ", "  #  ", "  #  ", "  #  ", "  #  ",
        ],
        'Z' => [
            "#####", "    #", "   # ", "  #  ", " #   ", "#    ", "#####",
        ],
        '0' => [
            " ### ", "#  ##", "# # #", "##  #", "#   #", "#   #", " ### ",
        ],
        '1' => [
            "  #  ", " ##  ", "# #  ", "  #  ", "  #  ", "  #  ", "#####",
        ],
        '2' => [
            " ### ", "#   #", "    #", "   # ", "  #  ", " #   ", "#####",
        ],
        '3' => [
            "#####", "   # ", "  #  ", "   # ", "    #", "#   #", " ### ",
        ],
        '4' => [
            "   # ", "  ## ", " # # ", "#  # ", "#####", "   # ", "   # ",
        ],
        '5' => [
            "#####", "#    ", "#### ", "    #", "    #", "#   #", " ### ",
        ],
        '6' => [
            " ### ", "#    ", "#    ", "#### ", "#   #", "#   #", " ### ",
        ],
        '7' => [
            "#####", "    #", "   # ", "  #  ", "  #  ", "  #  ", "  #  ",
        ],
        '8' => [
            " ### ", "#   #", "#   #", " ### ", "#   #", "#   #", " ### ",
        ],
        '9' => [
            " ### ", "#   #", "#   #", " ####", "    #", "    #", " ### ",
        ],
        ' ' => [
            "     ", "     ", "     ", "     ", "     ", "     ", "     ",
        ],
        '.' => [
            "     ", "     ", "     ", "     ", "     ", " ##  ", " ##  ",
        ],
        ',' => [
            "     ", "     ", "     ", "     ", " ##  ", " ##  ", "#    ",
        ],
        ':' => [
            "     ", " ##  ", " ##  ", "     ", " ##  ", " ##  ", "     ",
        ],
        ';' => [
            "     ", " ##  ", " ##  ", "     ", " ##  ", " ##  ", "#    ",
        ],
        '!' => [
            "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "     ", "  #  ",
        ],
        '?' => [
            " ### ", "#   #", "    #", "   # ", "  #  ", "     ", "  #  ",
        ],
        '-' => [
            "     ", "     ", "     ", "#####", "     ", "     ", "     ",
        ],
        '_' => [
            "     ", "     ", "     ", "     ", "     ", "     ", "#####",
        ],
        '/' => [
            "    #", "   # ", "   # ", "  #  ", " #   ", " #   ", "#    ",
        ],
        '\\' => [
            "#    ", " #   ", " #   ", "  #  ", "   # ", "   # ", "    #",
        ],
        '(' => [
            "   # ", "  #  ", " #   ", " #   ", " #   ", "  #  ", "   # ",
        ],
        ')' => [
            " #   ", "  #  ", "   # ", "   # ", "   # ", "  #  ", " #   ",
        ],
        '[' => [
            "  ###", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  ###",
        ],
        ']' => [
            "###  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "###  ",
        ],
        '+' => [
            "     ", "  #  ", "  #  ", "#####", "  #  ", "  #  ", "     ",
        ],
        '=' => [
            "     ", "     ", "#####", "     ", "#####", "     ", "     ",
        ],
        '*' => [
            "     ", "# # #", " ### ", "#####", " ### ", "# # #", "     ",
        ],
        '\'' => [
            "  #  ", "  #  ", " #   ", "     ", "     ", "     ", "     ",
        ],
        '"' => [
            " # # ", " # # ", " # # ", "     ", "     ", "     ", "     ",
        ],
        '#' => [
            " # # ", " # # ", "#####", " # # ", "#####", " # # ", " # # ",
        ],
        '%' => [
            "##  #", "## # ", "   # ", "  #  ", " #   ", "#  ##", "#  ##",
        ],
        '<' => [
            "   # ", "  #  ", " #   ", "#    ", " #   ", "  #  ", "   # ",
        ],
        '>' => [
            " #   ", "  #  ", "   # ", "    #", "   # ", "  #  ", " #   ",
        ],
        '|' => [
            "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ",
        ],
        '@' => [
            " ### ", "#   #", "# ###", "# # #", "# ###", "#    ", " ### ",
        ],
        _ => [
            " ### ", "#   #", "    #", "   # ", "  #  ", "     ", "  #  ",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 60x27 pixels = 10 cols x 3 rows at scale 1.
    fn console<'a>(buf: &'a mut [u32]) -> FramebufferConsole<'a> {
        FramebufferConsole::new(buf, 60, 27, 60, PixelFormat::Bgrx).unwrap()
    }

    #[test]
    fn pixel_format_packing() {
        assert_eq!(PixelFormat::Bgrx.pack(0x11, 0x22, 0x33), 0x0011_2233);
        assert_eq!(PixelFormat::Rgbx.pack(0x11, 0x22, 0x33), 0x0033_2211);
        assert_eq!(PixelFormat::from_gop(3), None);
    }

    #[test]
    fn rejects_impossible_geometry() {
        let mut buf = [0u32; 16];
        assert!(FramebufferConsole::new(&mut buf, 60, 27, 60, PixelFormat::Bgrx).is_none());
        let mut buf = [0u32; 60 * 27];
        assert!(FramebufferConsole::new(&mut buf, 60, 27, 59, PixelFormat::Bgrx).is_none());
    }

    #[test]
    fn draws_glyph_pixels() {
        let mut buf = [0u32; 60 * 27];
        let fg;
        let bg;
        {
            let mut c = console(&mut buf);
            assert_eq!((c.cols(), c.rows(), c.scale()), (10, 3, 1));
            fg = c.fg;
            bg = c.bg;
            c.write_char('A');
        }
        // 'A' top row is " ### ": x=0 bg, x=1..4 fg, x=4 bg.
        assert_eq!(buf[0], bg);
        assert_eq!(buf[1], fg);
        assert_eq!(buf[3], fg);
        assert_eq!(buf[4], bg);
        // Lowercase folds to the same glyph.
        let mut buf2 = [0u32; 60 * 27];
        {
            let mut c = console(&mut buf2);
            c.write_char('a');
        }
        assert_eq!(buf, buf2);
    }

    #[test]
    fn wraps_and_scrolls() {
        let mut buf = [0u32; 60 * 27];
        let mut c = console(&mut buf);
        // Fill 3 rows of 'I' (10 cols each), then one more line:
        // the console must scroll rather than write out of bounds.
        for _ in 0..3 {
            c.write_str("IIIIIIIIII\n");
        }
        c.write_str("A");
        // After scrolling, 'A' is on the last row (row 2 -> y=18).
        assert_eq!(c.row, 2);
        drop(c);
        // Top row of 'A' at y=18: x=1 lit.
        let fg = PixelFormat::Bgrx.pack(0xE8, 0xE8, 0xE8);
        assert_eq!(buf[18 * 60 + 1], fg);
    }

    #[test]
    fn tab_past_last_column_terminates() {
        // 10 cols: tab from col 8 targets col 16, off-screen.
        // This used to wrap and loop forever.
        let mut buf = [0u32; 60 * 27];
        let mut c = console(&mut buf);
        c.write_str("12345678\tX");
        assert_eq!(c.row, 1);
        // Tab within the line still advances to the tab stop.
        let mut buf2 = [0u32; 60 * 27];
        let mut c2 = console(&mut buf2);
        c2.write_str("A\t");
        assert_eq!((c2.col, c2.row), (8, 0));
        // A console too small for one cell is refused, not a
        // silently-drawing-nothing Some.
        let mut tiny = [0u32; 5 * 5];
        assert!(FramebufferConsole::new(&mut tiny, 5, 5, 5, PixelFormat::Bgrx).is_none());
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    extern crate std;
    use super::*;

    #[test]
    fn seeded_geometry_and_text_corpus_never_panics() {
        // Hostile geometry (zero/tiny/stride>width/short buffer)
        // and hostile text (controls, unicode, tabs, newlines):
        // construction either refuses or every write stays
        // inside the supplied slice.
        let mut state = 0x1357_9BDF_2468_ACE0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..800 {
            let width = (next() % 200) as usize;
            let height = (next() % 120) as usize;
            let stride = width + (next() % 20) as usize;
            let cells = stride.saturating_mul(height);
            // Sometimes hand over a short buffer on purpose.
            let give = if next() % 4 == 0 { cells / 2 } else { cells };
            let mut buf = std::vec![0xDEAD_BEEFu32; give];
            let fmt = if next() % 2 == 0 {
                PixelFormat::Rgbx
            } else {
                PixelFormat::Bgrx
            };
            match FramebufferConsole::new(&mut buf, width, height, stride, fmt) {
                Some(mut c) => {
                    assert!(width > 0 && height > 0 && give >= cells);
                    for _ in 0..300 {
                        let ch = match next() % 8 {
                            0 => '\n',
                            1 => '\t',
                            2 => '\r',
                            3 => char::from_u32((next() % 0x300) as u32).unwrap_or('?'),
                            4 => '\u{1b}',
                            _ => (b' ' + (next() % 95) as u8) as char,
                        };
                        c.write_char(ch);
                    }
                    c.clear();
                    assert!(c.col < c.cols().max(1));
                    assert!(c.row < c.rows().max(1));
                }
                None => {
                    assert!(
                        width == 0
                            || height == 0
                            || give < cells
                            || stride < width
                            || width < CELL_W
                            || height < CELL_H
                    );
                }
            }
        }
        // Absurd geometry must refuse, not overflow stride*height.
        let mut buf = [0u32; 16];
        assert!(FramebufferConsole::new(
            &mut buf,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            PixelFormat::Bgrx
        )
        .is_none());
        assert!(FramebufferConsole::new(&mut buf, 4, 4, usize::MAX, PixelFormat::Bgrx).is_none());
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn write_str_newline_runs_match_char_by_char() {
        // Batched scrolling must be pixel-identical to feeding the
        // same text one char at a time, including runs of newlines
        // far taller than the screen.
        let text = "HELLO\nWORLD\n\n\n\n\n\n\n\n\n\nTAIL\rOVER\tTAB\nEND";
        let mut a = [0u32; 60 * 27];
        let mut b = [0u32; 60 * 27];
        {
            let mut c = FramebufferConsole::new(&mut a, 60, 27, 60, PixelFormat::Bgrx).unwrap();
            c.write_str(text);
            c.write_str(&"\n".repeat(500));
            c.write_str("AFTER");
        }
        {
            let mut c = FramebufferConsole::new(&mut b, 60, 27, 60, PixelFormat::Bgrx).unwrap();
            for ch in text.chars() {
                c.write_char(ch);
            }
            for _ in 0..500 {
                c.write_char('\n');
            }
            for ch in "AFTER".chars() {
                c.write_char(ch);
            }
        }
        assert_eq!(a, b);
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_control_chars_do_not_render_and_backspace_erases() {
        // C0 controls other than \n \r \t rendered as '?'
        // glyphs and advanced the cursor: an ESC sequence in
        // boot-log text printed as garbage and shifted the
        // line. Backspace must erase, not print '?'.
        let mut buf = [0u32; 60 * 27];
        let mut c = FramebufferConsole::new(&mut buf, 60, 27, 60, PixelFormat::Bgrx).unwrap();
        c.write_str("AB");
        assert_eq!((c.col, c.row), (2, 0));
        c.write_str("\u{1b}[2J\u{7}\u{0}");
        // '[' '2' 'J' are printable and render; ESC/BEL/NUL do not.
        assert_eq!((c.col, c.row), (5, 0), "control chars advanced cursor");
        c.write_char('\u{8}');
        assert_eq!((c.col, c.row), (4, 0), "backspace did not move back");
        // The erased cell (col 4, 'J') is background again.
        let bg = c.bg;
        drop(c);
        assert_eq!(buf[4 * CELL_W], bg);
        // Backspace at column 0 stays put; DEL erases too.
        let mut buf = [0u32; 60 * 27];
        let mut c = FramebufferConsole::new(&mut buf, 60, 27, 60, PixelFormat::Bgrx).unwrap();
        c.write_char('\u{8}');
        assert_eq!((c.col, c.row), (0, 0));
        c.write_str("X\u{7f}");
        assert_eq!((c.col, c.row), (0, 0));
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_clear_and_scroll_erase_stride_padding() {
        // Stride padding is framebuffer memory too: leaving
        // firmware pixels there exposes whatever was on
        // screen before boot to any full-stride readback.
        let (width, height, stride) = (60usize, 27usize, 64usize);
        let mut pixels = [0xDEAD_BEEFu32; 64 * 27];
        {
            let mut c =
                FramebufferConsole::new(&mut pixels, width, height, stride, PixelFormat::Bgrx)
                    .unwrap();
            c.write_str("hello\n\n\n\n\nworld\n");
        }
        let bg = PixelFormat::Bgrx.pack(0x10, 0x14, 0x1A);
        for y in 0..height {
            assert!(
                pixels[y * stride + width..y * stride + stride]
                    .iter()
                    .all(|&p| p == bg),
                "row {y} padding not erased"
            );
        }
    }
}
