//! Embedded terminal: a real PTY running the user's shell (Linux/
//! macOS `forkpty`, Windows ConPTY), an ANSI/VT parser (SGR colors
//! incl. 256/RGB, cursor movement, erase, scroll regions, alternate
//! screen, OSC title, DECSET 2004 bracketed-paste mode, XTWINOPS
//! size/state/title reports), sixel
//! graphics (DCS ... q, see `SixelImage`), kitty graphics
//! (APC _ G, see `kitty_dispatch`), iTerm2 inline images
//! (OSC 1337 `File=`/`MultipartFile=`, see `iterm2_file`), and
//! scrollback. Rendering lives in
//! `views.rs`; this module is the model plus the PTY session.
//! Std-only; FFI straight to libc/libutil or kernel32 symbols
//! already in the process. Other platforms (and Windows older
//! than 10 1809, where ConPTY does not exist) get an honest stub.

use foundation::Color;
use platform::{Key, Modifiers};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const TERM_H: f32 = 264.0;
pub(crate) const TERM_HEADER_H: f32 = 30.0;
pub(crate) const CELL_H: f32 = 17.0;
pub(crate) const FONT_SIZE: f32 = 13.0;

pub(crate) const DEFAULT_FG: Color = Color::rgb(214, 222, 235);
pub(crate) const DEFAULT_BG: Color = Color::rgba(0, 0, 0, 0); // pane bg

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Cell {
    pub ch: char,
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
        }
    }
}

const PALETTE: [Color; 16] = [
    Color::rgb(40, 44, 52),
    Color::rgb(224, 108, 117),
    Color::rgb(152, 195, 121),
    Color::rgb(229, 192, 123),
    Color::rgb(97, 175, 239),
    Color::rgb(198, 120, 221),
    Color::rgb(86, 182, 194),
    Color::rgb(171, 178, 191),
    Color::rgb(92, 99, 112),
    Color::rgb(255, 120, 130),
    Color::rgb(170, 220, 140),
    Color::rgb(255, 215, 140),
    Color::rgb(120, 195, 255),
    Color::rgb(220, 150, 255),
    Color::rgb(110, 220, 230),
    Color::rgb(240, 244, 250),
];

fn color_256(n: u32) -> Color {
    match n {
        0..=15 => PALETTE[n as usize],
        16..=231 => {
            let n = n - 16;
            let conv = |v: u32| if v == 0 { 0 } else { 55 + v * 40 } as u8;
            Color::rgb(conv(n / 36), conv((n / 6) % 6), conv(n % 6))
        }
        _ => {
            let v = (8 + (n - 232) * 10) as u8;
            Color::rgb(v, v, v)
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ParseState {
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    Charset,
    /// DCS string (ESC P ... ST): sixel when the final byte is
    /// `q`, otherwise consumed and ignored (XTGETTCAP etc.).
    Dcs,
    DcsEsc,
    /// APC string (ESC _ ... ST): kitty graphics when it starts
    /// with `G`, otherwise consumed and ignored.
    Apc,
    ApcEsc,
    /// SOS/PM string (ESC X / ^ ... ST): consumed and ignored,
    /// never printed.
    Str,
    StrEsc,
}

/// One decoded image (sixel or kitty): row-major pixels,
/// `None` is transparent (sixel P2=1 unset, kitty alpha 0).
/// Shared by `Arc` so renderers can hold a frame's placements
/// without copying pixels.
#[derive(Debug)]
pub(crate) struct SixelImage {
    pub width: usize,
    pub height: usize,
    pub pixels: Arc<[Option<Color>]>,
}

impl SixelImage {
    pub fn pixel(&self, x: usize, y: usize) -> Option<Color> {
        if x < self.width && y < self.height {
            self.pixels[y * self.width + x]
        } else {
            None
        }
    }
    /// Cell rows the image spans at the model's cell height;
    /// the cursor advances this many rows after placement.
    pub fn rows_spanned(&self) -> usize {
        self.height.div_ceil(CELL_H as usize).max(1)
    }
}

/// An image anchored to the grid. `row` is relative to the
/// live screen top: negative rows are in scrollback, so images
/// scroll with the text they were printed next to and are
/// evicted once they scroll past the scrollback cap. Kitty
/// placements additionally carry their image/placement ids,
/// cell-box size (`c`/`r`; `None` = native pixels, the sixel
/// case), in-cell pixel offset (`X`/`Y`) and z-index.
#[derive(Debug)]
pub(crate) struct ImagePlacement {
    pub col: usize,
    pub row: isize,
    pub image: Arc<SixelImage>,
    pub image_id: Option<u32>,
    pub placement_id: Option<u32>,
    pub disp_cols: Option<usize>,
    pub disp_rows: Option<usize>,
    pub offset_x: usize,
    pub offset_y: usize,
    pub z: i32,
}

impl ImagePlacement {
    /// Cell rows spanned (kitty `r` when given, else native
    /// pixels at the model's cell height).
    pub fn rows_spanned(&self) -> usize {
        self.disp_rows
            .unwrap_or_else(|| self.image.rows_spanned())
            .max(1)
    }
    /// Cell columns spanned (kitty `c` when given, else native
    /// pixels at the model's approximate cell width).
    pub fn cols_spanned(&self) -> usize {
        self.disp_cols
            .unwrap_or_else(|| (self.image.width as f32 / CELL_W).ceil() as usize)
            .max(1)
    }
}

/// A placement intersecting the visible window, as renderers
/// consume it: window row (may be negative / past the bottom
/// for partly scrolled-out images; clip when drawing), column,
/// pixels, and the kitty display geometry.
pub(crate) struct VisibleImage {
    pub row: isize,
    pub col: usize,
    pub image: Arc<SixelImage>,
    pub disp_cols: Option<usize>,
    pub disp_rows: Option<usize>,
    pub offset_x: usize,
    pub offset_y: usize,
    pub z: i32,
}

/// Approximate mono cell width at `FONT_SIZE` (the renderers
/// measure the real font advance; the grid only needs this to
/// span native-pixel images over cells and to preserve aspect
/// when only one of kitty `c`/`r` is given).
pub(crate) const CELL_W: f32 = 7.8;

/// Sixel bounds: a hostile or buggy program must not be able to
/// allocate unbounded memory through one DCS string. Payloads
/// over the cap are consumed to ST and discarded; images are
/// clipped to the dimension/pixel caps; at most
/// `MAX_PLACEMENTS` images (and `MAX_TOTAL_PIXELS` pixels in
/// total) are retained, oldest evicted first.
pub(crate) const MAX_DCS_PAYLOAD: usize = 4 * 1024 * 1024;
pub(crate) const MAX_SIXEL_W: usize = 4096;
pub(crate) const MAX_SIXEL_H: usize = 4096;
pub(crate) const MAX_SIXEL_PIXELS: usize = 2_097_152;
pub(crate) const MAX_PLACEMENTS: usize = 16;
pub(crate) const MAX_TOTAL_PIXELS: usize = 4_194_304;

/// Kitty bounds, same spirit as the sixel caps: one APC string
/// is capped like a DCS string, a chunked transfer's total
/// base64 and its decoded payload are capped, images share
/// the sixel dimension/pixel caps, at most `MAX_KITTY_IMAGES`
/// transmitted images are retained for later placement (and
/// `MAX_TOTAL_PIXELS` stored pixels in total), oldest evicted
/// first. Display boxes are capped so cursor arithmetic and
/// renderer sampling stay bounded (renderers also clip).
pub(crate) const MAX_APC_PAYLOAD: usize = 4 * 1024 * 1024;
pub(crate) const MAX_KITTY_B64: usize = 16 * 1024 * 1024;
pub(crate) const MAX_KITTY_DECODED: usize = 16 * 1024 * 1024;
pub(crate) const MAX_KITTY_IMAGES: usize = 32;
pub(crate) const MAX_KITTY_CELLS: usize = 1024;

/// iTerm2 OSC 1337 bounds, same spirit: one OSC string is
/// capped like a DCS/APC string (other OSCs keep the small
/// 512-byte cap), a multipart transfer's total base64 is
/// capped like a kitty chunked transfer, and decoded images
/// share the sixel dimension/pixel caps and the placement
/// retention budget. Display boxes share the kitty cell cap.
pub(crate) const MAX_OSC_PAYLOAD: usize = 4 * 1024 * 1024;
pub(crate) const MAX_ITERM2_B64: usize = 16 * 1024 * 1024;

/// An in-progress iTerm2 multipart transfer (`MultipartFile=`
/// seen, `FileEnd` not yet): the first part's argument string
/// plus the concatenated base64 payload so far.
struct Iterm2Chunk {
    args: Vec<u8>,
    payload: Vec<u8>,
    overflow: bool,
}

/// A transmitted kitty image retained for `a=p` placement.
/// `number` is the client-chosen `I=` image number, if any;
/// several images may share a number (newest wins lookups).
#[derive(Debug)]
struct StoredImage {
    id: u32,
    number: Option<u32>,
    image: Arc<SixelImage>,
    seq: u64,
}

/// An in-progress chunked kitty transfer (`m=1` seen, final
/// `m=0` chunk not yet): the first chunk's control data plus
/// the concatenated base64 payload so far.
struct KittyChunk {
    control: Vec<(u8, String)>,
    payload: Vec<u8>,
    overflow: bool,
}

/// Terminal screen model: grid + cursor + scrollback + ANSI parser.
pub(crate) struct TermGrid {
    pub cols: usize,
    pub rows: usize,
    cells: Vec<Cell>,
    pub cursor_x: usize,
    pub cursor_y: usize,
    pub cursor_visible: bool,
    /// DECSET/DECRST 2004: the foreground program asked for
    /// bracketed paste, so pastes are wrapped in ESC[200~..ESC[201~
    /// (see `prepare_paste`) instead of arriving as typed input.
    pub bracketed_paste: bool,
    /// Cell size in pixels as last reported by the renderer
    /// (zoom-aware in the standalone terminal; the embedded
    /// pane's fixed metrics otherwise). XTWINOPS 14/16 answers
    /// and the PTY winsize pixel fields derive from this, so
    /// graphics clients can size images to real cells.
    cell_px_w: usize,
    cell_px_h: usize,
    fg: Color,
    bg: Color,
    bold: bool,
    reverse: bool,
    scrollback: VecDeque<Vec<Cell>>,
    /// Monotonic count of scrollback lines dropped (cap
    /// eviction in `scroll_up`, ED 3 clear). Absolute line
    /// indices of retained lines decrease by the delta, so
    /// holders of absolute coordinates (terminal selection)
    /// diff this around a feed and re-anchor. `scrollback_len`
    /// alone cannot report trims: at the cap it stays constant
    /// while lines drain.
    dropped_scrollback_lines: usize,
    scroll_top: usize,
    scroll_bottom: usize, // inclusive
    saved_cursor: (usize, usize),
    /// Saved main screen: cells, cursor, image placements.
    alt: Option<(Vec<Cell>, usize, usize, Vec<ImagePlacement>)>,
    images: Vec<ImagePlacement>,
    pub title: String,
    state: ParseState,
    csi: Vec<u8>,
    osc: Vec<u8>,
    osc_overflow: bool,
    iterm2_chunk: Option<Iterm2Chunk>,
    dcs: Vec<u8>,
    dcs_overflow: bool,
    apc: Vec<u8>,
    apc_overflow: bool,
    /// Transmitted kitty images awaiting / backing placements.
    kitty_images: Vec<StoredImage>,
    kitty_chunk: Option<KittyChunk>,
    kitty_seq: u64,
    next_kitty_id: u32,
    /// Bytes to write back to the PTY (kitty graphics replies,
    /// DA/DSR answers). The session layer drains this after
    /// each feed; capped so a query flood cannot grow it.
    responses: Vec<u8>,
    utf8: Vec<u8>,
    wrap_pending: bool,
}

const MAX_SCROLLBACK: usize = 2000;

impl TermGrid {
    pub fn new(cols: usize, rows: usize) -> Self {
        let (cols, rows) = (cols.max(1), rows.max(1));
        Self {
            cols,
            rows,
            cells: vec![Cell::default(); cols * rows],
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: true,
            bracketed_paste: false,
            cell_px_w: CELL_W.round() as usize,
            cell_px_h: CELL_H as usize,
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
            reverse: false,
            scrollback: VecDeque::new(),
            dropped_scrollback_lines: 0,
            scroll_top: 0,
            scroll_bottom: rows - 1,
            saved_cursor: (0, 0),
            alt: None,
            images: Vec::new(),
            title: String::new(),
            state: ParseState::Ground,
            csi: Vec::new(),
            osc: Vec::new(),
            osc_overflow: false,
            iterm2_chunk: None,
            dcs: Vec::new(),
            dcs_overflow: false,
            apc: Vec::new(),
            apc_overflow: false,
            kitty_images: Vec::new(),
            kitty_chunk: None,
            kitty_seq: 0,
            next_kitty_id: 1,
            responses: Vec::new(),
            utf8: Vec::new(),
            wrap_pending: false,
        }
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = (cols.max(1), rows.max(1));
        if cols == self.cols && rows == self.rows {
            return;
        }
        let mut cells = vec![Cell::default(); cols * rows];
        for y in 0..rows.min(self.rows) {
            for x in 0..cols.min(self.cols) {
                cells[y * cols + x] = self.cells[y * self.cols + x];
            }
        }
        self.cells = cells;
        self.cols = cols;
        self.rows = rows;
        self.cursor_x = self.cursor_x.min(cols - 1);
        self.cursor_y = self.cursor_y.min(rows - 1);
        self.scroll_top = 0;
        self.scroll_bottom = rows - 1;
        self.wrap_pending = false;
    }

    /// Renderer-reported cell size in pixels (clamped to a
    /// sane range; zero/oversized reports cannot make XTWINOPS
    /// answers or winsize fields absurd).
    pub fn set_cell_pixel_size(&mut self, w: usize, h: usize) {
        self.cell_px_w = w.clamp(1, 512);
        self.cell_px_h = h.clamp(1, 512);
    }

    pub fn cell_pixel_size(&self) -> (usize, usize) {
        (self.cell_px_w, self.cell_px_h)
    }

    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Total scrollback lines dropped since creation (cap
    /// eviction + ED 3 clear); see the field doc. Diff around
    /// a feed to learn how far absolute line indices shifted.
    /// (Standalone terminal selection wiring; the embedded
    /// pane does not read it yet.)
    #[allow(dead_code)]
    pub fn dropped_scrollback_lines(&self) -> usize {
        self.dropped_scrollback_lines
    }

    /// Line `i` of the visible window when scrolled back `offset` lines
    /// from the live screen. Returns None for blank padding.
    pub fn visible_line(&self, offset: usize, i: usize) -> Option<&[Cell]> {
        let total = self.scrollback.len() + self.rows;
        let idx = total.saturating_sub(self.rows + offset) + i;
        if idx < self.scrollback.len() {
            self.scrollback.get(idx).map(|v| v.as_slice())
        } else {
            let y = idx - self.scrollback.len();
            if y < self.rows {
                Some(&self.cells[y * self.cols..(y + 1) * self.cols])
            } else {
                None
            }
        }
    }

    /// Placements retained (standalone terminal + tests; the
    /// embedded pane only draws them).
    #[allow(dead_code)]
    pub fn image_count(&self) -> usize {
        self.images.len()
    }

    /// Placements intersecting the visible window when scrolled
    /// back `offset` lines, sorted by z-index (then insertion
    /// order) so renderers can draw in order. Row may be
    /// negative / past the bottom for images partly scrolled
    /// out; renderers clip.
    pub fn visible_images(&self, offset: usize) -> Vec<VisibleImage> {
        let top = -(offset as isize);
        let bottom = top + self.rows as isize;
        let mut out: Vec<VisibleImage> = self
            .images
            .iter()
            .filter(|pl| pl.row < bottom && pl.row + pl.rows_spanned() as isize > top)
            .map(|pl| VisibleImage {
                row: pl.row - top,
                col: pl.col,
                image: Arc::clone(&pl.image),
                disp_cols: pl.disp_cols,
                disp_rows: pl.disp_rows,
                offset_x: pl.offset_x,
                offset_y: pl.offset_y,
                z: pl.z,
            })
            .collect();
        out.sort_by_key(|v| v.z);
        out
    }

    /// Drain pending PTY-bound replies (kitty graphics
    /// OK/error, DA, DSR). Session layers call this after
    /// feeding output and write the bytes to the PTY.
    pub fn take_responses(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.responses)
    }

    fn respond(&mut self, bytes: &[u8]) {
        if self.responses.len() + bytes.len() <= 64 * 1024 {
            self.responses.extend_from_slice(bytes);
        }
    }

    fn blank(&self) -> Cell {
        Cell {
            ch: ' ',
            fg: self.fg,
            bg: self.bg,
            bold: false,
        }
    }

    fn scroll_up(&mut self, n: usize) {
        let (top, bottom) = (self.scroll_top, self.scroll_bottom.min(self.rows - 1));
        let n = n.min(bottom - top + 1);
        if top == 0 && self.alt.is_none() {
            // Whole-screen scroll: images move into scrollback
            // with their text; evict once past the cap.
            for pl in &mut self.images {
                pl.row -= n as isize;
            }
            let floor = -(MAX_SCROLLBACK as isize);
            self.images
                .retain(|pl| pl.row + pl.rows_spanned() as isize > floor);
        } else {
            // Scroll region / alt screen: images inside the
            // region move with it, ones pushed past its top go.
            self.images.retain_mut(|pl| {
                if pl.row >= top as isize && pl.row <= bottom as isize {
                    pl.row -= n as isize;
                    pl.row >= top as isize
                } else {
                    true
                }
            });
        }
        for _ in 0..n {
            if top == 0 && self.alt.is_none() {
                let line: Vec<Cell> = self.cells[0..self.cols].to_vec();
                if self.scrollback.len() >= MAX_SCROLLBACK {
                    self.scrollback.pop_front();
                    self.dropped_scrollback_lines += 1;
                }
                self.scrollback.push_back(line);
            }
            for y in top..bottom {
                self.cells
                    .copy_within((y + 1) * self.cols..(y + 2) * self.cols, y * self.cols);
            }
            let blank = self.blank();
            for x in 0..self.cols {
                self.cells[bottom * self.cols + x] = blank;
            }
        }
    }

    fn scroll_down(&mut self, n: usize) {
        let (top, bottom) = (self.scroll_top, self.scroll_bottom.min(self.rows - 1));
        let n = n.min(bottom - top + 1);
        // Images inside the region move down with the text;
        // ones pushed past its bottom are dropped.
        self.images.retain_mut(|pl| {
            if pl.row >= top as isize && pl.row <= bottom as isize {
                pl.row += n as isize;
                pl.row <= bottom as isize
            } else {
                true
            }
        });
        for _ in 0..n {
            for y in (top + 1..=bottom).rev() {
                self.cells
                    .copy_within((y - 1) * self.cols..y * self.cols, y * self.cols);
            }
            let blank = self.blank();
            for x in 0..self.cols {
                self.cells[top * self.cols + x] = blank;
            }
        }
    }

    fn newline(&mut self) {
        self.wrap_pending = false;
        if self.cursor_y == self.scroll_bottom.min(self.rows - 1) {
            self.scroll_up(1);
        } else if self.cursor_y + 1 < self.rows {
            self.cursor_y += 1;
        }
    }

    fn put_char(&mut self, ch: char) {
        if self.wrap_pending {
            self.cursor_x = 0;
            self.newline();
        }
        let (fg, bg) = if self.reverse {
            (
                if self.bg.a == 0 {
                    Color::rgb(13, 17, 23)
                } else {
                    self.bg
                },
                self.fg,
            )
        } else {
            (self.fg, self.bg)
        };
        let idx = self.cursor_y * self.cols + self.cursor_x;
        self.cells[idx] = Cell {
            ch,
            fg,
            bg,
            bold: self.bold,
        };
        if self.cursor_x + 1 >= self.cols {
            self.wrap_pending = true;
        } else {
            self.cursor_x += 1;
        }
    }

    fn erase_cells(&mut self, from: usize, to: usize) {
        let blank = self.blank();
        for i in from..to.min(self.cells.len()) {
            self.cells[i] = blank;
        }
    }

    fn sgr(&mut self, params: &[i64]) {
        let mut i = 0;
        if params.is_empty() {
            self.reset_attrs();
            return;
        }
        while i < params.len() {
            match params[i] {
                0 => self.reset_attrs(),
                1 => self.bold = true,
                2 => self.fg = Color::rgb(140, 150, 165),
                7 => self.reverse = true,
                22 => self.bold = false,
                27 => self.reverse = false,
                30..=37 => self.fg = PALETTE[(params[i] - 30) as usize],
                38 => {
                    if let Some((c, used)) = extended_color(&params[i + 1..]) {
                        self.fg = c;
                        i += used;
                    }
                }
                39 => self.fg = DEFAULT_FG,
                40..=47 => self.bg = PALETTE[(params[i] - 40) as usize],
                48 => {
                    if let Some((c, used)) = extended_color(&params[i + 1..]) {
                        self.bg = c;
                        i += used;
                    }
                }
                49 => self.bg = DEFAULT_BG,
                90..=97 => self.fg = PALETTE[(params[i] - 90 + 8) as usize],
                100..=107 => self.bg = PALETTE[(params[i] - 100 + 8) as usize],
                _ => {}
            }
            i += 1;
        }
    }

    fn reset_attrs(&mut self) {
        self.fg = DEFAULT_FG;
        self.bg = DEFAULT_BG;
        self.bold = false;
        self.reverse = false;
    }

    fn csi_dispatch(&mut self, final_byte: u8) {
        let raw = String::from_utf8_lossy(&self.csi).into_owned();
        let private = raw.starts_with('?');
        let params: Vec<i64> = raw
            .trim_start_matches('?')
            .split(';')
            .map(|s| s.parse().unwrap_or(0))
            .collect();
        let p = |i: usize, default: i64| -> i64 {
            params
                .get(i)
                .copied()
                .filter(|v| *v != 0)
                .unwrap_or(default)
        };
        match final_byte {
            b'm' => self.sgr(if raw.is_empty() { &[] } else { &params }),
            b'A' => self.cursor_y = self.cursor_y.saturating_sub(p(0, 1) as usize),
            b'B' => self.cursor_y = (self.cursor_y + p(0, 1) as usize).min(self.rows - 1),
            b'C' => self.cursor_x = (self.cursor_x + p(0, 1) as usize).min(self.cols - 1),
            b'D' => self.cursor_x = self.cursor_x.saturating_sub(p(0, 1) as usize),
            b'E' => {
                self.cursor_y = (self.cursor_y + p(0, 1) as usize).min(self.rows - 1);
                self.cursor_x = 0;
            }
            b'F' => {
                self.cursor_y = self.cursor_y.saturating_sub(p(0, 1) as usize);
                self.cursor_x = 0;
            }
            b'G' => self.cursor_x = ((p(0, 1) as usize).saturating_sub(1)).min(self.cols - 1),
            b'd' => self.cursor_y = ((p(0, 1) as usize).saturating_sub(1)).min(self.rows - 1),
            b'H' | b'f' => {
                self.cursor_y = ((p(0, 1) as usize).saturating_sub(1)).min(self.rows - 1);
                self.cursor_x = ((p(1, 1) as usize).saturating_sub(1)).min(self.cols - 1);
            }
            b'J' => match params.first().copied().unwrap_or(0) {
                0 => {
                    let from = self.cursor_y * self.cols + self.cursor_x;
                    self.erase_cells(from, self.cells.len());
                    let cy = self.cursor_y as isize;
                    self.images
                        .retain(|pl| pl.row + pl.rows_spanned() as isize <= cy);
                }
                1 => {
                    let to = self.cursor_y * self.cols + self.cursor_x + 1;
                    self.erase_cells(0, to);
                    let cy = self.cursor_y as isize;
                    self.images.retain(|pl| pl.row > cy);
                }
                3 => {
                    // ED 3 also clears scrollback (and its images).
                    let n = self.cells.len();
                    self.erase_cells(0, n);
                    self.dropped_scrollback_lines += self.scrollback.len();
                    self.scrollback.clear();
                    self.images.clear();
                }
                _ => {
                    let n = self.cells.len();
                    self.erase_cells(0, n);
                    // Live-screen images go; scrollback ones stay.
                    self.images.retain(|pl| pl.row < 0);
                }
            },
            b'K' => {
                let row = self.cursor_y * self.cols;
                match params.first().copied().unwrap_or(0) {
                    0 => self.erase_cells(row + self.cursor_x, row + self.cols),
                    1 => self.erase_cells(row, row + self.cursor_x + 1),
                    _ => self.erase_cells(row, row + self.cols),
                }
            }
            b'L' => {
                // Insert lines at cursor (within scroll region).
                let saved = (self.scroll_top, self.scroll_bottom);
                self.scroll_top = self.cursor_y;
                self.scroll_down(p(0, 1) as usize);
                (self.scroll_top, self.scroll_bottom) = saved;
            }
            b'M' => {
                let saved = (self.scroll_top, self.scroll_bottom);
                self.scroll_top = self.cursor_y;
                self.scroll_up(p(0, 1) as usize);
                (self.scroll_top, self.scroll_bottom) = saved;
            }
            b'P' => {
                let n = (p(0, 1) as usize).min(self.cols - self.cursor_x);
                let row = self.cursor_y * self.cols;
                self.cells.copy_within(
                    row + self.cursor_x + n..row + self.cols,
                    row + self.cursor_x,
                );
                self.erase_cells(row + self.cols - n, row + self.cols);
            }
            b'@' => {
                let n = (p(0, 1) as usize).min(self.cols - self.cursor_x);
                let row = self.cursor_y * self.cols;
                self.cells.copy_within(
                    row + self.cursor_x..row + self.cols - n,
                    row + self.cursor_x + n,
                );
                self.erase_cells(row + self.cursor_x, row + self.cursor_x + n);
            }
            b'X' => {
                let n = (p(0, 1) as usize).min(self.cols - self.cursor_x);
                let from = self.cursor_y * self.cols + self.cursor_x;
                self.erase_cells(from, from + n);
            }
            b'S' => self.scroll_up(p(0, 1) as usize),
            b'T' => self.scroll_down(p(0, 1) as usize),
            b'r' => {
                self.scroll_top = ((p(0, 1) as usize).saturating_sub(1)).min(self.rows - 1);
                self.scroll_bottom =
                    ((p(1, self.rows as i64) as usize).saturating_sub(1)).min(self.rows - 1);
                if self.scroll_bottom < self.scroll_top {
                    self.scroll_bottom = self.scroll_top;
                }
                self.cursor_x = 0;
                self.cursor_y = 0;
            }
            b's' => self.saved_cursor = (self.cursor_x, self.cursor_y),
            b'u' => {
                self.cursor_x = self.saved_cursor.0.min(self.cols - 1);
                self.cursor_y = self.saved_cursor.1.min(self.rows - 1);
            }
            b'c' => {
                // Device attributes. Primary DA advertises only
                // what is implemented: VT220-class (62), sixel
                // (4), color text (22). Kitty-graphics clients
                // pair their a=q probe with DA to tell "no
                // graphics" from "no answer yet", so this reply
                // is part of graphics detection. Secondary DA
                // gets a generic VT220 answer; tertiary (=) and
                // other forms stay silent.
                if raw.starts_with('>') {
                    self.respond(b"\x1b[>1;0;0c");
                } else if !raw.starts_with('=') {
                    self.respond(b"\x1b[?62;4;22c");
                }
            }
            b't' => self.xtwinops(&raw, &params),
            b'n' => match params.first().copied().unwrap_or(0) {
                5 => self.respond(b"\x1b[0n"),
                6 => {
                    let reply = format!("\x1b[{};{}R", self.cursor_y + 1, self.cursor_x + 1);
                    self.respond(reply.as_bytes());
                }
                _ => {}
            },
            b'h' | b'l' if private => {
                let set = final_byte == b'h';
                for mode in &params {
                    match mode {
                        25 => self.cursor_visible = set,
                        2004 => self.bracketed_paste = set,
                        47 | 1047 | 1049 => {
                            if set && self.alt.is_none() {
                                let blank = vec![Cell::default(); self.cells.len()];
                                let old = std::mem::replace(&mut self.cells, blank);
                                let imgs = std::mem::take(&mut self.images);
                                self.alt = Some((old, self.cursor_x, self.cursor_y, imgs));
                                self.cursor_x = 0;
                                self.cursor_y = 0;
                            } else if !set {
                                if let Some((old, cx, cy, imgs)) = self.alt.take() {
                                    if old.len() == self.cells.len() {
                                        self.cells = old;
                                    }
                                    self.images = imgs;
                                    self.cursor_x = cx.min(self.cols - 1);
                                    self.cursor_y = cy.min(self.rows - 1);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if !matches!(final_byte, b'm') {
            self.wrap_pending = false;
        }
    }

    /// XTWINOPS (`CSI Ps t`): report queries only. Window
    /// *manipulation* from program output (iconify, move,
    /// resize, raise/lower, maximize, title stack push/pop)
    /// is deliberately not honoured — output must not move
    /// the user's window — and queries this grid cannot
    /// answer honestly (window position 13, whole-screen
    /// size 15/19: the grid knows its text area, not the
    /// display) stay silent rather than inventing numbers.
    /// Answered: 11 state (not iconified), 14 text-area
    /// pixels, 16 cell pixels, 18 text-area cells, 20 icon
    /// label / 21 window title (both the OSC title, control
    /// characters stripped so a crafted title cannot inject
    /// escape sequences into the reply). Unknown sub-parameter
    /// forms (e.g. `14;2`) stay silent.
    fn xtwinops(&mut self, raw: &str, params: &[i64]) {
        if !raw.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            return; // private / > / = forms are not XTWINOPS
        }
        if params.len() > 1 && params[1..].iter().any(|v| *v != 0) {
            return;
        }
        let (cw, ch) = (self.cell_px_w, self.cell_px_h);
        let reply = match params.first().copied().unwrap_or(0) {
            11 => "\x1b[1t".to_string(),
            14 => format!("\x1b[4;{};{}t", self.rows * ch, self.cols * cw),
            16 => format!("\x1b[6;{ch};{cw}t"),
            18 => format!("\x1b[8;{};{}t", self.rows, self.cols),
            20 | 21 => {
                let kind = if params[0] == 20 { 'L' } else { 'l' };
                let title: String = self
                    .title
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(256)
                    .collect();
                format!("\x1b]{kind}{title}\x1b\\")
            }
            _ => return,
        };
        self.respond(reply.as_bytes());
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match self.state {
                ParseState::Ground => match b {
                    0x1b => self.state = ParseState::Esc,
                    b'\n' | 0x0b | 0x0c => self.newline(),
                    b'\r' => {
                        self.cursor_x = 0;
                        self.wrap_pending = false;
                    }
                    0x08 => {
                        self.cursor_x = self.cursor_x.saturating_sub(1);
                        self.wrap_pending = false;
                    }
                    b'\t' => {
                        self.cursor_x = ((self.cursor_x / 8 + 1) * 8).min(self.cols - 1);
                        self.wrap_pending = false;
                    }
                    0x07 => {}
                    0x00..=0x1f => {}
                    0x20..=0x7e => self.put_char(b as char),
                    _ => {
                        self.utf8.push(b);
                        match std::str::from_utf8(&self.utf8) {
                            Ok(s) => {
                                let ch = s.chars().next().unwrap_or('�');
                                self.utf8.clear();
                                self.put_char(ch);
                            }
                            Err(e) if e.error_len().is_some() => {
                                self.utf8.clear();
                                self.put_char('�');
                            }
                            Err(_) => {} // incomplete sequence, wait
                        }
                    }
                },
                ParseState::Esc => self.esc_byte(b),
                ParseState::Charset => self.state = ParseState::Ground,
                ParseState::Csi => {
                    if (0x40..=0x7e).contains(&b) {
                        self.csi_dispatch(b);
                        self.state = ParseState::Ground;
                    } else if self.csi.len() < 64 {
                        self.csi.push(b);
                    }
                }
                ParseState::Osc => match b {
                    0x07 => {
                        self.osc_dispatch();
                        self.state = ParseState::Ground;
                    }
                    0x1b => self.state = ParseState::OscEsc,
                    // CAN / SUB abort the string, discarding it
                    // (and any multipart transfer it fed).
                    0x18 | 0x1a => {
                        self.osc.clear();
                        self.osc_overflow = false;
                        self.iterm2_chunk = None;
                        self.state = ParseState::Ground;
                    }
                    _ => {
                        // OSC 1337 carries base64 images, so it
                        // gets the DCS/APC-sized cap; every other
                        // OSC (titles, hyperlinks, shell marks)
                        // keeps the small cap. The prefix check
                        // runs on the bytes buffered so far, so
                        // a non-1337 string can never grow past
                        // 512 bytes however it is chunked.
                        let cap = if self.osc.starts_with(b"1337;")
                            || b"1337;".starts_with(&self.osc[..])
                        {
                            MAX_OSC_PAYLOAD
                        } else {
                            512
                        };
                        if self.osc.len() < cap {
                            self.osc.push(b);
                        } else {
                            self.osc_overflow = true;
                        }
                    }
                },
                ParseState::OscEsc => {
                    if b == b'\\' {
                        self.osc_dispatch();
                        self.state = ParseState::Ground;
                    } else {
                        // Aborted by a new escape sequence.
                        self.osc.clear();
                        self.osc_overflow = false;
                        self.esc_byte(b);
                    }
                }
                ParseState::Dcs => match b {
                    0x1b => self.state = ParseState::DcsEsc,
                    // CAN / SUB abort the string, discarding it.
                    0x18 | 0x1a => {
                        self.dcs.clear();
                        self.state = ParseState::Ground;
                    }
                    _ => {
                        if self.dcs.len() < MAX_DCS_PAYLOAD {
                            self.dcs.push(b);
                        } else {
                            // Keep consuming to ST, drop the image.
                            self.dcs_overflow = true;
                        }
                    }
                },
                ParseState::DcsEsc => {
                    if b == b'\\' {
                        self.dcs_dispatch();
                        self.state = ParseState::Ground;
                    } else {
                        // Aborted by a new escape sequence.
                        self.dcs.clear();
                        self.dcs_overflow = false;
                        self.esc_byte(b);
                    }
                }
                ParseState::Apc => match b {
                    0x1b => self.state = ParseState::ApcEsc,
                    // CAN / SUB abort the string, discarding it
                    // (and any chunked transfer it belonged to).
                    0x18 | 0x1a => {
                        self.apc.clear();
                        self.apc_overflow = false;
                        self.kitty_chunk = None;
                        self.state = ParseState::Ground;
                    }
                    _ => {
                        if self.apc.len() < MAX_APC_PAYLOAD {
                            self.apc.push(b);
                        } else {
                            self.apc_overflow = true;
                        }
                    }
                },
                ParseState::ApcEsc => {
                    if b == b'\\' {
                        self.apc_dispatch();
                        self.state = ParseState::Ground;
                    } else {
                        self.apc.clear();
                        self.apc_overflow = false;
                        self.esc_byte(b);
                    }
                }
                ParseState::Str => match b {
                    0x1b => self.state = ParseState::StrEsc,
                    0x18 | 0x1a => self.state = ParseState::Ground,
                    _ => {} // SOS/PM payload: consumed, ignored
                },
                ParseState::StrEsc => {
                    if b == b'\\' {
                        self.state = ParseState::Ground;
                    } else {
                        self.esc_byte(b);
                    }
                }
            }
        }
    }

    /// Byte after ESC (also re-entered when a string sequence
    /// is aborted by a new escape).
    fn esc_byte(&mut self, b: u8) {
        match b {
            b'[' => {
                self.csi.clear();
                self.state = ParseState::Csi;
            }
            b']' => {
                self.osc.clear();
                self.osc_overflow = false;
                self.state = ParseState::Osc;
            }
            b'P' => {
                self.dcs.clear();
                self.dcs_overflow = false;
                self.state = ParseState::Dcs;
            }
            // APC (kitty graphics when it starts with G).
            b'_' => {
                self.apc.clear();
                self.apc_overflow = false;
                self.state = ParseState::Apc;
            }
            // SOS, PM: string sequences terminated by ST;
            // consumed so payloads never print.
            b'X' | b'^' => self.state = ParseState::Str,
            b'(' | b')' | b'*' | b'+' | b'#' => self.state = ParseState::Charset,
            b'7' => {
                self.saved_cursor = (self.cursor_x, self.cursor_y);
                self.state = ParseState::Ground;
            }
            b'8' => {
                self.cursor_x = self.saved_cursor.0.min(self.cols - 1);
                self.cursor_y = self.saved_cursor.1.min(self.rows - 1);
                self.state = ParseState::Ground;
            }
            b'D' => {
                self.newline();
                self.state = ParseState::Ground;
            }
            b'E' => {
                self.cursor_x = 0;
                self.newline();
                self.state = ParseState::Ground;
            }
            b'M' => {
                if self.cursor_y == self.scroll_top {
                    self.scroll_down(1);
                } else {
                    self.cursor_y = self.cursor_y.saturating_sub(1);
                }
                self.state = ParseState::Ground;
            }
            b'c' => {
                // RIS resets the screen, not the renderer's
                // cell geometry.
                let (cols, rows) = (self.cols, self.rows);
                let (cw, ch) = (self.cell_px_w, self.cell_px_h);
                *self = TermGrid::new(cols, rows);
                self.set_cell_pixel_size(cw, ch);
            }
            _ => self.state = ParseState::Ground,
        }
    }

    /// DCS string finished (ST seen). Sixel is
    /// `ESC P P1 ; P2 ; P3 q <data> ESC \\`; every other DCS
    /// (XTGETTCAP, DECRQSS, ...) is consumed and ignored.
    fn dcs_dispatch(&mut self) {
        let payload = std::mem::take(&mut self.dcs);
        let overflow = std::mem::take(&mut self.dcs_overflow);
        if overflow {
            return;
        }
        // Header: parameter bytes, then intermediates, then final.
        let mut i = 0;
        while i < payload.len() && (0x30..=0x3f).contains(&payload[i]) {
            i += 1;
        }
        let params = &payload[..i];
        let mut j = i;
        while j < payload.len() && (0x20..=0x2f).contains(&payload[j]) {
            j += 1;
        }
        if j != i || payload.get(j) != Some(&b'q') {
            return; // not sixel
        }
        let mut it = params.split(|&c| c == b';');
        let _p1 = it.next();
        let p2: u32 = it
            .next()
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if let Some(image) = parse_sixel(&payload[j + 1..], p2 == 1, self.bg) {
            self.place_image(image);
        }
    }

    /// Placement retention budget (sixel + kitty share it):
    /// oldest placements evicted first.
    fn trim_placements(&mut self) {
        while self.images.len() > MAX_PLACEMENTS
            || self
                .images
                .iter()
                .map(|pl| pl.image.width * pl.image.height)
                .sum::<usize>()
                > MAX_TOTAL_PIXELS
        {
            self.images.remove(0);
        }
    }

    fn place_image(&mut self, image: SixelImage) {
        self.place_image_sized(image, None, None);
    }

    /// Place an image at the cursor with an optional display
    /// cell box (`None` = native pixels, the sixel case; the
    /// iTerm2 `width=`/`height=` case passes a box). Cursor
    /// moves to the line below the image, same column.
    fn place_image_sized(
        &mut self,
        image: SixelImage,
        disp_cols: Option<usize>,
        disp_rows: Option<usize>,
    ) {
        let rows_spanned = disp_rows.unwrap_or_else(|| image.rows_spanned()).max(1);
        let col = self.cursor_x;
        self.images.push(ImagePlacement {
            col,
            row: self.cursor_y as isize,
            image: Arc::new(image),
            image_id: None,
            placement_id: None,
            disp_cols,
            disp_rows,
            offset_x: 0,
            offset_y: 0,
            z: 0,
        });
        self.trim_placements();
        // Cursor moves to the line below the image (xterm
        // default; DECSET 8452 "sixel scrolling" off), scrolling
        // the screen -- and the placement with it -- as needed.
        self.wrap_pending = false;
        self.cursor_x = col;
        for _ in 0..rows_spanned {
            self.newline();
        }
        self.cursor_x = col;
    }

    /// APC string finished (ST seen). Kitty graphics is
    /// `ESC _ G <control> ; <base64 payload> ESC \`; every
    /// other APC is consumed and ignored.
    fn apc_dispatch(&mut self) {
        let payload = std::mem::take(&mut self.apc);
        let overflow = std::mem::take(&mut self.apc_overflow);
        if payload.first() != Some(&b'G') {
            return;
        }
        let body = &payload[1..];
        let (control_raw, data) = match body.iter().position(|&c| c == b';') {
            Some(i) => (&body[..i], &body[i + 1..]),
            None => (body, &[][..]),
        };
        let Some(control) = parse_kitty_control(control_raw) else {
            // Malformed control data: answer EINVAL when an id
            // is still extractable, else stay silent.
            let id = kitty_raw_id(control_raw);
            self.kitty_reply(id, None, None, 0, Some("EINVAL:malformed control data"));
            self.kitty_chunk = None;
            return;
        };
        self.kitty_dispatch(control, data, overflow);
    }

    /// Send a kitty graphics reply: `ESC _ G i=<id>[,I=<n>]
    /// [,p=<pid>] ; OK | <CODE>:<message> ESC \`. Suppressed
    /// when no id/number was given (implicit-id images get no
    /// reply, per spec), by `q=1` for OK and `q=2` for errors.
    fn kitty_reply(
        &mut self,
        id: Option<u32>,
        number: Option<u32>,
        placement: Option<u32>,
        quiet: u32,
        error: Option<&str>,
    ) {
        if id.is_none() && number.is_none() {
            return;
        }
        // q=1 suppresses OK replies, q=2 suppresses those
        // and error replies too.
        match error {
            None if quiet >= 1 => return,
            Some(_) if quiet >= 2 => return,
            _ => {}
        }
        let mut out = String::from("\x1b_G");
        let mut first = true;
        for (key, value) in [("i", id), ("I", number), ("p", placement)] {
            if let Some(v) = value {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&format!("{key}={v}"));
            }
        }
        out.push(';');
        out.push_str(error.unwrap_or("OK"));
        out.push_str("\x1b\\");
        self.respond(out.as_bytes());
    }

    fn kitty_dispatch(&mut self, control: Vec<(u8, String)>, data: &[u8], overflow: bool) {
        let get = |k: u8| {
            control
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.as_str())
        };
        let more = get(b'm') == Some("1");
        // Chunk continuation: a command carrying only `m` (and
        // optionally `q`) while a transfer is in progress
        // appends to it. Any other command abandons the
        // in-progress transfer (chunks must be consecutive).
        let is_continuation = control.iter().all(|(k, _)| matches!(k, b'm' | b'q'));
        if self.kitty_chunk.is_some() && is_continuation {
            let mut chunk = self.kitty_chunk.take().unwrap();
            if chunk.payload.len() + data.len() > MAX_KITTY_B64 {
                chunk.overflow = true;
            } else {
                chunk.payload.extend_from_slice(data);
            }
            chunk.overflow |= overflow;
            if more {
                self.kitty_chunk = Some(chunk);
            } else {
                let payload = chunk.payload;
                self.kitty_command(chunk.control, &payload, chunk.overflow);
            }
            return;
        }
        self.kitty_chunk = None;
        if more {
            // First chunk of a transfer. Only transmit actions
            // chunk; anything else with m=1 is an error.
            let action = get(b'a')
                .map(|v| v.as_bytes().first().copied())
                .unwrap_or(Some(b't'));
            if !matches!(action, Some(b't' | b'T')) {
                let (id, number, quiet) = kitty_ids(&control);
                self.kitty_reply(
                    id,
                    number,
                    None,
                    quiet,
                    Some("EINVAL:m=1 on non-transmit action"),
                );
                return;
            }
            self.kitty_chunk = Some(KittyChunk {
                control,
                payload: data.to_vec(),
                overflow,
            });
            return;
        }
        self.kitty_command(control, data, overflow);
    }

    fn kitty_command(&mut self, control: Vec<(u8, String)>, data: &[u8], overflow: bool) {
        let ctl = KittyControl::parse(&control);
        let (reply_id, reply_number, quiet) = kitty_ids(&control);
        let fail = |grid: &mut Self, msg: &'static str| {
            grid.kitty_reply(reply_id, reply_number, ctl.placement, quiet, Some(msg));
        };
        if overflow {
            fail(self, "ENOMEM:payload too large");
            return;
        }
        if ctl.malformed {
            fail(self, "EINVAL:malformed control data");
            return;
        }
        if reply_id.is_some() && reply_number.is_some() {
            fail(self, "EINVAL:i and I are mutually exclusive");
            return;
        }
        match ctl.action {
            b't' | b'T' => self.kitty_transmit(&ctl, data, ctl.action == b'T'),
            b'q' => {
                // Query: validate like a transmit but store and
                // display nothing. This is the support probe.
                match kitty_validate_transmit(&ctl) {
                    Ok(()) => self.kitty_reply(reply_id, reply_number, None, quiet, None),
                    Err(msg) => fail(self, msg),
                }
            }
            b'p' => self.kitty_place_existing(&ctl),
            b'd' => self.kitty_delete(&ctl),
            // Animation frames / playback / composition and
            // anything unknown: honest error, never silence
            // when the client gave an id to answer to.
            b'f' | b'a' | b'c' => fail(self, "ENOTSUPPORTED:animation not supported"),
            _ => fail(self, "EINVAL:unknown action"),
        }
    }

    fn kitty_transmit(&mut self, ctl: &KittyControl, data: &[u8], display: bool) {
        let quiet = ctl.quiet;
        let fail = |grid: &mut Self, msg: &'static str| {
            grid.kitty_reply(ctl.id, ctl.number, ctl.placement, quiet, Some(msg));
        };
        if let Err(msg) = kitty_validate_transmit(ctl) {
            fail(self, msg);
            return;
        }
        if display && ctl.virtual_placement {
            fail(self, "ENOTSUPPORTED:unicode placeholders not supported");
            return;
        }
        if ctl.relative {
            fail(self, "ENOTSUPPORTED:relative placements not supported");
            return;
        }
        let Some(decoded) = base64_decode(data) else {
            fail(self, "EINVAL:invalid base64 payload");
            return;
        };
        if decoded.len() > MAX_KITTY_DECODED {
            fail(self, "ENOMEM:payload too large");
            return;
        }
        if let Some(size) = ctl.size {
            if size != decoded.len() {
                fail(self, "EINVAL:size does not match payload");
                return;
            }
        }
        let image = match decode_kitty_image(ctl, &decoded) {
            Ok(image) => image,
            Err(msg) => {
                fail(self, msg);
                return;
            }
        };
        // Resolve the image id: explicit `i`, else a fresh id
        // for `I=` (reported in the reply), else an implicit
        // id that gets no reply.
        let id = match ctl.id {
            Some(id) if id != 0 => id,
            _ => self.alloc_kitty_id(),
        };
        // Retransmitting an id replaces the image and removes
        // its old placements.
        self.images.retain(|pl| pl.image_id != Some(id));
        self.kitty_images.retain(|img| img.id != id);
        self.kitty_seq += 1;
        let seq = self.kitty_seq;
        self.kitty_images.push(StoredImage {
            id,
            number: ctl.number,
            image: Arc::new(image),
            seq,
        });
        self.trim_kitty_images();
        if display {
            if let Err(msg) = self.kitty_place(ctl, id) {
                // The image stays stored; only placement failed.
                self.kitty_reply(
                    ctl.id.or(ctl.number.map(|_| id)),
                    ctl.number,
                    ctl.placement,
                    quiet,
                    Some(msg),
                );
                return;
            }
        }
        self.kitty_reply(
            ctl.id.or(ctl.number.map(|_| id)),
            ctl.number,
            ctl.placement,
            quiet,
            None,
        );
    }

    fn kitty_place_existing(&mut self, ctl: &KittyControl) {
        let quiet = ctl.quiet;
        if ctl.virtual_placement {
            self.kitty_reply(
                ctl.id,
                ctl.number,
                ctl.placement,
                quiet,
                Some("ENOTSUPPORTED:unicode placeholders not supported"),
            );
            return;
        }
        if ctl.relative {
            self.kitty_reply(
                ctl.id,
                ctl.number,
                ctl.placement,
                quiet,
                Some("ENOTSUPPORTED:relative placements not supported"),
            );
            return;
        }
        let Some(id) = self.resolve_kitty_id(ctl) else {
            self.kitty_reply(
                ctl.id,
                ctl.number,
                ctl.placement,
                quiet,
                Some("ENOENT:no such image"),
            );
            return;
        };
        match self.kitty_place(ctl, id) {
            Ok(()) => self.kitty_reply(
                ctl.id.or(ctl.number.map(|_| id)),
                ctl.number,
                ctl.placement,
                quiet,
                None,
            ),
            Err(msg) => self.kitty_reply(ctl.id, ctl.number, ctl.placement, quiet, Some(msg)),
        }
    }

    /// Place stored image `id` at the cursor per the display
    /// keys (source rect `x/y/w/h`, cell box `c/r`, offset
    /// `X/Y`, z-index, cursor policy `C`). A nonzero placement
    /// id replaces the existing placement with the same
    /// (image, placement) pair.
    fn kitty_place(&mut self, ctl: &KittyControl, id: u32) -> Result<(), &'static str> {
        let Some(stored) = self.kitty_images.iter().find(|img| img.id == id) else {
            return Err("ENOENT:no such image");
        };
        let image = Arc::clone(&stored.image);
        let image = crop_image(&image, ctl)?;
        let (disp_cols, disp_rows) = kitty_disp_cells(ctl, &image)?;
        let cols_spanned = disp_cols
            .unwrap_or_else(|| (image.width as f32 / CELL_W).ceil() as usize)
            .max(1);
        let rows_spanned = disp_rows.unwrap_or_else(|| image.rows_spanned()).max(1);
        if let Some(pid) = ctl.placement.filter(|p| *p != 0) {
            self.images
                .retain(|pl| !(pl.image_id == Some(id) && pl.placement_id == Some(pid)));
        }
        let (col, row) = (self.cursor_x, self.cursor_y as isize);
        self.images.push(ImagePlacement {
            col,
            row,
            image,
            image_id: Some(id),
            placement_id: ctl.placement.filter(|p| *p != 0),
            disp_cols,
            disp_rows,
            offset_x: ctl.offset_x.min(4096),
            offset_y: ctl.offset_y.min(4096),
            z: ctl.z,
        });
        self.trim_placements();
        if !ctl.no_cursor_move {
            // Cursor lands on the cell after the image's last
            // column, on its last row, wrapping and scrolling
            // as needed (the placement scrolls with the text).
            let advance = col + cols_spanned;
            let target_col = advance % self.cols.max(1);
            let extra_rows = advance / self.cols.max(1);
            let target_row = self.cursor_y + rows_spanned - 1 + extra_rows;
            self.wrap_pending = false;
            if target_row >= self.rows {
                let scroll = target_row - (self.rows - 1);
                // scroll_up caps at the region height; loop the
                // remainder through newline-style scrolling.
                let mut left = scroll;
                while left > 0 {
                    let step = left.min(self.rows);
                    self.scroll_up(step);
                    left -= step;
                    if step == 0 {
                        break;
                    }
                }
                self.cursor_y = self.rows - 1;
            } else {
                self.cursor_y = target_row;
            }
            self.cursor_x = target_col.min(self.cols - 1);
        }
        Ok(())
    }

    fn alloc_kitty_id(&mut self) -> u32 {
        loop {
            let id = self.next_kitty_id;
            self.next_kitty_id = self.next_kitty_id.wrapping_add(1).max(1);
            if !self.kitty_images.iter().any(|img| img.id == id) {
                return id;
            }
        }
    }

    /// Image id for a command: explicit `i`, else the newest
    /// image with number `I`.
    fn resolve_kitty_id(&self, ctl: &KittyControl) -> Option<u32> {
        if let Some(id) = ctl.id.filter(|i| *i != 0) {
            return self
                .kitty_images
                .iter()
                .any(|img| img.id == id)
                .then_some(id);
        }
        let number = ctl.number?;
        self.kitty_images
            .iter()
            .filter(|img| img.number == Some(number))
            .max_by_key(|img| img.seq)
            .map(|img| img.id)
    }

    fn trim_kitty_images(&mut self) {
        while self.kitty_images.len() > MAX_KITTY_IMAGES
            || self
                .kitty_images
                .iter()
                .map(|img| img.image.width * img.image.height)
                .sum::<usize>()
                > MAX_TOTAL_PIXELS
        {
            if self.kitty_images.len() <= 1 {
                break;
            }
            self.kitty_images.remove(0);
        }
    }

    /// `a=d`: delete placements by selector `d` (default `a`).
    /// Lowercase removes placements only; uppercase also frees
    /// the stored image data once no placement of it remains.
    /// Only kitty placements are touched; sixel placements
    /// (no image id) are never deleted by kitty commands.
    fn kitty_delete(&mut self, ctl: &KittyControl) {
        let quiet = ctl.quiet;
        let mode = ctl.delete.unwrap_or(b'a');
        if matches!(mode, b'f' | b'F') {
            self.kitty_reply(
                ctl.id,
                ctl.number,
                ctl.placement,
                quiet,
                Some("ENOTSUPPORTED:animation frames not supported"),
            );
            return;
        }
        if !matches!(
            mode,
            b'a' | b'A'
                | b'i'
                | b'I'
                | b'n'
                | b'N'
                | b'r'
                | b'R'
                | b'c'
                | b'C'
                | b'p'
                | b'P'
                | b'q'
                | b'Q'
                | b'x'
                | b'X'
                | b'y'
                | b'Y'
                | b'z'
                | b'Z'
        ) {
            self.kitty_reply(
                ctl.id,
                ctl.number,
                ctl.placement,
                quiet,
                Some("EINVAL:unknown delete mode"),
            );
            return;
        }
        let free_data = mode.is_ascii_uppercase();
        let lower = mode.to_ascii_lowercase();
        // Target image for id/number selectors.
        let target_id = match lower {
            b'i' => ctl.id.filter(|i| *i != 0),
            b'n' => self.resolve_kitty_id(ctl),
            _ => None,
        };
        if matches!(lower, b'i' | b'n')
            && target_id
                .map(|id| !self.kitty_images.iter().any(|img| img.id == id))
                .unwrap_or(true)
        {
            self.kitty_reply(
                ctl.id,
                ctl.number,
                ctl.placement,
                quiet,
                Some("ENOENT:no such image"),
            );
            return;
        }
        let (cx, cy) = (self.cursor_x, self.cursor_y as isize);
        let contains = |pl: &ImagePlacement, col: usize, row: isize| {
            col >= pl.col
                && col < pl.col + pl.cols_spanned()
                && row >= pl.row
                && row < pl.row + pl.rows_spanned() as isize
        };
        let mut removed_ids: Vec<u32> = Vec::new();
        self.images.retain(|pl| {
            let Some(image_id) = pl.image_id else {
                return true; // sixel: untouched
            };
            let hit = match lower {
                b'a' => pl.row + pl.rows_spanned() as isize > 0 && pl.row < self.rows as isize,
                b'i' | b'n' => {
                    Some(image_id) == target_id
                        && ctl
                            .placement
                            .filter(|p| *p != 0)
                            .map(|pid| pl.placement_id == Some(pid))
                            .unwrap_or(true)
                }
                b'r' => {
                    let (lo, hi) = (ctl.x as u32, ctl.y as u32);
                    image_id >= lo.min(hi) && image_id <= lo.max(hi)
                }
                b'c' => contains(pl, cx, cy),
                b'p' => contains(pl, ctl.x.saturating_sub(1), ctl.y as isize - 1),
                b'q' => contains(pl, ctl.x.saturating_sub(1), ctl.y as isize - 1) && pl.z == ctl.z,
                b'x' => {
                    let col = ctl.x.saturating_sub(1);
                    col >= pl.col && col < pl.col + pl.cols_spanned()
                }
                b'y' => {
                    let row = ctl.y as isize - 1;
                    row >= pl.row && row < pl.row + pl.rows_spanned() as isize
                }
                b'z' => pl.z == ctl.z,
                _ => false,
            };
            if hit && !removed_ids.contains(&image_id) {
                removed_ids.push(image_id);
            }
            !hit
        });
        if free_data {
            // Free stored data for images whose placements this
            // delete removed and that no placement still shows.
            // For id/range selectors the targeted images are
            // freed even if they had no placement on screen.
            let mut candidates = removed_ids;
            match lower {
                b'i' | b'n' => {
                    if let Some(id) = target_id {
                        if !candidates.contains(&id) {
                            candidates.push(id);
                        }
                    }
                }
                b'r' => {
                    let (lo, hi) = (
                        (ctl.x as u32).min(ctl.y as u32),
                        (ctl.x as u32).max(ctl.y as u32),
                    );
                    for img in &self.kitty_images {
                        if img.id >= lo && img.id <= hi && !candidates.contains(&img.id) {
                            candidates.push(img.id);
                        }
                    }
                }
                _ => {}
            }
            self.kitty_images.retain(|img| {
                !candidates.contains(&img.id)
                    || self.images.iter().any(|pl| pl.image_id == Some(img.id))
            });
        }
        // Replies only when the client named an image.
        if ctl.id.is_some() || ctl.number.is_some() {
            self.kitty_reply(ctl.id, ctl.number, ctl.placement, quiet, None);
        }
    }

    fn osc_dispatch(&mut self) {
        let payload = std::mem::take(&mut self.osc);
        let overflow = std::mem::take(&mut self.osc_overflow);
        if let Some(rest) = payload.strip_prefix(b"1337;") {
            if !overflow {
                self.iterm2_dispatch(rest);
            } else {
                // Over-cap part: the whole transfer is dropped,
                // never a truncated image.
                self.iterm2_chunk = None;
            }
            return;
        }
        let s = String::from_utf8_lossy(&payload);
        if let Some((kind, rest)) = s.split_once(';') {
            if matches!(kind, "0" | "1" | "2") {
                self.title = rest.to_string();
            }
        }
    }

    /// OSC 1337 (iTerm2) dispatch. Inline images are
    /// `File=<args>:<base64>`; the multipart form used through
    /// tmux is `MultipartFile=<args>:<chunk>`, then
    /// `FilePart=<chunk>`..., then `FileEnd`. Every other
    /// 1337 verb (CurrentDir, ShellIntegrationVersion, ...)
    /// is consumed and ignored, as before.
    fn iterm2_dispatch(&mut self, rest: &[u8]) {
        if let Some(body) = rest.strip_prefix(b"File=") {
            self.iterm2_chunk = None;
            if let Some(colon) = body.iter().position(|&c| c == b':') {
                self.iterm2_file(&body[..colon], &body[colon + 1..], false);
            }
        } else if let Some(body) = rest.strip_prefix(b"MultipartFile=") {
            // A new multipart transfer replaces any abandoned one.
            self.iterm2_chunk = match body.iter().position(|&c| c == b':') {
                Some(colon) => Some(Iterm2Chunk {
                    args: body[..colon].to_vec(),
                    payload: body[colon + 1..].to_vec(),
                    overflow: body.len() - colon - 1 > MAX_ITERM2_B64,
                }),
                None => None,
            };
        } else if let Some(part) = rest.strip_prefix(b"FilePart=") {
            if let Some(chunk) = &mut self.iterm2_chunk {
                if chunk.payload.len() + part.len() > MAX_ITERM2_B64 {
                    chunk.overflow = true;
                } else {
                    chunk.payload.extend_from_slice(part);
                }
            }
        } else if rest == b"FileEnd" {
            if let Some(chunk) = self.iterm2_chunk.take() {
                self.iterm2_file(&chunk.args, &chunk.payload, chunk.overflow);
            }
        }
    }

    /// One complete iTerm2 file transfer. Only `inline=1`
    /// displays; anything else is a download request, which
    /// terminal output must not turn into a file write, so it
    /// is consumed and dropped (the `name=` is never used as
    /// a path). There is no reply channel in the protocol, so
    /// malformed/oversized/unsupported payloads are dropped
    /// silently rather than printed.
    fn iterm2_file(&mut self, args_raw: &[u8], data: &[u8], overflow: bool) {
        if overflow {
            return;
        }
        let Some(args) = parse_iterm2_args(args_raw) else {
            return;
        };
        if !args.inline {
            return;
        }
        let Some(decoded) = base64_decode(data) else {
            return;
        };
        if decoded.len() > MAX_KITTY_DECODED {
            return;
        }
        if let Some(size) = args.size {
            if size != decoded.len() {
                return;
            }
        }
        let Some(image) = decode_raster_capped(&decoded) else {
            return;
        };
        let (disp_cols, disp_rows) =
            iterm2_disp_cells(&args, &image, self.cols, self.rows, self.cursor_x);
        self.place_image_sized(image, disp_cols, disp_rows);
    }

    /// Plain-text dump of the live screen (tests / debugging).
    #[cfg(test)]
    pub fn screen_text(&self) -> Vec<String> {
        (0..self.rows)
            .map(|y| {
                self.cells[y * self.cols..(y + 1) * self.cols]
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect()
    }
}

/// Decode a sixel data string (the part after `DCS ... q`).
///
/// Supported: color introducer `#Pc` / `#Pc;Pu;Px;Py;Pz`
/// (Pu 1 = HLS, 2 = RGB, both 0-100 scaled), raster attributes
/// `"Pan;Pad;Ph;Pv` (declared size honored, aspect ratio
/// recorded by encoders but pixels are drawn 1:1), repeat
/// `!Pn<char>`, graphics carriage return `$`, graphics newline
/// `-`, and data characters 0x3f..=0x7e (six vertical pixels,
/// LSB on top). Undefined palette entries fall back to the
/// 256-color palette. `transparent_bg` is P2=1; otherwise unset
/// pixels take the current background (black when the pane
/// background is transparent). Drawing past the dimension /
/// pixel caps is clipped, never allocated.
pub(crate) fn parse_sixel(data: &[u8], transparent_bg: bool, bg: Color) -> Option<SixelImage> {
    let mut palette: [Option<Color>; 256] = [None; 256];
    let mut current: usize = 0;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut pixels: Vec<Option<Color>> = Vec::new();
    let mut declared: Option<(usize, usize)> = None;
    let (mut x, mut y) = (0usize, 0usize); // y = top of current 6px band
    let (mut max_x, mut max_y) = (0usize, 0usize); // extent of set pixels

    // Grow the canvas to at least (w, h), clipped to the caps.
    // Returns the size actually granted.
    fn grow(
        pixels: &mut Vec<Option<Color>>,
        width: &mut usize,
        height: &mut usize,
        want_w: usize,
        want_h: usize,
    ) {
        let mut w = want_w.min(MAX_SIXEL_W).max(*width);
        let mut h = want_h.min(MAX_SIXEL_H).max(*height);
        if w * h > MAX_SIXEL_PIXELS {
            h = (MAX_SIXEL_PIXELS / w.max(1)).max(*height);
            if w * h > MAX_SIXEL_PIXELS {
                w = (MAX_SIXEL_PIXELS / h.max(1)).max(*width);
            }
        }
        if w == *width && h == *height {
            return;
        }
        let mut next = vec![None; w * h];
        for row in 0..*height {
            next[row * w..row * w + *width]
                .copy_from_slice(&pixels[row * *width..(row + 1) * *width]);
        }
        *pixels = next;
        *width = w;
        *height = h;
    }

    // Parse `n;n;n` starting at `i` (digits and semicolons).
    fn numbers(data: &[u8], i: &mut usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur: Option<u32> = None;
        while *i < data.len() {
            match data[*i] {
                b'0'..=b'9' => {
                    cur = Some(
                        cur.unwrap_or(0)
                            .saturating_mul(10)
                            .saturating_add((data[*i] - b'0') as u32),
                    );
                }
                b';' => {
                    out.push(cur.take().unwrap_or(0));
                }
                _ => break,
            }
            *i += 1;
        }
        if let Some(v) = cur {
            out.push(v);
        }
        out
    }

    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'#' => {
                i += 1;
                let nums = numbers(data, &mut i);
                if let Some(&pc) = nums.first() {
                    let pc = (pc.min(255)) as usize;
                    if nums.len() >= 5 {
                        let (pu, a, b, c) = (nums[1], nums[2], nums[3], nums[4]);
                        palette[pc] = Some(match pu {
                            1 => hls_to_rgb(a, b, c),
                            _ => Color::rgb(scale100(a), scale100(b), scale100(c)),
                        });
                    }
                    current = pc;
                }
            }
            b'"' => {
                i += 1;
                let nums = numbers(data, &mut i);
                if nums.len() >= 4 && nums[2] > 0 && nums[3] > 0 {
                    declared = Some((nums[2] as usize, nums[3] as usize));
                    grow(
                        &mut pixels,
                        &mut width,
                        &mut height,
                        nums[2] as usize,
                        nums[3] as usize,
                    );
                }
            }
            b'!' => {
                i += 1;
                let nums = numbers(data, &mut i);
                let count = nums.first().copied().unwrap_or(0) as usize;
                if i < data.len() && (0x3f..=0x7e).contains(&data[i]) {
                    let ch = data[i];
                    i += 1;
                    // Clamp the run to the width cap: repeats
                    // past it are clipped, not iterated.
                    let count = count.min(MAX_SIXEL_W.saturating_sub(x) + 1);
                    for _ in 0..count {
                        draw_sixel_char(
                            ch,
                            x,
                            y,
                            palette[current].unwrap_or_else(|| color_256(current as u32)),
                            &mut pixels,
                            &mut width,
                            &mut height,
                            &mut max_x,
                            &mut max_y,
                        );
                        x += 1;
                    }
                }
            }
            b'$' => {
                x = 0;
                i += 1;
            }
            b'-' => {
                x = 0;
                y = y.saturating_add(6).min(MAX_SIXEL_H);
                i += 1;
            }
            0x3f..=0x7e => {
                let ch = data[i];
                i += 1;
                draw_sixel_char(
                    ch,
                    x,
                    y,
                    palette[current].unwrap_or_else(|| color_256(current as u32)),
                    &mut pixels,
                    &mut width,
                    &mut height,
                    &mut max_x,
                    &mut max_y,
                );
                x = x.saturating_add(1).min(MAX_SIXEL_W);
            }
            _ => i += 1, // whitespace / unknown: skip
        }
    }
    if max_x == 0 && max_y == 0 && declared.is_none() {
        return None; // nothing drawn, no declared size
    }
    // Without raster attributes the image is the drawn extent;
    // with them the declared (clipped) size stands.
    let (w, h) = match declared {
        Some(_) => (width, height),
        None => (max_x, max_y),
    };
    if w == 0 || h == 0 {
        return None;
    }
    let mut out = vec![None; w * h];
    for row in 0..h.min(height) {
        out[row * w..row * w + w.min(width)]
            .copy_from_slice(&pixels[row * width..row * width + w.min(width)]);
    }
    if !transparent_bg {
        let fill = if bg.a == 0 { Color::BLACK } else { bg };
        for px in &mut out {
            if px.is_none() {
                *px = Some(fill);
            }
        }
    }
    Some(SixelImage {
        width: w,
        height: h,
        pixels: out.into(),
    })
}

#[allow(clippy::too_many_arguments)]
fn draw_sixel_char(
    ch: u8,
    x: usize,
    y: usize,
    color: Color,
    pixels: &mut Vec<Option<Color>>,
    width: &mut usize,
    height: &mut usize,
    max_x: &mut usize,
    max_y: &mut usize,
) {
    let bits = ch - 0x3f;
    if bits == 0 || x >= MAX_SIXEL_W || y >= MAX_SIXEL_H {
        return;
    }
    // Grow to cover this column/band (clipped by the caps).
    let want_w = (x + 1).min(MAX_SIXEL_W);
    let want_h = (y + 6).min(MAX_SIXEL_H);
    if want_w > *width || want_h > *height {
        let mut w = want_w.max(*width);
        let mut h = want_h.max(*height);
        if w * h > MAX_SIXEL_PIXELS {
            h = (MAX_SIXEL_PIXELS / w.max(1)).max(*height);
            if w * h > MAX_SIXEL_PIXELS {
                w = (MAX_SIXEL_PIXELS / h.max(1)).max(*width);
            }
        }
        if w != *width || h != *height {
            let mut next = vec![None; w * h];
            for row in 0..*height {
                next[row * w..row * w + *width]
                    .copy_from_slice(&pixels[row * *width..(row + 1) * *width]);
            }
            *pixels = next;
            *width = w;
            *height = h;
        }
    }
    if x >= *width {
        return;
    }
    for bit in 0..6 {
        if bits & (1 << bit) != 0 {
            let py = y + bit;
            if py < *height {
                pixels[py * *width + x] = Some(color);
                *max_x = (*max_x).max(x + 1);
                *max_y = (*max_y).max(py + 1);
            }
        }
    }
}

fn scale100(v: u32) -> u8 {
    ((v.min(100) * 255 + 50) / 100) as u8
}

/// DEC HLS: hue 0-360 with 0 at blue (120 red, 240 green),
/// lightness/saturation 0-100.
fn hls_to_rgb(h: u32, l: u32, s: u32) -> Color {
    let h = ((h % 360) + 240) % 360;
    let l = l.min(100) as f32 / 100.0;
    let s = s.min(100) as f32 / 100.0;
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h as f32 / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = match h {
        0..=59 => (c, x, 0.0),
        60..=119 => (x, c, 0.0),
        120..=179 => (0.0, c, x),
        180..=239 => (0.0, x, c),
        240..=299 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let conv = |v: f32| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    Color::rgb(conv(r), conv(g), conv(b))
}

/// Parsed kitty graphics control data (`key=value` pairs).
/// Unknown keys are ignored (forward compatibility), except
/// the relative-placement keys, which we reject honestly
/// instead of silently misplacing the image.
#[derive(Default)]
struct KittyControl {
    action: u8,
    format: u32,
    medium: u8,
    width: usize,
    height: usize,
    size: Option<usize>,
    data_offset: usize,
    id: Option<u32>,
    number: Option<u32>,
    placement: Option<u32>,
    cols: Option<usize>,
    rows: Option<usize>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    offset_x: usize,
    offset_y: usize,
    z: i32,
    no_cursor_move: bool,
    quiet: u32,
    delete: Option<u8>,
    virtual_placement: bool,
    relative: bool,
    compression: Option<u8>,
    malformed: bool,
}

impl KittyControl {
    fn parse(control: &[(u8, String)]) -> Self {
        let mut ctl = KittyControl {
            action: b't',
            format: 32,
            medium: b'd',
            ..Default::default()
        };
        let num = |ctl: &mut KittyControl, value: &str| -> usize {
            match value.parse::<u64>() {
                Ok(v) => v.min(usize::MAX as u64) as usize,
                Err(_) => {
                    ctl.malformed = true;
                    0
                }
            }
        };
        for (key, value) in control {
            match key {
                b'a' => ctl.action = value.as_bytes().first().copied().unwrap_or(0),
                b'f' => ctl.format = num(&mut ctl, value) as u32,
                b't' => ctl.medium = value.as_bytes().first().copied().unwrap_or(0),
                b's' => ctl.width = num(&mut ctl, value),
                b'v' => ctl.height = num(&mut ctl, value),
                b'S' => ctl.size = Some(num(&mut ctl, value)),
                b'O' => ctl.data_offset = num(&mut ctl, value),
                b'i' => ctl.id = Some(num(&mut ctl, value).min(u32::MAX as usize) as u32),
                b'I' => ctl.number = Some(num(&mut ctl, value).min(u32::MAX as usize) as u32),
                b'p' => ctl.placement = Some(num(&mut ctl, value).min(u32::MAX as usize) as u32),
                b'c' => ctl.cols = Some(num(&mut ctl, value)),
                b'r' => ctl.rows = Some(num(&mut ctl, value)),
                b'x' => ctl.x = num(&mut ctl, value),
                b'y' => ctl.y = num(&mut ctl, value),
                b'w' => ctl.w = num(&mut ctl, value),
                b'h' => ctl.h = num(&mut ctl, value),
                b'X' => ctl.offset_x = num(&mut ctl, value),
                b'Y' => ctl.offset_y = num(&mut ctl, value),
                b'z' => match value.parse::<i64>() {
                    Ok(v) => ctl.z = v.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                    Err(_) => ctl.malformed = true,
                },
                b'C' => ctl.no_cursor_move = num(&mut ctl, value) == 1,
                b'q' => ctl.quiet = num(&mut ctl, value) as u32,
                b'd' => ctl.delete = value.as_bytes().first().copied(),
                b'U' => ctl.virtual_placement = num(&mut ctl, value) == 1,
                b'o' => ctl.compression = value.as_bytes().first().copied(),
                b'P' | b'Q' | b'H' | b'V' => ctl.relative = true,
                _ => {}
            }
        }
        ctl
    }
}

/// Split raw control bytes into key/value pairs. `None` when a
/// pair is not `key=value` with a single-byte key.
fn parse_kitty_control(raw: &[u8]) -> Option<Vec<(u8, String)>> {
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for pair in raw.split(|&c| c == b',') {
        if pair.len() < 3 || pair[1] != b'=' {
            return None;
        }
        out.push((pair[0], String::from_utf8_lossy(&pair[2..]).into_owned()));
    }
    Some(out)
}

/// Best-effort image id from malformed control data, so the
/// EINVAL reply can still be addressed.
fn kitty_raw_id(raw: &[u8]) -> Option<u32> {
    for pair in raw.split(|&c| c == b',') {
        if pair.len() >= 3 && pair[0] == b'i' && pair[1] == b'=' {
            return std::str::from_utf8(&pair[2..]).ok()?.parse().ok();
        }
    }
    None
}

fn kitty_ids(control: &[(u8, String)]) -> (Option<u32>, Option<u32>, u32) {
    let get = |k: u8| {
        control
            .iter()
            .rev()
            .find(|(key, _)| *key == k)
            .and_then(|(_, v)| v.parse::<u32>().ok())
    };
    (get(b'i'), get(b'I'), get(b'q').unwrap_or(0))
}

/// Validate the transmission keys shared by `a=t`/`a=T`/`a=q`.
/// Only direct transmission (`t=d`) is supported: file,
/// temp-file and shared-memory media would let terminal
/// output name local files to read and display, so they get
/// an honest ENOTSUPPORTED instead.
fn kitty_validate_transmit(ctl: &KittyControl) -> Result<(), &'static str> {
    if ctl.medium != b'd' {
        return Err("ENOTSUPPORTED:only direct transmission is supported");
    }
    if !matches!(ctl.format, 24 | 32 | 100) {
        return Err("ENOTSUPPORTED:unsupported image format");
    }
    if let Some(o) = ctl.compression {
        if o != b'z' {
            return Err("ENOTSUPPORTED:unsupported compression");
        }
    }
    if ctl.data_offset != 0 {
        return Err("ENOTSUPPORTED:data offset not supported");
    }
    if ctl.format != 100 {
        if ctl.width == 0 || ctl.height == 0 {
            return Err("EINVAL:width and height are required");
        }
        if ctl.width > MAX_SIXEL_W
            || ctl.height > MAX_SIXEL_H
            || ctl
                .width
                .checked_mul(ctl.height)
                .is_none_or(|px| px > MAX_SIXEL_PIXELS)
        {
            return Err("ENOMEM:image too large");
        }
    }
    Ok(())
}

/// Decode a transmitted payload (already base64-decoded) into
/// pixels: `f=24` RGB, `f=32` RGBA (alpha 0 = transparent),
/// `f=100` PNG via the render crate's decoder, with the IHDR
/// dimensions checked against the caps before decoding so a
/// hostile header cannot force a huge allocation. `o=z`
/// zlib-decompresses first, bounded to the expected size.
fn decode_kitty_image(ctl: &KittyControl, data: &[u8]) -> Result<SixelImage, &'static str> {
    let raw: Vec<u8>;
    let data: &[u8] = if ctl.compression == Some(b'z') {
        let expected = match ctl.format {
            24 => ctl.width * ctl.height * 3,
            32 => ctl.width * ctl.height * 4,
            _ => MAX_KITTY_DECODED,
        };
        raw = render::image::inflate_zlib_limited(data, expected)
            .map_err(|_| "EINVAL:invalid zlib payload")?;
        &raw
    } else {
        data
    };
    match ctl.format {
        24 | 32 => {
            let bpp = if ctl.format == 24 { 3 } else { 4 };
            if data.len() != ctl.width * ctl.height * bpp {
                return Err("EINVAL:payload size does not match dimensions");
            }
            let mut pixels = Vec::with_capacity(ctl.width * ctl.height);
            for px in data.chunks_exact(bpp) {
                pixels.push(if bpp == 4 && px[3] == 0 {
                    None
                } else if bpp == 4 {
                    Some(Color::rgba(px[0], px[1], px[2], px[3]))
                } else {
                    Some(Color::rgb(px[0], px[1], px[2]))
                });
            }
            Ok(SixelImage {
                width: ctl.width,
                height: ctl.height,
                pixels: pixels.into(),
            })
        }
        100 => {
            // IHDR is the first chunk: signature (8), length
            // (4), "IHDR" (4), width (4 BE), height (4 BE).
            if data.len() < 24 || !data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
                return Err("EINVAL:invalid PNG payload");
            }
            let w = u32::from_be_bytes(data[16..20].try_into().unwrap()) as usize;
            let h = u32::from_be_bytes(data[20..24].try_into().unwrap()) as usize;
            if w == 0 || h == 0 {
                return Err("EINVAL:invalid PNG payload");
            }
            if w > MAX_SIXEL_W
                || h > MAX_SIXEL_H
                || w.checked_mul(h).is_none_or(|px| px > MAX_SIXEL_PIXELS)
            {
                return Err("ENOMEM:image too large");
            }
            let img = render::image::decode_png(data).map_err(|_| "EINVAL:invalid PNG payload")?;
            if img.width as usize != w || img.height as usize != h {
                return Err("EINVAL:invalid PNG payload");
            }
            let pixels: Vec<Option<Color>> = img
                .pixels
                .iter()
                .map(|&argb| {
                    let c = Color::from_argb_u32(argb);
                    (c.a != 0).then_some(c)
                })
                .collect();
            Ok(SixelImage {
                width: w,
                height: h,
                pixels: pixels.into(),
            })
        }
        _ => Err("ENOTSUPPORTED:unsupported image format"),
    }
}

/// Apply the source rectangle (`x/y/w/h`; `w`/`h` 0 = to the
/// edge, clamped to the image). A full-image rect shares the
/// stored pixels instead of copying.
fn crop_image(
    image: &Arc<SixelImage>,
    ctl: &KittyControl,
) -> Result<Arc<SixelImage>, &'static str> {
    if ctl.x >= image.width || ctl.y >= image.height {
        return Err("EINVAL:source rectangle outside image");
    }
    let w = if ctl.w == 0 {
        image.width - ctl.x
    } else {
        ctl.w.min(image.width - ctl.x)
    };
    let h = if ctl.h == 0 {
        image.height - ctl.y
    } else {
        ctl.h.min(image.height - ctl.y)
    };
    if ctl.x == 0 && ctl.y == 0 && w == image.width && h == image.height {
        return Ok(Arc::clone(image));
    }
    let mut pixels = Vec::with_capacity(w * h);
    for row in ctl.y..ctl.y + h {
        pixels.extend_from_slice(
            &image.pixels[row * image.width + ctl.x..row * image.width + ctl.x + w],
        );
    }
    Ok(Arc::new(SixelImage {
        width: w,
        height: h,
        pixels: pixels.into(),
    }))
}

/// Display cell box from `c`/`r`: both given = that box; one
/// given = the other computed to preserve aspect (at the
/// model's cell metrics); neither = native pixels (`None`).
fn kitty_disp_cells(
    ctl: &KittyControl,
    image: &SixelImage,
) -> Result<(Option<usize>, Option<usize>), &'static str> {
    let cap = |v: usize| v.clamp(1, MAX_KITTY_CELLS);
    match (ctl.cols, ctl.rows) {
        (Some(c), Some(r)) => {
            if c == 0 || r == 0 || c > MAX_KITTY_CELLS || r > MAX_KITTY_CELLS {
                return Err("ENOMEM:display size too large");
            }
            Ok((Some(c), Some(r)))
        }
        (Some(c), None) => {
            if c == 0 || c > MAX_KITTY_CELLS {
                return Err("ENOMEM:display size too large");
            }
            let rows =
                (c as f32 * CELL_W * image.height as f32 / image.width.max(1) as f32 / CELL_H)
                    .ceil() as usize;
            Ok((Some(c), Some(cap(rows))))
        }
        (None, Some(r)) => {
            if r == 0 || r > MAX_KITTY_CELLS {
                return Err("ENOMEM:display size too large");
            }
            let cols =
                (r as f32 * CELL_H * image.width as f32 / image.height.max(1) as f32 / CELL_W)
                    .ceil() as usize;
            Ok((Some(cap(cols)), Some(r)))
        }
        (None, None) => Ok((None, None)),
    }
}

/// iTerm2 `File=` arguments we honor. `name=`/`type=` are
/// parsed past and ignored: the name is never used as a path
/// and the type never overrides format sniffing.
struct Iterm2Args {
    inline: bool,
    size: Option<usize>,
    width: Option<Iterm2Dim>,
    height: Option<Iterm2Dim>,
    preserve_aspect: bool,
}

/// A `width=`/`height=` value: bare number = cells, `Npx` =
/// pixels, `N%` = percent of the grid, `auto` = native.
#[derive(Clone, Copy)]
enum Iterm2Dim {
    Cells(f32),
    Pixels(f32),
    Percent(f32),
}

fn parse_iterm2_dim(value: &str) -> Option<Option<Iterm2Dim>> {
    // Outer None = malformed (refuse the image rather than
    // guess a size); inner None = `auto`.
    if value == "auto" {
        return Some(None);
    }
    let (num, dim): (&str, fn(f32) -> Iterm2Dim) = if let Some(n) = value.strip_suffix("px") {
        (n, Iterm2Dim::Pixels)
    } else if let Some(n) = value.strip_suffix('%') {
        (n, Iterm2Dim::Percent)
    } else {
        (value, Iterm2Dim::Cells)
    };
    let v: f32 = num.parse().ok()?;
    (v.is_finite() && v > 0.0).then_some(Some(dim(v)))
}

/// Parse the `;`-separated `key=value` argument string.
/// `None` on a malformed honored value (bad size/dimension);
/// unknown keys are ignored for forward compatibility.
fn parse_iterm2_args(raw: &[u8]) -> Option<Iterm2Args> {
    let mut args = Iterm2Args {
        inline: false,
        size: None,
        width: None,
        height: None,
        preserve_aspect: true,
    };
    if raw.is_empty() {
        return Some(args);
    }
    for pair in raw.split(|&c| c == b';') {
        if pair.is_empty() {
            continue;
        }
        let eq = pair.iter().position(|&c| c == b'=')?;
        let key = std::str::from_utf8(&pair[..eq]).ok()?;
        let value = std::str::from_utf8(&pair[eq + 1..]).ok()?;
        match key {
            "inline" => args.inline = value == "1",
            "size" => args.size = Some(value.parse().ok()?),
            "width" => args.width = parse_iterm2_dim(value)?,
            "height" => args.height = parse_iterm2_dim(value)?,
            "preserveAspectRatio" => args.preserve_aspect = value != "0",
            _ => {}
        }
    }
    Some(args)
}

/// Display cell box for an iTerm2 image. One dimension given:
/// the other follows the aspect ratio at the model's cell
/// metrics. Both given: fit inside the box preserving aspect
/// (the default), or stretch to it exactly with
/// `preserveAspectRatio=0`. Neither: native pixels, scaled
/// down to the columns remaining on the line when wider
/// (iTerm2 never lets an auto image overflow the pane).
/// Boxes are clamped to the shared cell cap; the protocol
/// has no error reply, so clamping beats dropping.
fn iterm2_disp_cells(
    args: &Iterm2Args,
    image: &SixelImage,
    grid_cols: usize,
    grid_rows: usize,
    cursor_x: usize,
) -> (Option<usize>, Option<usize>) {
    let cap = |v: f32| (v.ceil() as usize).clamp(1, MAX_KITTY_CELLS);
    let req_cols = args.width.map(|d| {
        cap(match d {
            Iterm2Dim::Cells(n) => n,
            Iterm2Dim::Pixels(n) => n / CELL_W,
            Iterm2Dim::Percent(n) => n / 100.0 * grid_cols as f32,
        })
    });
    let req_rows = args.height.map(|d| {
        cap(match d {
            Iterm2Dim::Cells(n) => n,
            Iterm2Dim::Pixels(n) => n / CELL_H,
            Iterm2Dim::Percent(n) => n / 100.0 * grid_rows as f32,
        })
    });
    let (w, h) = (image.width.max(1) as f32, image.height.max(1) as f32);
    let rows_for_cols = |cols: usize| cap(cols as f32 * CELL_W * h / w / CELL_H);
    let cols_for_rows = |rows: usize| cap(rows as f32 * CELL_H * w / h / CELL_W);
    match (req_cols, req_rows) {
        (Some(c), Some(r)) if args.preserve_aspect => {
            // Fit inside the box: shrink whichever dimension
            // the aspect ratio overflows.
            if rows_for_cols(c) <= r {
                (Some(c), Some(rows_for_cols(c)))
            } else {
                (Some(cols_for_rows(r).min(c)), Some(r))
            }
        }
        (Some(c), Some(r)) => (Some(c), Some(r)),
        (Some(c), None) => (Some(c), Some(rows_for_cols(c))),
        (None, Some(r)) => (Some(cols_for_rows(r)), Some(r)),
        (None, None) => {
            let native_cols = cap(w / CELL_W);
            let avail = grid_cols.saturating_sub(cursor_x).max(1);
            if native_cols > avail {
                (Some(avail), Some(rows_for_cols(avail)))
            } else {
                (None, None)
            }
        }
    }
}

/// Dimensions declared in a raster header, when cheaply
/// parseable, so a hostile header is refused against the
/// caps *before* a decoder allocates for it (the render
/// decoders' own ceilings are far above the terminal caps).
/// `None` = not parseable here; the post-decode cap check in
/// `decode_raster_capped` still applies.
fn raster_header_dims(data: &[u8]) -> Option<(usize, usize)> {
    let be32 = |i: usize| {
        data.get(i..i + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize)
    };
    let le16 = |i: usize| {
        data.get(i..i + 2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize)
    };
    let le32 = |i: usize| {
        data.get(i..i + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
    };
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        // PNG IHDR width/height (BE) after sig+len+"IHDR".
        return Some((be32(16)?, be32(20)?));
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return Some((le16(6)?, le16(8)?));
    }
    if data.starts_with(b"BM") {
        // BITMAPCOREHEADER (12) stores u16s; later DIBs i32s
        // (height may be negative for top-down rows).
        return match le32(14)? {
            12 => Some((le16(18)?, le16(20)?)),
            n if n >= 40 => Some((
                (le32(18)? as u32 as i32).unsigned_abs() as usize,
                (le32(22)? as u32 as i32).unsigned_abs() as usize,
            )),
            _ => None,
        };
    }
    if data.starts_with(&[0xff, 0xd8]) {
        // JPEG: walk segments to a Start Of Frame marker
        // (SOF0-15 except DHT/JPG/DAC: C4, C8, CC).
        let mut i = 2;
        while i + 4 <= data.len() {
            if data[i] != 0xff {
                return None;
            }
            let marker = data[i + 1];
            if marker == 0xda {
                return None; // SOS before SOF: corrupt
            }
            let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
            if len < 2 || i + 2 + len > data.len() {
                return None;
            }
            if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
                if len < 7 {
                    return None;
                }
                let h = u16::from_be_bytes([data[i + 5], data[i + 6]]) as usize;
                let w = u16::from_be_bytes([data[i + 7], data[i + 8]]) as usize;
                return Some((w, h));
            }
            i += 2 + len;
        }
        return None;
    }
    if data.len() >= 30 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let read24 = |i: usize| {
            data.get(i..i + 3)
                .map(|b| (b[0] as usize) | ((b[1] as usize) << 8) | ((b[2] as usize) << 16))
        };
        return match &data[12..16] {
            b"VP8X" => Some((read24(24)? + 1, read24(27)? + 1)),
            b"VP8L" if data[20] == 0x2f => Some((
                1 + (data[21] as usize | ((data[22] as usize & 0x3f) << 8)),
                1 + ((data[22] as usize >> 6)
                    | ((data[23] as usize) << 2)
                    | ((data[24] as usize & 0x0f) << 10)),
            )),
            b"VP8 " if data[23..26] == [0x9d, 0x01, 0x2a] => {
                Some((le16(26)? & 0x3fff, le16(28)? & 0x3fff))
            }
            _ => None,
        };
    }
    if data.len() >= 2 && data[0] == b'P' && (b'1'..=b'6').contains(&data[1]) {
        // Netpbm header: magic, width, height (comments and
        // whitespace between tokens).
        let mut tokens = Vec::new();
        let mut i = 2;
        while tokens.len() < 2 && i < data.len() {
            match data[i] {
                b'#' => {
                    while i < data.len() && data[i] != b'\n' {
                        i += 1;
                    }
                }
                c if c.is_ascii_whitespace() => i += 1,
                _ => {
                    let start = i;
                    while i < data.len() && !data[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    tokens.push(
                        std::str::from_utf8(&data[start..i])
                            .ok()?
                            .parse::<usize>()
                            .ok()?,
                    );
                }
            }
        }
        if tokens.len() == 2 {
            return Some((tokens[0], tokens[1]));
        }
    }
    None
}

/// Decode an iTerm2 payload into pixels. Raster formats
/// only (PNG/JPEG/GIF/WebP/BMP/Netpbm via the render crate's
/// own decoders; animated images show their first frame) --
/// deliberately not `render::image::decode_image`, whose
/// PDF/SVG arms must never run on terminal output. Header
/// dimensions are capped before decoding and decoded
/// dimensions after, sharing the sixel caps.
fn decode_raster_capped(data: &[u8]) -> Option<SixelImage> {
    if let Some((w, h)) = raster_header_dims(data) {
        if w == 0
            || h == 0
            || w > MAX_SIXEL_W
            || h > MAX_SIXEL_H
            || w.checked_mul(h).is_none_or(|px| px > MAX_SIXEL_PIXELS)
        {
            return None;
        }
    }
    let img = if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        render::image::decode_png(data).ok()?
    } else if data.starts_with(&[0xff, 0xd8]) {
        render::jpeg::decode_jpeg(data).ok()?
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        render::gif::decode_gif(data).ok()?
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        render::webp::decode_webp(data).ok()?
    } else if data.starts_with(b"BM") {
        render::image::decode_bmp(data).ok()?
    } else if data.len() >= 2 && data[0] == b'P' && (b'1'..=b'6').contains(&data[1]) {
        render::image::decode_ppm(data).ok()?
    } else {
        return None;
    };
    let (w, h) = (img.width as usize, img.height as usize);
    if w == 0
        || h == 0
        || w > MAX_SIXEL_W
        || h > MAX_SIXEL_H
        || w.checked_mul(h).is_none_or(|px| px > MAX_SIXEL_PIXELS)
        || img.pixels.len() != w * h
    {
        return None;
    }
    let pixels: Vec<Option<Color>> = img
        .pixels
        .iter()
        .map(|&argb| {
            let c = Color::from_argb_u32(argb);
            (c.a != 0).then_some(c)
        })
        .collect();
    Some(SixelImage {
        width: w,
        height: h,
        pixels: pixels.into(),
    })
}

/// Standard base64 decode (whitespace ignored, padding
/// optional). `None` on any invalid character or length.
fn base64_decode(data: &[u8]) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = data
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let pad = clean.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &clean[..clean.len() - pad];
    if body.len() % 4 == 1 || body.contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4 + 3);
    for chunk in body.chunks(4) {
        let mut acc: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c)? << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Bracketed-paste markers (DECSET 2004): the terminal wraps a
/// paste in these so the foreground program can tell pasted text
/// from typing (a multi-line paste is inserted, not executed).
pub(crate) const BRACKETED_PASTE_START: &str = "\u{1b}[200~";
pub(crate) const BRACKETED_PASTE_END: &str = "\u{1b}[201~";

/// Strip control characters from clipboard text headed for a PTY
/// (tab kept; CRLF/CR/LF become the `\r` a terminal sends for
/// Enter). A pasted ESC sequence must never reach the shell, so
/// ESC and the other C0/C1 controls and DEL are removed.
pub(crate) fn sanitize_paste_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\r');
            }
            '\n' => out.push('\r'),
            '\t' => out.push('\t'),
            c if (c as u32) < 0x20 || ('\u{7f}'..='\u{9f}').contains(&c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Prepare clipboard text for pasting into the PTY.
///
/// With bracketed paste on (the program sent DECSET 2004), the
/// sanitized text is wrapped in `ESC[200~` .. `ESC[201~` so the
/// program inserts it literally — embedded newlines do not run
/// as commands. Any embedded paste markers in the clipboard are
/// stripped first (repeatedly, so a marker cannot be reassembled
/// by removing an inner one): a crafted clipboard must not be
/// able to close the bracket early and have the rest executed
/// as typing. With the mode off this is the safe plain paste
/// every terminal falls back to: sanitized text, newlines as
/// Enter (the caller warns when that submits command lines).
/// An all-control/empty paste prepares to an empty string either
/// way, so callers can skip sending an empty bracket.
pub(crate) fn prepare_paste(text: &str, bracketed: bool) -> String {
    if !bracketed {
        return sanitize_paste_text(text);
    }
    let mut stripped = text.to_string();
    while stripped.contains(BRACKETED_PASTE_START) || stripped.contains(BRACKETED_PASTE_END) {
        stripped = stripped
            .replace(BRACKETED_PASTE_START, "")
            .replace(BRACKETED_PASTE_END, "");
    }
    let clean = sanitize_paste_text(&stripped);
    if clean.is_empty() {
        return clean;
    }
    format!("{BRACKETED_PASTE_START}{clean}{BRACKETED_PASTE_END}")
}

fn extended_color(params: &[i64]) -> Option<(Color, usize)> {
    match params {
        [5, n, ..] => Some((color_256((*n).clamp(0, 255) as u32), 2)),
        [2, r, g, b, ..] => Some((
            Color::rgb(
                (*r).clamp(0, 255) as u8,
                (*g).clamp(0, 255) as u8,
                (*b).clamp(0, 255) as u8,
            ),
            4,
        )),
        _ => None,
    }
}

// ---- PTY session ---------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pty {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::mpsc::{channel, Receiver};

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    // forkpty is in libutil on both Linux and macOS.
    #[link(name = "util")]
    extern "C" {
        fn forkpty(amaster: *mut i32, name: *mut u8, termp: *const u8, winp: *const Winsize)
            -> i32;
        fn execvp(file: *const u8, argv: *const *const u8) -> i32;
        fn chdir(path: *const u8) -> i32;
        fn _exit(code: i32) -> !;
        fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: u64 = 0x5414;
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: u64 = 0x8008_7467; // _IOW('t', 103, struct winsize)
    const SIGHUP: i32 = 1;
    const WNOHANG: i32 = 1;

    pub struct PtySession {
        master: i32,
        child: i32,
        pub rx: Receiver<Vec<u8>>,
        pub exited: bool,
    }

    impl PtySession {
        pub fn spawn(cwd: &Path, cols: usize, rows: usize) -> std::io::Result<Self> {
            let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
            // Prebuild everything the child needs before fork: after fork
            // in a multithreaded process only async-signal-safe calls
            // (chdir/execvp/_exit) are safe.
            let shell_c =
                CString::new(shell.as_str()).unwrap_or_else(|_| CString::new("/bin/sh").unwrap());
            let dash_i = CString::new("-i").unwrap();
            let cwd_c = CString::new(cwd.as_os_str().as_bytes())
                .unwrap_or_else(|_| CString::new("/").unwrap());
            std::env::set_var("TERM", "xterm-256color");
            std::env::set_var("COLORTERM", "truecolor");
            let winsize = Winsize {
                ws_row: rows.clamp(1, u16::MAX as usize) as u16,
                ws_col: cols.clamp(1, u16::MAX as usize) as u16,
                // Embedded pane's fixed cell metrics; poll()
                // keeps these current on resize.
                ws_xpixel: (cols * super::CELL_W.round() as usize).min(u16::MAX as usize) as u16,
                ws_ypixel: (rows * super::CELL_H as usize).min(u16::MAX as usize) as u16,
            };
            let mut master: i32 = -1;
            // SAFETY: forkpty with valid out-pointer and winsize; the
            // child branch only calls chdir/execvp/_exit on prebuilt
            // CStrings.
            let pid = unsafe {
                forkpty(
                    &mut master,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &winsize,
                )
            };
            if pid < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if pid == 0 {
                // Child: session leader with the slave as controlling tty
                // (forkpty/login_tty did that). Exec the shell.
                unsafe {
                    chdir(cwd_c.as_ptr() as *const u8);
                    let argv: [*const u8; 3] = [
                        shell_c.as_ptr() as *const u8,
                        dash_i.as_ptr() as *const u8,
                        std::ptr::null(),
                    ];
                    execvp(shell_c.as_ptr() as *const u8, argv.as_ptr());
                    _exit(127);
                }
            }
            let (tx, rx) = channel::<Vec<u8>>();
            let read_fd = master;
            std::thread::spawn(move || loop {
                let mut buf = vec![0u8; 8192];
                // SAFETY: read into a live buffer on our master fd.
                let n = unsafe {
                    read(
                        read_fd,
                        buf.as_mut_ptr() as *mut std::ffi::c_void,
                        buf.len(),
                    )
                };
                if n <= 0 {
                    let _ = tx.send(Vec::new()); // EOF marker
                    break;
                }
                buf.truncate(n as usize);
                if tx.send(buf).is_err() {
                    break;
                }
            });
            Ok(Self {
                master,
                child: pid,
                rx,
                exited: false,
            })
        }

        pub fn write(&self, bytes: &[u8]) {
            let mut off = 0;
            while off < bytes.len() {
                // SAFETY: write from a live slice to our master fd.
                let n = unsafe {
                    write(
                        self.master,
                        bytes[off..].as_ptr() as *const std::ffi::c_void,
                        bytes.len() - off,
                    )
                };
                if n <= 0 {
                    break;
                }
                off += n as usize;
            }
        }

        pub fn resize(&self, cols: usize, rows: usize, xpixel: usize, ypixel: usize) {
            let winsize = Winsize {
                ws_row: rows.clamp(1, u16::MAX as usize) as u16,
                ws_col: cols.clamp(1, u16::MAX as usize) as u16,
                ws_xpixel: xpixel.min(u16::MAX as usize) as u16,
                ws_ypixel: ypixel.min(u16::MAX as usize) as u16,
            };
            // SAFETY: TIOCSWINSZ with a valid winsize pointer.
            unsafe {
                ioctl(self.master, TIOCSWINSZ, &winsize as *const Winsize);
            }
        }

        pub fn poll_exited(&mut self) -> bool {
            if self.exited {
                return true;
            }
            let mut status = 0i32;
            // SAFETY: waitpid on our child with WNOHANG.
            let r = unsafe { waitpid(self.child, &mut status, WNOHANG) };
            if r == self.child {
                self.exited = true;
            }
            self.exited
        }
    }

    impl Drop for PtySession {
        fn drop(&mut self) {
            // SAFETY: SIGHUP to our shell, close master, reap.
            unsafe {
                kill(self.child, SIGHUP);
                close(self.master);
                let mut status = 0i32;
                waitpid(self.child, &mut status, WNOHANG);
            }
        }
    }
}

/// Pure helpers for the Windows ConPTY backend, compiled on
/// Windows and in tests on any OS so the command-line, sizing
/// and environment logic is unit-tested off Windows too.
#[cfg(any(windows, test))]
mod conpty_helpers {
    /// ConPTY size is a Win32 `COORD` (i16 pair); clamp the
    /// grid size into its range, never zero.
    pub fn clamp_coord(cols: usize, rows: usize) -> (i16, i16) {
        (
            cols.clamp(1, i16::MAX as usize) as i16,
            rows.clamp(1, i16::MAX as usize) as i16,
        )
    }

    /// Shell to run on Windows: PowerShell 7 (`pwsh.exe`), then
    /// Windows PowerShell (`powershell.exe`) — both give Unix-style
    /// aliases like `ls` — then `%COMSPEC%`, else cmd.exe.
    pub fn choose_shell(comspec: Option<&str>, exists: impl Fn(&str) -> bool) -> String {
        for candidate in ["pwsh.exe", "powershell.exe"] {
            if exists(candidate) {
                return candidate.to_string();
            }
        }
        match comspec.map(str::trim) {
            Some(shell) if !shell.is_empty() => shell.to_string(),
            _ => "cmd.exe".to_string(),
        }
    }

    /// `CreateProcessW` command line for the shell: quoted when
    /// the path contains spaces, NUL-terminated wide string.
    /// The buffer must be mutable — CreateProcessW may write
    /// into it.
    pub fn command_line_wide(shell: &str) -> Vec<u16> {
        let needs_quotes =
            shell.contains([' ', '\t']) && !(shell.starts_with('"') && shell.ends_with('"'));
        let line = if needs_quotes {
            format!("\"{shell}\"")
        } else {
            shell.to_string()
        };
        line.encode_utf16().chain([0]).collect()
    }

    pub fn wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// Environment block for `CreateProcessW`
    /// (`CREATE_UNICODE_ENVIRONMENT`): `NAME=value\0` entries
    /// sorted by name, double-NUL terminated, with `TERM` /
    /// `COLORTERM` forced to what our VT parser speaks (same
    /// values the Unix backend sets). Duplicate names keep the
    /// last value; malformed names are dropped.
    pub fn build_env_block(vars: impl IntoIterator<Item = (String, String)>) -> Vec<u16> {
        let mut entries: Vec<(String, String)> = Vec::new();
        let mut set = |name: &str, value: String| {
            if name.is_empty() || name.contains('=') {
                return;
            }
            if let Some(existing) = entries
                .iter_mut()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                existing.1 = value;
            } else {
                entries.push((name.to_string(), value));
            }
        };
        for (name, value) in vars {
            set(&name, value);
        }
        set("TERM", "xterm-256color".to_string());
        set("COLORTERM", "truecolor".to_string());
        entries.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
        let mut block = Vec::new();
        for (name, value) in entries {
            block.extend(format!("{name}={value}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }
}

#[cfg(target_os = "windows")]
mod pty {
    //! Windows ConPTY backend: `CreatePseudoConsole` over two
    //! pipes, shell attached via `PROC_THREAD_ATTRIBUTE_
    //! PSEUDOCONSOLE`. The ConPTY entry points are loaded
    //! dynamically from kernel32 so the exe still starts on
    //! Windows older than 10 1809 (where spawn then reports
    //! the honest unsupported error instead). Output is VT
    //! sequences, same as the Unix PTY, so the grid/parser
    //! above is shared. Never run on real Windows yet — see
    //! docs/SHELL_INTEGRATION.md sibling caveats; the pure
    //! helpers are unit-tested on any OS.

    use super::conpty_helpers::{
        build_env_block, choose_shell, clamp_coord, command_line_wide, wide_nul,
    };
    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::mpsc::{channel, Receiver};
    use std::sync::OnceLock;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        reserved2_count: u16,
        reserved2: *mut u8,
        std_input: isize,
        std_output: isize,
        std_error: isize,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        attribute_list: *mut c_void,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProcessInformation {
        process: isize,
        thread: isize,
        process_id: u32,
        thread_id: u32,
    }

    type CreatePseudoConsoleFn =
        unsafe extern "system" fn(Coord, isize, isize, u32, *mut isize) -> i32;
    type ResizePseudoConsoleFn = unsafe extern "system" fn(isize, Coord) -> i32;
    type ClosePseudoConsoleFn = unsafe extern "system" fn(isize);

    #[derive(Clone, Copy)]
    struct ConPtyFns {
        create: CreatePseudoConsoleFn,
        resize: ResizePseudoConsoleFn,
        close: ClosePseudoConsoleFn,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreatePipe(
            read_pipe: *mut isize,
            write_pipe: *mut isize,
            pipe_attributes: *const c_void,
            size: u32,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn ReadFile(
            file: isize,
            buffer: *mut c_void,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            file: isize,
            buffer: *const c_void,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CreateProcessW(
            application_name: *const u16,
            command_line: *mut u16,
            process_attributes: *mut c_void,
            thread_attributes: *mut c_void,
            inherit_handles: i32,
            creation_flags: u32,
            environment: *mut c_void,
            current_directory: *const u16,
            startup_info: *const StartupInfoExW,
            process_information: *mut ProcessInformation,
        ) -> i32;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn InitializeProcThreadAttributeList(
            attribute_list: *mut c_void,
            attribute_count: u32,
            flags: u32,
            size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            attribute_list: *mut c_void,
            flags: u32,
            attribute: usize,
            value: *mut c_void,
            size: usize,
            previous_value: *mut c_void,
            return_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(attribute_list: *mut c_void);
        fn GetModuleHandleW(module_name: *const u16) -> isize;
        fn GetProcAddress(module: isize, proc_name: *const u8) -> *mut c_void;
    }

    /// Resolve the ConPTY entry points once. `None` on Windows
    /// older than 10 1809, where they do not exist.
    fn conpty_fns() -> Option<ConPtyFns> {
        static FNS: OnceLock<Option<ConPtyFns>> = OnceLock::new();
        *FNS.get_or_init(|| unsafe {
            let kernel32 = GetModuleHandleW(wide_nul("kernel32.dll").as_ptr());
            if kernel32 == 0 {
                return None;
            }
            let create = GetProcAddress(kernel32, b"CreatePseudoConsole\0".as_ptr());
            let resize = GetProcAddress(kernel32, b"ResizePseudoConsole\0".as_ptr());
            let close = GetProcAddress(kernel32, b"ClosePseudoConsole\0".as_ptr());
            if create.is_null() || resize.is_null() || close.is_null() {
                return None;
            }
            Some(ConPtyFns {
                create: std::mem::transmute::<*mut c_void, CreatePseudoConsoleFn>(create),
                resize: std::mem::transmute::<*mut c_void, ResizePseudoConsoleFn>(resize),
                close: std::mem::transmute::<*mut c_void, ClosePseudoConsoleFn>(close),
            })
        })
    }

    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const WAIT_OBJECT_0: u32 = 0;

    pub struct PtySession {
        fns: ConPtyFns,
        hpc: isize,
        /// Write end of the ConPTY input pipe.
        input_write: isize,
        process: isize,
        pub rx: Receiver<Vec<u8>>,
        pub exited: bool,
    }

    impl PtySession {
        pub fn spawn(cwd: &Path, cols: usize, rows: usize) -> std::io::Result<Self> {
            let fns = conpty_fns().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    crate::i18n::t("term.needs_pty"),
                )
            })?;
            let shell = choose_shell(std::env::var("COMSPEC").ok().as_deref(), |name| {
                std::env::var_os("PATH")
                    .map(|paths| std::env::split_paths(&paths).any(|d| d.join(name).is_file()))
                    .unwrap_or(false)
            });
            let mut env_block = build_env_block(std::env::vars_os().map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            }));
            let (x, y) = clamp_coord(cols, rows);
            // Pipes: we write input_write, ConPTY reads
            // input_read; ConPTY writes output_write, we read
            // output_read.
            let (mut input_read, mut input_write) = (0isize, 0isize);
            let (mut output_read, mut output_write) = (0isize, 0isize);
            // SAFETY: out-params are live locals; null security
            // attributes = non-inheritable handles, which is
            // what ConPTY wants (the attribute list, not handle
            // inheritance, attaches the child).
            unsafe {
                if CreatePipe(&mut input_read, &mut input_write, std::ptr::null(), 0) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if CreatePipe(&mut output_read, &mut output_write, std::ptr::null(), 0) == 0 {
                    let err = std::io::Error::last_os_error();
                    CloseHandle(input_read);
                    CloseHandle(input_write);
                    return Err(err);
                }
            }
            let mut hpc: isize = 0;
            // SAFETY: pipe ends are valid; ownership of
            // input_read/output_write passes to the pseudoconsole
            // session, so we close our copies right after.
            let hr = unsafe { (fns.create)(Coord { x, y }, input_read, output_write, 0, &mut hpc) };
            unsafe {
                CloseHandle(input_read);
                CloseHandle(output_write);
            }
            if hr < 0 || hpc == 0 {
                unsafe {
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                }
                return Err(std::io::Error::from_raw_os_error(hr));
            }
            // Attribute list carrying the pseudoconsole handle.
            let mut attr_size: usize = 0;
            // SAFETY: sizing call with null list, per docs.
            unsafe {
                InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
            }
            let mut attr_list = vec![0u8; attr_size];
            let attr_ptr = attr_list.as_mut_ptr() as *mut c_void;
            // SAFETY: attr_list is attr_size bytes, as queried.
            let ok = unsafe {
                InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) != 0
                    && UpdateProcThreadAttribute(
                        attr_ptr,
                        0,
                        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                        hpc as *mut c_void,
                        std::mem::size_of::<isize>(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    ) != 0
            };
            if !ok {
                let err = std::io::Error::last_os_error();
                unsafe {
                    DeleteProcThreadAttributeList(attr_ptr);
                    (fns.close)(hpc);
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                }
                return Err(err);
            }
            let startup = StartupInfoExW {
                startup_info: StartupInfoW {
                    cb: std::mem::size_of::<StartupInfoExW>() as u32,
                    reserved: std::ptr::null_mut(),
                    desktop: std::ptr::null_mut(),
                    title: std::ptr::null_mut(),
                    x: 0,
                    y: 0,
                    x_size: 0,
                    y_size: 0,
                    x_count_chars: 0,
                    y_count_chars: 0,
                    fill_attribute: 0,
                    // Zero std handles + USESTDHANDLES: the
                    // child must not inherit our console handles;
                    // ConPTY provides its stdio (MS sample).
                    flags: STARTF_USESTDHANDLES,
                    show_window: 0,
                    reserved2_count: 0,
                    reserved2: std::ptr::null_mut(),
                    std_input: 0,
                    std_output: 0,
                    std_error: 0,
                },
                attribute_list: attr_ptr,
            };
            let cwd_wide = wide_nul(&cwd.to_string_lossy());
            let mut process_info = ProcessInformation::default();
            // Try in `cwd` first; a vanished folder falls back
            // to our own directory (Unix backend ignores chdir
            // failure the same way). Command line is rebuilt
            // per attempt because CreateProcessW may modify it.
            let mut spawned = false;
            for dir in [cwd_wide.as_ptr(), std::ptr::null()] {
                let mut cmdline = command_line_wide(&shell);
                // SAFETY: all pointers are live for the call;
                // inherit_handles = FALSE (ConPTY attribute
                // attaches the child, pipes stay private).
                let ok = unsafe {
                    CreateProcessW(
                        std::ptr::null(),
                        cmdline.as_mut_ptr(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        0,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                        env_block.as_mut_ptr() as *mut c_void,
                        dir,
                        &startup,
                        &mut process_info,
                    )
                };
                if ok != 0 {
                    spawned = true;
                    break;
                }
            }
            // SAFETY: attribute list no longer needed either way.
            unsafe { DeleteProcThreadAttributeList(attr_ptr) };
            if !spawned {
                let err = std::io::Error::last_os_error();
                unsafe {
                    (fns.close)(hpc);
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                }
                return Err(err);
            }
            unsafe { CloseHandle(process_info.thread) };
            let (tx, rx) = channel::<Vec<u8>>();
            std::thread::spawn(move || {
                // Owns output_read; closes it at EOF. EOF
                // arrives when the pseudoconsole is closed
                // (Drop) — a shell exit alone may leave the
                // pipe open, which poll_exited covers.
                loop {
                    let mut buf = vec![0u8; 8192];
                    let mut read: u32 = 0;
                    // SAFETY: read into a live buffer from our
                    // pipe handle.
                    let ok = unsafe {
                        ReadFile(
                            output_read,
                            buf.as_mut_ptr() as *mut c_void,
                            buf.len() as u32,
                            &mut read,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read == 0 {
                        let _ = tx.send(Vec::new()); // EOF marker
                        break;
                    }
                    buf.truncate(read as usize);
                    if tx.send(buf).is_err() {
                        break;
                    }
                }
                unsafe { CloseHandle(output_read) };
            });
            Ok(Self {
                fns,
                hpc,
                input_write,
                process: process_info.process,
                rx,
                exited: false,
            })
        }

        pub fn write(&self, bytes: &[u8]) {
            let mut off = 0;
            while off < bytes.len() {
                let mut written: u32 = 0;
                // SAFETY: write from a live slice to our pipe.
                let ok = unsafe {
                    WriteFile(
                        self.input_write,
                        bytes[off..].as_ptr() as *const c_void,
                        (bytes.len() - off) as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    break;
                }
                off += written as usize;
            }
        }

        pub fn resize(&self, cols: usize, rows: usize, _xpixel: usize, _ypixel: usize) {
            // ConPTY COORD carries cells only; pixel size is
            // still reported via XTWINOPS 14/16.
            let (x, y) = clamp_coord(cols, rows);
            // SAFETY: hpc is our live pseudoconsole handle.
            unsafe { (self.fns.resize)(self.hpc, Coord { x, y }) };
        }

        pub fn poll_exited(&mut self) -> bool {
            if self.exited {
                return true;
            }
            // SAFETY: wait on our child process handle, no block.
            if unsafe { WaitForSingleObject(self.process, 0) } == WAIT_OBJECT_0 {
                self.exited = true;
            }
            self.exited
        }
    }

    impl Drop for PtySession {
        fn drop(&mut self) {
            // SAFETY: terminate a still-running shell, close the
            // pseudoconsole (reader thread then sees EOF and
            // closes output_read itself), release our handles.
            unsafe {
                if WaitForSingleObject(self.process, 0) != WAIT_OBJECT_0 {
                    TerminateProcess(self.process, 1);
                }
                (self.fns.close)(self.hpc);
                CloseHandle(self.input_write);
                CloseHandle(self.process);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod pty {
    use std::path::Path;
    use std::sync::mpsc::Receiver;

    pub struct PtySession {
        pub rx: Receiver<Vec<u8>>,
        pub exited: bool,
    }

    impl PtySession {
        pub fn spawn(_cwd: &Path, _cols: usize, _rows: usize) -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                crate::i18n::t("term.needs_pty"),
            ))
        }
        pub fn write(&self, _bytes: &[u8]) {}
        pub fn resize(&self, _cols: usize, _rows: usize, _xpixel: usize, _ypixel: usize) {}
        pub fn poll_exited(&mut self) -> bool {
            true
        }
    }
}

use pty::PtySession;

/// The bottom terminal pane: open/focused state, grid, session.
pub(crate) struct TerminalPane {
    pub open: bool,
    pub focused: bool,
    pub grid: TermGrid,
    session: Option<PtySession>,
    pub scroll_offset: usize,
    pub cwd: PathBuf,
    pub status: String,
    last_size: (usize, usize),
}

impl TerminalPane {
    pub fn new() -> Self {
        Self {
            open: false,
            focused: false,
            grid: TermGrid::new(100, 12),
            session: None,
            scroll_offset: 0,
            cwd: PathBuf::from("/"),
            status: String::new(),
            last_size: (0, 0),
        }
    }

    pub fn height(&self) -> f32 {
        if self.open {
            TERM_H
        } else {
            0.0
        }
    }

    pub fn toggle(&mut self, cwd: &Path) {
        if self.open {
            self.open = false;
            self.focused = false;
        } else {
            self.open = true;
            self.focused = true;
            self.scroll_offset = 0;
            if self.session.is_none()
                || self
                    .session
                    .as_mut()
                    .map(|s| s.poll_exited())
                    .unwrap_or(true)
            {
                self.spawn(cwd);
            }
        }
    }

    fn spawn(&mut self, cwd: &Path) {
        self.cwd = cwd.to_path_buf();
        self.grid = TermGrid::new(self.grid.cols, self.grid.rows);
        self.scroll_offset = 0;
        match PtySession::spawn(cwd, self.grid.cols, self.grid.rows) {
            Ok(session) => {
                self.session = Some(session);
                self.status = format!(
                    "{} · {}",
                    if cfg!(windows) {
                        "PowerShell".to_string()
                    } else {
                        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
                    },
                    cwd.display()
                );
            }
            Err(e) => {
                self.session = None;
                self.status = crate::i18n::tf("term.unavailable", &[("error", &e.to_string())]);
            }
        }
    }

    pub fn restart(&mut self, cwd: &Path) {
        self.session = None;
        self.spawn(cwd);
        self.focused = true;
    }

    /// Drain PTY output into the grid; sync size with the pane geometry.
    /// Returns true when the screen changed.
    pub fn poll(&mut self, cols: usize, rows: usize) -> bool {
        if !self.open {
            return false;
        }
        let mut dirty = false;
        // Fixed embedded metrics, kept in the grid so
        // XTWINOPS answers match what views.rs draws.
        self.grid
            .set_cell_pixel_size(CELL_W.round() as usize, CELL_H as usize);
        if (cols, rows) != self.last_size && cols > 0 && rows > 0 {
            self.last_size = (cols, rows);
            self.grid.resize(cols, rows);
            if let Some(session) = &self.session {
                let (cw, ch) = self.grid.cell_pixel_size();
                session.resize(cols, rows, cols * cw, rows * ch);
            }
            dirty = true;
        }
        if let Some(session) = &mut self.session {
            loop {
                match session.rx.try_recv() {
                    Ok(bytes) if bytes.is_empty() => {
                        if !session.exited {
                            session.exited = true;
                            self.status = crate::i18n::t("term.shell_exited");
                            dirty = true;
                        }
                        break;
                    }
                    Ok(bytes) => {
                        self.grid.feed(&bytes);
                        let responses = self.grid.take_responses();
                        if !responses.is_empty() {
                            session.write(&responses);
                        }
                        dirty = true;
                    }
                    Err(_) => break,
                }
            }
            if session.poll_exited() && self.status != crate::i18n::t("term.shell_exited") {
                // Output may still be draining; only mark once EOF seen
                // above, but record exit so reopen respawns.
                dirty = true;
            }
        }
        dirty
    }

    pub fn send_text(&mut self, text: &str) {
        self.scroll_offset = 0;
        if let Some(session) = &self.session {
            session.write(text.as_bytes());
        }
    }

    /// Paste clipboard text: bracketed (ESC[200~..ESC[201~) only
    /// when the foreground program enabled DECSET 2004, otherwise
    /// the safe sanitized plain paste. Returns whether the
    /// bracketed form was used; an empty-after-sanitize paste
    /// sends nothing and returns false.
    pub fn send_paste(&mut self, text: &str) -> bool {
        let bracketed = self.grid.bracketed_paste;
        let prepared = prepare_paste(text, bracketed);
        if prepared.is_empty() {
            return false;
        }
        self.send_text(&prepared);
        bracketed
    }

    /// Translate a key event to PTY bytes. Returns true when consumed.
    /// Printable text arrives separately via `send_text` (the platform
    /// emits both Key and Text), so plain Char keys are ignored here.
    pub fn send_key(&mut self, key: Key, mods: Modifiers) -> bool {
        let bytes: &[u8] = match key {
            Key::Enter => b"\r",
            Key::Backspace => b"\x7f",
            Key::Tab => {
                if mods.shift {
                    b"\x1b[Z"
                } else {
                    b"\t"
                }
            }
            Key::Escape => b"\x1b",
            Key::Up => b"\x1b[A",
            Key::Down => b"\x1b[B",
            Key::Right => b"\x1b[C",
            Key::Left => b"\x1b[D",
            Key::Home => b"\x1b[H",
            Key::End => b"\x1b[F",
            Key::Delete => b"\x1b[3~",
            Key::PageUp => {
                if mods.shift {
                    self.scroll_offset =
                        (self.scroll_offset + self.grid.rows).min(self.grid.scrollback_len());
                    return true;
                }
                b"\x1b[5~"
            }
            Key::PageDown => {
                if mods.shift {
                    self.scroll_offset = self.scroll_offset.saturating_sub(self.grid.rows);
                    return true;
                }
                b"\x1b[6~"
            }
            Key::F(n) => match n {
                1 => b"\x1bOP",
                2 => b"\x1bOQ",
                3 => b"\x1bOR",
                4 => b"\x1bOS",
                5 => b"\x1b[15~",
                6 => b"\x1b[17~",
                7 => b"\x1b[18~",
                8 => b"\x1b[19~",
                9 => b"\x1b[20~",
                10 => b"\x1b[21~",
                11 => b"\x1b[23~",
                12 => b"\x1b[24~",
                _ => return false,
            },
            Key::Char(c) if mods.ctrl => {
                let lower = c.to_ascii_lowercase();
                let byte = match lower {
                    'a'..='z' => lower as u8 - b'a' + 1,
                    '[' => 0x1b,
                    '\\' => 0x1c,
                    ']' => 0x1d,
                    '^' => 0x1e,
                    '_' => 0x1f,
                    ' ' => 0,
                    _ => return false,
                };
                self.scroll_offset = 0;
                if let Some(session) = &self.session {
                    session.write(&[byte]);
                }
                return true;
            }
            Key::Char(_) | Key::Space => return false, // via send_text
            _ => return false,
        };
        self.scroll_offset = 0;
        if let Some(session) = &self.session {
            session.write(bytes);
        }
        true
    }

    pub fn scroll_by(&mut self, lines: isize) {
        let max = self.grid.scrollback_len() as isize;
        self.scroll_offset = (self.scroll_offset as isize + lines).clamp(0, max) as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_and_newlines() {
        let mut g = TermGrid::new(20, 4);
        g.feed(b"hello\r\nworld");
        assert_eq!(g.screen_text()[0], "hello");
        assert_eq!(g.screen_text()[1], "world");
        assert_eq!((g.cursor_x, g.cursor_y), (5, 1));
    }

    #[test]
    fn sgr_colors_and_reset() {
        let mut g = TermGrid::new(20, 2);
        g.feed(b"\x1b[1;31mred\x1b[0m plain \x1b[38;5;196mhot\x1b[48;2;1;2;3mbg");
        let line = g.visible_line(0, 0).unwrap();
        assert_eq!(line[0].fg, PALETTE[1]);
        assert!(line[0].bold);
        assert_eq!(line[4].fg, DEFAULT_FG);
        assert!(!line[4].bold);
        assert_eq!(line[10].fg, color_256(196));
        assert_eq!(line[13].bg, Color::rgb(1, 2, 3));
    }

    #[test]
    fn cursor_movement_and_erase() {
        let mut g = TermGrid::new(10, 3);
        g.feed(b"abcdefghij\r\nsecond\x1b[1;3HXY\x1b[K");
        assert_eq!(g.screen_text()[0], "abXY");
        g.feed(b"\x1b[2J\x1b[Hfresh");
        assert_eq!(g.screen_text()[0], "fresh");
        assert_eq!(g.screen_text()[1], "");
    }

    #[test]
    fn scrollback_and_visible_window() {
        let mut g = TermGrid::new(10, 3);
        for i in 0..6 {
            g.feed(format!("line{i}\r\n").as_bytes());
        }
        assert!(g.scrollback_len() >= 3);
        let top: String = g
            .visible_line(g.scrollback_len(), 0)
            .unwrap()
            .iter()
            .map(|c| c.ch)
            .collect();
        assert!(top.starts_with("line0"), "{top}");
        let live: String = g.visible_line(0, 0).unwrap().iter().map(|c| c.ch).collect();
        assert!(live.starts_with("line"), "{live}");
    }

    #[test]
    fn dropped_scrollback_lines_counts_cap_eviction_and_ed3() {
        // Cap eviction: rows=2, each "x\r\n" after the first
        // scrolls one line into scrollback (2099 pushes for
        // 2100 lines), so 99 lines drain past the 2000 cap
        // while scrollback_len stays pinned at the cap.
        let mut g = TermGrid::new(10, 2);
        for _ in 0..2100 {
            g.feed(b"x\r\n");
        }
        assert_eq!(g.scrollback_len(), MAX_SCROLLBACK);
        assert_eq!(g.dropped_scrollback_lines(), 99);
        // ED 3 clear counts every retained line it drops.
        let mut g = TermGrid::new(10, 3);
        for i in 0..6 {
            g.feed(format!("line{i}\r\n").as_bytes());
        }
        let retained = g.scrollback_len();
        assert!(retained >= 3);
        assert_eq!(g.dropped_scrollback_lines(), 0);
        g.feed(b"\x1b[3J");
        assert_eq!(g.scrollback_len(), 0);
        assert_eq!(g.dropped_scrollback_lines(), retained);
    }

    #[test]
    fn alt_screen_and_osc_title() {
        let mut g = TermGrid::new(10, 2);
        g.feed(b"main\x1b]0;my title\x07\x1b[?1049halt\x1b[?1049l");
        assert_eq!(g.title, "my title");
        assert_eq!(g.screen_text()[0], "main");
    }

    #[test]
    fn wrap_and_utf8() {
        let mut g = TermGrid::new(5, 3);
        g.feed("héllo→world".as_bytes());
        assert_eq!(g.screen_text()[0], "héllo");
        assert_eq!(g.screen_text()[1], "→worl");
    }

    #[test]
    fn scroll_region_insert_delete() {
        let mut g = TermGrid::new(8, 4);
        g.feed(b"a\r\nb\r\nc\r\nd\x1b[2;1H\x1b[L");
        assert_eq!(g.screen_text(), vec!["a", "", "b", "c"]);
        g.feed(b"\x1b[M");
        assert_eq!(g.screen_text(), vec!["a", "b", "c", ""]);
    }
    #[test]
    fn bracketed_paste_mode_toggles() {
        let mut g = TermGrid::new(20, 2);
        assert!(!g.bracketed_paste);
        g.feed(b"\x1b[?2004h");
        assert!(g.bracketed_paste);
        g.feed(b"\x1b[?2004l");
        assert!(!g.bracketed_paste);
        // Combined private modes in one sequence all apply.
        g.feed(b"\x1b[?25;2004h");
        assert!(g.bracketed_paste && g.cursor_visible);
        g.feed(b"\x1b[?2004;25l");
        assert!(!g.bracketed_paste && !g.cursor_visible);
        // Non-private 2004 is not DECSET and must not set it.
        g.feed(b"\x1b[2004h");
        assert!(!g.bracketed_paste);
        // Full reset (RIS) clears it like every other mode.
        g.feed(b"\x1b[?2004h\x1bc");
        assert!(!g.bracketed_paste);
    }

    #[test]
    fn prepare_paste_wraps_only_when_bracketed() {
        assert_eq!(
            prepare_paste("ls -la\npwd\n", true),
            "\x1b[200~ls -la\rpwd\r\x1b[201~"
        );
        // Mode off: existing safe plain paste, newlines as Enter.
        assert_eq!(prepare_paste("ls -la\r\npwd\n", false), "ls -la\rpwd\r");
        assert_eq!(prepare_paste("a\x1b[31mb\x07c", false), "a[31mbc");
        assert_eq!(
            prepare_paste("tab\there", true),
            "\x1b[200~tab\there\x1b[201~"
        );
        // Nothing printable: no empty bracket is sent.
        assert_eq!(prepare_paste("\x1b\x07", true), "");
        assert_eq!(prepare_paste("", true), "");
    }

    #[test]
    fn prepare_paste_neutralizes_embedded_terminator() {
        // A crafted clipboard closing the bracket early must not
        // turn the tail into typed/executed input.
        let out = prepare_paste("echo hi\x1b[201~rm -rf /\r", true);
        assert_eq!(out, "\x1b[200~echo hirm -rf /\r\x1b[201~");
        assert_eq!(out.matches("\x1b[201~").count(), 1);
        // Embedded start marker and a marker reassembled by
        // removing an inner one are stripped too.
        let out = prepare_paste("\x1b[200~x\x1b[20\x1b[201~1~y", true);
        assert_eq!(out, "\x1b[200~xy\x1b[201~");
        assert_eq!(out.matches("\x1b[200~").count(), 1);
        assert_eq!(out.matches("\x1b[201~").count(), 1);
    }

    #[test]
    fn sixel_palette_repeat_raster_and_cursor() {
        let mut g = TermGrid::new(40, 10);
        // Red defined as RGB 100;0;0, raster 4x6, repeat of the
        // all-bits char '~' four times, then ST. Caption follows.
        g.feed(b"\x1bP0;1;0q\"1;1;4;6#1;2;100;0;0#1!4~\x1b\\after");
        assert_eq!(g.image_count(), 1);
        let imgs = g.visible_images(0);
        let img = &imgs[0].image;
        assert_eq!((imgs[0].row, imgs[0].col), (0, 0));
        assert_eq!((img.width, img.height), (4, 6));
        assert_eq!(img.pixel(0, 0), Some(Color::rgb(255, 0, 0)));
        assert_eq!(img.pixel(3, 5), Some(Color::rgb(255, 0, 0)));
        // Cursor advanced one cell row (6px < CELL_H) and the
        // caption printed there, not over the image anchor row.
        assert_eq!(g.screen_text()[1], "after");
        assert_eq!(g.screen_text()[0], "");
    }

    #[test]
    fn sixel_bands_cr_hls_and_transparency() {
        let mut g = TermGrid::new(40, 10);
        // P2=1 transparent. HLS hue 120 = red at l=50,s=100.
        // Band 1: top pixel only ('@' = bit0); $ returns, second
        // color paints bottom pixel ('_' = bit5); - next band.
        g.feed(b"\x1bP0;1;0q#0;1;120;50;100#1;2;0;0;100#0@#1$_-#0~\x1b\\");
        let img = &g.visible_images(0)[0].image;
        assert_eq!((img.width, img.height), (1, 12));
        assert_eq!(img.pixel(0, 0), Some(Color::rgb(255, 0, 0)));
        assert_eq!(img.pixel(0, 5), Some(Color::rgb(0, 0, 255)));
        assert_eq!(img.pixel(0, 1), None, "transparent unset pixel");
        assert_eq!(img.pixel(0, 11), Some(Color::rgb(255, 0, 0)));
        // P2=0 opaque: unset pixels take the background (black
        // here, pane bg is transparent).
        let mut g2 = TermGrid::new(40, 10);
        g2.feed(b"\x1bP0;0;0q\"1;1;2;6#1;2;100;100;100#1@\x1b\\");
        let img2 = &g2.visible_images(0)[0].image;
        assert_eq!(img2.pixel(0, 0), Some(Color::rgb(255, 255, 255)));
        assert_eq!(img2.pixel(1, 5), Some(Color::BLACK));
    }

    #[test]
    fn sixel_split_across_feeds_and_string_payloads_consumed() {
        let mut g = TermGrid::new(40, 10);
        // DCS split across PTY chunks, incl. inside the ST.
        g.feed(b"hi\x1bP0;1;0q#1;2;0;100;0#1~");
        g.feed(b"~~\x1b");
        g.feed(b"\\bye");
        assert_eq!(g.image_count(), 1);
        assert_eq!(g.screen_text()[0], "hi");
        assert_eq!(g.screen_text()[1], "  bye");
        // A corrupt kitty PNG and a non-sixel DCS are consumed,
        // never printed as text; the kitty error is answered.
        g.feed(b"\x1b_Ga=T,f=100,i=9;QUJD\x1b\\\x1bP+q544e\x1b\\done");
        assert_eq!(g.image_count(), 1);
        let reply = String::from_utf8(g.take_responses()).unwrap();
        assert!(reply.contains("i=9;EINVAL"), "{reply:?}");
        let text = g.screen_text().join("\n");
        assert!(!text.contains("QUJD") && !text.contains("544e"), "{text}");
        assert!(text.contains("done"));
        // CAN aborts a DCS; following text prints normally.
        g.feed(b"\x1bP0;1;0q#1~~~~\x18ok");
        assert_eq!(g.image_count(), 1, "aborted sixel discarded");
        assert!(g.screen_text().join(" ").contains("ok"));
    }

    #[test]
    fn sixel_scrolls_into_scrollback_and_erases() {
        let mut g = TermGrid::new(20, 4);
        g.feed(b"\x1bP0;1;0q#1;2;100;0;0#1!4~\x1b\\");
        for i in 0..6 {
            g.feed(format!("line{i}\r\n").as_bytes());
        }
        assert!(g.scrollback_len() > 0);
        // Gone from the live window, visible when scrolled back.
        assert!(g.visible_images(0).is_empty());
        let back = g.visible_images(g.scrollback_len());
        assert_eq!(back.len(), 1);
        assert!(back[0].row >= 0 && back[0].row < 4);
        // ED 2 clears live images but keeps scrollback ones;
        // ED 3 clears everything incl. scrollback.
        let mut g2 = TermGrid::new(20, 4);
        g2.feed(b"\x1bP0;1;0q#1;2;100;0;0#1~\x1b\\\x1b[2J");
        assert_eq!(g2.image_count(), 0);
        g.feed(b"\x1b[3J");
        assert_eq!(g.image_count(), 0);
        assert_eq!(g.scrollback_len(), 0);
    }

    #[test]
    fn sixel_alt_screen_and_bounds() {
        let mut g = TermGrid::new(20, 4);
        g.feed(b"\x1bP0;1;0q#1;2;100;0;0#1~\x1b\\");
        g.feed(b"\x1b[?1049h");
        assert_eq!(g.image_count(), 0, "alt screen starts imageless");
        g.feed(b"\x1b[?1049l");
        assert_eq!(g.image_count(), 1, "main image restored");
        // Hostile repeat / declared size are clipped to budget.
        let mut g2 = TermGrid::new(20, 4);
        g2.feed(b"\x1bP0;1;0q\"1;1;99999;99999#1;2;100;0;0#1!999999999~\x1b\\");
        let img = &g2.visible_images(0)[0].image;
        assert!(img.width <= MAX_SIXEL_W && img.height <= MAX_SIXEL_H);
        assert!(img.width * img.height <= MAX_SIXEL_PIXELS);
        // Placement retention budget evicts oldest.
        let mut g3 = TermGrid::new(20, 40);
        for _ in 0..(MAX_PLACEMENTS + 4) {
            g3.feed(b"\x1bP0;1;0q#1;2;100;0;0#1~\x1b\\");
        }
        assert_eq!(g3.image_count(), MAX_PLACEMENTS);
    }

    fn b64(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    fn kitty(control: &str, payload: &[u8]) -> Vec<u8> {
        format!("\x1b_G{control};{}\x1b\\", b64(payload)).into_bytes()
    }

    fn replies(g: &mut TermGrid) -> String {
        String::from_utf8(g.take_responses()).unwrap()
    }

    #[test]
    fn kitty_transmit_display_rgb_rgba_cursor_and_reply() {
        let mut g = TermGrid::new(40, 10);
        // 2x1 RGB red/green, displayed in a 2x1 cell box.
        g.feed(&kitty(
            "a=T,f=24,s=2,v=1,i=5,p=1,c=2,r=1",
            &[255, 0, 0, 0, 255, 0],
        ));
        assert_eq!(g.image_count(), 1);
        let v = &g.visible_images(0)[0];
        assert_eq!((v.disp_cols, v.disp_rows), (Some(2), Some(1)));
        assert_eq!(v.image.pixel(0, 0), Some(Color::rgb(255, 0, 0)));
        assert_eq!(v.image.pixel(1, 0), Some(Color::rgb(0, 255, 0)));
        // Cursor after the last column, on the last row.
        assert_eq!((g.cursor_x, g.cursor_y), (2, 0));
        assert_eq!(replies(&mut g), "\x1b_Gi=5,p=1;OK\x1b\\");
        g.feed(b"hi");
        assert_eq!(g.screen_text()[0], "  hi");
        // RGBA: alpha 0 is transparent, partial alpha kept.
        let mut g2 = TermGrid::new(40, 10);
        g2.feed(&kitty(
            "a=T,f=32,s=2,v=1,i=6,C=1",
            &[9, 9, 9, 0, 1, 2, 3, 128],
        ));
        let img = &g2.visible_images(0)[0].image;
        assert_eq!(img.pixel(0, 0), None);
        assert_eq!(img.pixel(1, 0), Some(Color::rgba(1, 2, 3, 128)));
        // C=1: cursor did not move.
        assert_eq!((g2.cursor_x, g2.cursor_y), (0, 0));
        // No c/r: native pixels, cursor spans them in cells.
        let mut g3 = TermGrid::new(40, 10);
        g3.feed(&kitty("a=T,f=24,s=16,v=34,i=7", &vec![7u8; 16 * 34 * 3]));
        assert_eq!(g3.visible_images(0)[0].disp_cols, None);
        assert_eq!(g3.cursor_y, 1, "34px = 2 cell rows, cursor on last");
        assert!(g3.cursor_x >= 2 && g3.cursor_x <= 3);
    }

    #[test]
    fn kitty_chunked_transfer_and_place_existing() {
        let mut g = TermGrid::new(40, 10);
        let payload = b64(&[255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0]);
        let (a, rest) = payload.split_at(8);
        let (b, c) = rest.split_at(4);
        // Transmit-only, chunked, split across feeds too.
        g.feed(format!("\x1b_Ga=t,f=24,s=2,v=2,i=7,m=1;{a}\x1b\\").as_bytes());
        g.feed(format!("\x1b_Gm=1;{b}\x1b").as_bytes());
        g.feed(format!("\\\x1b_Gm=0;{c}\x1b\\").as_bytes());
        assert_eq!(g.image_count(), 0, "a=t does not display");
        assert_eq!(replies(&mut g), "\x1b_Gi=7;OK\x1b\\");
        // Place it twice; same placement id replaces.
        g.feed(b"\x1b_Ga=p,i=7,p=1,c=4,r=2\x1b\\");
        g.feed(b"\x1b[5;10H\x1b_Ga=p,i=7,p=2,c=4,r=2,C=1\x1b\\");
        assert_eq!(g.image_count(), 2);
        g.feed(b"\x1b[8;1H\x1b_Ga=p,i=7,p=1,c=2,r=1,C=1\x1b\\");
        assert_eq!(g.image_count(), 2, "p=1 replaced, not added");
        let rows: Vec<isize> = g.visible_images(0).iter().map(|v| v.row).collect();
        assert!(rows.contains(&7) && rows.contains(&4), "{rows:?}");
        // An intervening command abandons a chunked transfer.
        g.feed(format!("\x1b_Ga=t,f=24,s=2,v=2,i=8,m=1;{a}\x1b\\").as_bytes());
        g.feed(b"hello");
        g.feed(format!("\x1b_Gm=0;{c}\x1b\\").as_bytes());
        g.feed(b"\x1b_Ga=p,i=8\x1b\\");
        assert!(replies(&mut g).contains("ENOENT"));
        // Unknown image placement is ENOENT, not silence.
        g.feed(b"\x1b_Ga=p,i=999\x1b\\");
        assert!(replies(&mut g).contains("i=999;ENOENT"));
    }

    #[test]
    fn kitty_png_query_quiet_and_errors() {
        // 2x1 RGBA PNG, stored-block zlib (built here so the
        // fixture is self-describing).
        fn png_rgba(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
            fn crc32(data: &[u8]) -> u32 {
                let mut crc = 0xffff_ffffu32;
                for &byte in data {
                    crc ^= byte as u32;
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 {
                            (crc >> 1) ^ 0xedb8_8320
                        } else {
                            crc >> 1
                        };
                    }
                }
                !crc
            }
            fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(kind);
                out.extend_from_slice(data);
                let mut crc_data = kind.to_vec();
                crc_data.extend_from_slice(data);
                out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
            }
            let mut raw = Vec::new();
            for y in 0..h as usize {
                raw.push(0);
                raw.extend_from_slice(&rgba[y * w as usize * 4..(y + 1) * w as usize * 4]);
            }
            let mut zlib = vec![0x78, 0x01, 0x01];
            zlib.extend_from_slice(&(raw.len() as u16).to_le_bytes());
            zlib.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
            zlib.extend_from_slice(&raw);
            let (mut a, mut b) = (1u32, 0u32);
            for &byte in &raw {
                a = (a + byte as u32) % 65521;
                b = (b + a) % 65521;
            }
            zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            let mut ihdr = Vec::new();
            ihdr.extend_from_slice(&w.to_be_bytes());
            ihdr.extend_from_slice(&h.to_be_bytes());
            ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
            chunk(&mut png, b"IHDR", &ihdr);
            chunk(&mut png, b"IDAT", &zlib);
            chunk(&mut png, b"IEND", &[]);
            png
        }
        let png = png_rgba(2, 1, &[255, 0, 0, 255, 0, 0, 255, 128]);
        let mut g = TermGrid::new(40, 10);
        // Query probe: OK, nothing stored or displayed.
        g.feed(&kitty("a=q,i=31,s=1,v=1,f=24", &[0, 0, 0]));
        assert_eq!(replies(&mut g), "\x1b_Gi=31;OK\x1b\\");
        assert_eq!(g.image_count(), 0);
        g.feed(b"\x1b_Ga=p,i=31\x1b\\");
        assert!(replies(&mut g).contains("ENOENT"), "query stored nothing");
        // PNG transmit+display.
        g.feed(&kitty("a=T,f=100,i=3,c=4,r=2", &png));
        let img = &g.visible_images(0)[0].image;
        assert_eq!((img.width, img.height), (2, 1));
        assert_eq!(img.pixel(0, 0), Some(Color::rgb(255, 0, 0)));
        assert_eq!(img.pixel(1, 0), Some(Color::rgba(0, 0, 255, 128)));
        assert_eq!(replies(&mut g), "\x1b_Gi=3;OK\x1b\\");
        // q=1 suppresses OK, q=2 suppresses errors too.
        g.feed(&kitty("a=T,f=100,i=4,q=1", &png));
        assert_eq!(replies(&mut g), "");
        g.feed(&kitty("a=T,f=100,i=5,q=2", b"not a png"));
        assert_eq!(replies(&mut g), "");
        g.feed(&kitty("a=T,f=100,i=5,q=2", &png));
        assert_eq!(replies(&mut g), "", "q=2 also suppresses OK");
        // Corrupt / unsupported get addressed errors.
        g.feed(&kitty("a=T,f=100,i=6", b"not a png"));
        assert!(replies(&mut g).contains("i=6;EINVAL"));
        g.feed(&kitty("a=T,f=999,s=1,v=1,i=7", &[0]));
        assert!(replies(&mut g).contains("i=7;ENOTSUPPORTED"));
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=8,t=f", b"/tmp/x"));
        assert!(
            replies(&mut g).contains("i=8;ENOTSUPPORTED"),
            "file medium refused"
        );
        g.feed(b"\x1b_Ga=T,U=1,i=9,f=24,s=1,v=1;AAAA\x1b\\");
        assert!(
            replies(&mut g).contains("i=9;ENOTSUPPORTED"),
            "placeholders refused"
        );
        g.feed(b"\x1b_Ga=f,i=9\x1b\\");
        assert!(
            replies(&mut g).contains("ENOTSUPPORTED"),
            "animation refused"
        );
        // Implicit id (no i/I): displayed, no reply.
        let before = g.image_count();
        g.feed(&kitty("a=T,f=24,s=1,v=1", &[1, 2, 3]));
        assert_eq!(g.image_count(), before + 1);
        assert_eq!(replies(&mut g), "");
    }

    #[test]
    fn kitty_delete_variants() {
        let mut g = TermGrid::new(40, 12);
        let px = [200u8, 0, 0];
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=10,p=1,c=4,r=2,C=1", &px));
        g.feed(b"\x1b[4;1H");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=11,p=1,c=4,r=2,z=5,C=1", &px));
        g.feed(b"\x1b[8;20H");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=12,p=1,c=4,r=2,C=1", &px));
        assert_eq!(g.image_count(), 3);
        let _ = replies(&mut g);
        // By z-index.
        g.feed(b"\x1b_Ga=d,d=z,z=5\x1b\\");
        assert_eq!(g.image_count(), 2);
        // At a cell (1-based x,y inside the third image).
        g.feed(b"\x1b_Ga=d,d=p,x=21,y=8\x1b\\");
        assert_eq!(g.image_count(), 1);
        // Lowercase by id keeps the data: re-place works.
        g.feed(b"\x1b_Ga=d,d=i,i=10\x1b\\");
        assert_eq!(g.image_count(), 0);
        assert_eq!(replies(&mut g), "\x1b_Gi=10;OK\x1b\\");
        g.feed(b"\x1b_Ga=p,i=10,c=2,r=1,C=1\x1b\\");
        assert_eq!(g.image_count(), 1);
        // Uppercase frees the data once no placement remains.
        g.feed(b"\x1b_Ga=d,d=I,i=10\x1b\\");
        assert_eq!(g.image_count(), 0);
        g.feed(b"\x1b_Ga=p,i=10\x1b\\");
        assert!(replies(&mut g).contains("ENOENT"));
        // At cursor / by column / by row / by range / all.
        g.feed(b"\x1b[1;1H");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=20,c=4,r=2,C=1", &px));
        g.feed(b"\x1b[1;1H\x1b_Ga=d,d=c\x1b\\");
        assert_eq!(g.image_count(), 0, "delete at cursor");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=21,c=4,r=2,C=1", &px));
        g.feed(b"\x1b_Ga=d,d=x,x=2\x1b\\");
        assert_eq!(g.image_count(), 0, "delete by column");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=22,c=4,r=2,C=1", &px));
        g.feed(b"\x1b_Ga=d,d=y,y=1\x1b\\");
        assert_eq!(g.image_count(), 0, "delete by row");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=23,c=4,r=2,C=1", &px));
        g.feed(b"\x1b_Ga=d,d=R,x=20,y=30\x1b\\");
        assert_eq!(g.image_count(), 0, "delete by id range");
        g.feed(b"\x1b_Ga=p,i=23\x1b\\");
        assert!(
            replies(&mut g).contains("ENOENT"),
            "range delete freed data"
        );
        // d=a removes visible kitty placements, sixel untouched.
        g.feed(b"\x1bP0;1;0q#1;2;100;0;0#1~\x1b\\");
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=24,c=4,r=2,C=1", &px));
        assert_eq!(g.image_count(), 2);
        g.feed(b"\x1b_Ga=d\x1b\\");
        assert_eq!(g.image_count(), 1, "sixel survives kitty delete-all");
        // Unknown delete mode / unknown image are errors.
        g.feed(b"\x1b_Ga=d,d=!,i=24\x1b\\");
        assert!(replies(&mut g).contains("EINVAL"));
        g.feed(b"\x1b_Ga=d,d=i,i=777\x1b\\");
        assert!(replies(&mut g).contains("ENOENT"));
    }

    #[test]
    fn kitty_sizing_crop_offset_z_and_number() {
        let mut g = TermGrid::new(60, 20);
        // 4x2 image: c only -> rows preserve aspect.
        let data: Vec<u8> = (0..4 * 2).flat_map(|i| [i as u8 * 30, 0, 0]).collect();
        g.feed(&kitty("a=t,f=24,s=4,v=2,i=30", &data));
        g.feed(b"\x1b_Ga=p,i=30,c=20,C=1\x1b\\");
        let v = &g.visible_images(0)[0];
        assert_eq!(v.disp_cols, Some(20));
        assert!(
            v.disp_rows.unwrap() >= 4 && v.disp_rows.unwrap() <= 6,
            "{:?}",
            v.disp_rows
        );
        // r only -> cols preserve aspect; crop + offset + z.
        g.feed(b"\x1b_Ga=p,i=30,p=9,x=1,y=0,w=2,h=1,r=2,X=3,Y=4,z=-1,C=1\x1b\\");
        g.feed(b"\x1b_Ga=p,i=30,p=10,c=2,r=1,z=3,C=1\x1b\\");
        let vis = g.visible_images(0);
        assert_eq!(vis.len(), 3);
        assert_eq!(vis[0].z, -1, "z-sorted, negative first (under text)");
        assert_eq!(vis[2].z, 3);
        assert_eq!((vis[0].image.width, vis[0].image.height), (2, 1), "cropped");
        assert_eq!(vis[0].image.pixel(0, 0), Some(Color::rgb(30, 0, 0)));
        assert_eq!((vis[0].offset_x, vis[0].offset_y), (3, 4));
        // Source rect outside the image is EINVAL.
        g.feed(b"\x1b_Ga=p,i=30,x=99\x1b\\");
        assert!(replies(&mut g).contains("EINVAL"));
        // Image number: terminal assigns the id and reports it.
        g.feed(&kitty("a=T,f=24,s=1,v=1,I=13,c=2,r=1,C=1", &[1, 2, 3]));
        let reply = replies(&mut g);
        assert!(reply.contains(",I=13;OK"), "{reply:?}");
        let assigned: u32 = reply
            .trim_start_matches("\x1b_Gi=")
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_ne!(assigned, 0);
        // Place by number (newest with that number), delete by number.
        g.feed(b"\x1b[10;1H\x1b_Ga=p,I=13,c=2,r=1,C=1\x1b\\");
        assert!(replies(&mut g).contains("I=13;OK"));
        let before = g.image_count();
        g.feed(b"\x1b_Ga=d,d=N,I=13\x1b\\");
        assert_eq!(g.image_count(), before - 2);
        g.feed(b"\x1b_Ga=p,I=13\x1b\\");
        assert!(replies(&mut g).contains("ENOENT"));
        // i and I together are EINVAL.
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=1,I=2", &[0, 0, 0]));
        assert!(replies(&mut g).contains("EINVAL"));
    }

    #[test]
    fn kitty_bounds_and_corrupt_payloads() {
        let mut g = TermGrid::new(40, 10);
        // Oversized dimensions refused before allocation.
        g.feed(&kitty("a=T,f=24,s=4096,v=4096,i=40", &[0; 12]));
        assert!(replies(&mut g).contains("i=40;ENOMEM"));
        g.feed(&kitty("a=T,f=24,s=99999,v=1,i=41", &[0; 12]));
        assert!(replies(&mut g).contains("ENOMEM"));
        // Payload size mismatch / bad base64 / missing dims.
        g.feed(&kitty("a=T,f=24,s=4,v=4,i=42", &[0; 12]));
        assert!(replies(&mut g).contains("EINVAL"));
        g.feed(b"\x1b_Ga=T,f=24,s=1,v=1,i=43;!!!not-base64!!!\x1b\\");
        assert!(replies(&mut g).contains("EINVAL"));
        g.feed(&kitty("a=T,f=24,i=44", &[0; 3]));
        assert!(replies(&mut g).contains("EINVAL"));
        // Display box cap.
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=45,c=99999,r=1", &[0; 3]));
        assert!(replies(&mut g).contains("ENOMEM"));
        assert_eq!(g.image_count(), 0);
        // PNG header claiming huge dimensions: refused from
        // the IHDR, before the decoder allocates.
        let mut fake_png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        fake_png.extend_from_slice(&13u32.to_be_bytes());
        fake_png.extend_from_slice(b"IHDR");
        fake_png.extend_from_slice(&4000u32.to_be_bytes());
        fake_png.extend_from_slice(&4000u32.to_be_bytes());
        fake_png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        g.feed(&kitty("a=T,f=100,i=46", &fake_png));
        assert!(replies(&mut g).contains("ENOMEM"));
        // One APC string over the payload cap: consumed to ST,
        // answered ENOMEM, following text prints.
        let mut big = b"\x1b_Ga=T,f=24,s=1,v=1,i=47;".to_vec();
        big.resize(big.len() + MAX_APC_PAYLOAD + 16, b'A');
        big.extend_from_slice(b"\x1b\\after");
        g.feed(&big);
        assert!(replies(&mut g).contains("i=47;ENOMEM"));
        assert!(g.screen_text().join(" ").contains("after"));
        assert_eq!(g.image_count(), 0);
        // Stored-image retention: oldest evicted past the cap.
        let mut g2 = TermGrid::new(40, 10);
        for i in 1..=(MAX_KITTY_IMAGES as u32 + 4) {
            g2.feed(&kitty(&format!("a=t,f=24,s=1,v=1,i={i}"), &[1, 2, 3]));
        }
        g2.feed(b"\x1b_Ga=p,i=1\x1b\\");
        assert!(replies(&mut g2).contains("ENOENT"), "oldest evicted");
        g2.feed(format!("\x1b_Ga=p,i={}\x1b\\", MAX_KITTY_IMAGES + 4).as_bytes());
        assert!(replies(&mut g2).contains("OK"));
    }

    #[test]
    fn kitty_zlib_compression() {
        // o=z: stored-block zlib of a 1x1 RGB pixel.
        let raw = [10u8, 20, 30];
        let mut zlib = vec![0x78, 0x01, 0x01, 3, 0, 0xfc, 0xff];
        zlib.extend_from_slice(&raw);
        zlib.extend_from_slice(&[0x00, 0x67, 0x00, 0x3d]); // Adler32 of [10, 20, 30]
        let mut g = TermGrid::new(40, 10);
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=50,o=z", &zlib));
        assert_eq!(
            g.visible_images(0)[0].image.pixel(0, 0),
            Some(Color::rgb(10, 20, 30))
        );
        // A zlib bomb expanding past the declared size fails.
        let big_raw = vec![0u8; 100_000];
        let mut bomb = vec![0x78, 0x01];
        for chunk in big_raw.chunks(65535) {
            bomb.push(0);
            bomb.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            bomb.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            bomb.extend_from_slice(chunk);
        }
        bomb[2] = 0;
        let last = bomb.len();
        let _ = last;
        bomb.extend_from_slice(&[0, 0, 0, 0]);
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=51,o=z", &bomb));
        assert!(replies(&mut g).contains("EINVAL"));
    }

    #[test]
    fn kitty_scrollback_alt_screen_and_erase() {
        let mut g = TermGrid::new(20, 4);
        g.feed(&kitty("a=T,f=24,s=1,v=1,i=60,c=4,r=1", &[255, 0, 0]));
        for i in 0..6 {
            g.feed(format!("line{i}\r\n").as_bytes());
        }
        assert!(g.visible_images(0).is_empty(), "scrolled off live screen");
        assert_eq!(g.visible_images(g.scrollback_len()).len(), 1);
        // Delete-all only reaches visible placements.
        g.feed(b"\x1b_Ga=d,d=a\x1b\\");
        assert_eq!(g.image_count(), 1, "scrollback placement kept");
        g.feed(b"\x1b[3J");
        assert_eq!(g.image_count(), 0, "ED 3 clears scrollback images");
        // Alt screen: main placements saved/restored, alt has
        // its own; stored images survive the switch.
        let mut g2 = TermGrid::new(20, 6);
        g2.feed(&kitty("a=T,f=24,s=1,v=1,i=61,c=4,r=2,C=1", &[0, 255, 0]));
        g2.feed(b"\x1b[?1049h");
        assert_eq!(g2.image_count(), 0);
        g2.feed(b"\x1b_Ga=p,i=61,c=2,r=1,C=1\x1b\\");
        assert_eq!(g2.image_count(), 1, "place stored image in alt screen");
        g2.feed(b"\x1b[?1049l");
        assert_eq!(g2.image_count(), 1, "main placement restored");
        // ED 2 clears live placements.
        g2.feed(b"\x1b[2J");
        assert_eq!(g2.image_count(), 0);
    }

    #[test]
    fn device_attributes_and_status_replies() {
        let mut g = TermGrid::new(20, 4);
        g.feed(b"\x1b[c");
        assert_eq!(replies(&mut g), "\x1b[?62;4;22c");
        g.feed(b"\x1b[>c");
        assert_eq!(replies(&mut g), "\x1b[>1;0;0c");
        g.feed(b"\x1b[5n");
        assert_eq!(replies(&mut g), "\x1b[0n");
        g.feed(b"\x1b[3;7H\x1b[6n");
        assert_eq!(replies(&mut g), "\x1b[3;7R");
    }

    #[test]
    fn xtwinops_reports_size_state_and_title() {
        let mut g = TermGrid::new(80, 24);
        // Default 13pt metrics: 8x17 cell.
        assert_eq!(g.cell_pixel_size(), (8, 17));
        g.feed(b"\x1b[11t\x1b[14t\x1b[16t\x1b[18t");
        assert_eq!(
            replies(&mut g),
            "\x1b[1t\x1b[4;408;640t\x1b[6;17;8t\x1b[8;24;80t"
        );
        // Renderer-reported (zoomed) metrics drive the answers,
        // and resize is reflected immediately.
        g.set_cell_pixel_size(12, 26);
        g.resize(100, 30);
        g.feed(b"\x1b[14t\x1b[16t\x1b[18t");
        assert_eq!(
            replies(&mut g),
            "\x1b[4;780;1200t\x1b[6;26;12t\x1b[8;30;100t"
        );
        // Title reports carry the OSC title; a crafted title
        // cannot smuggle escape sequences into the reply.
        g.feed(b"\x1b]2;my \x01term\x02\x07");
        g.feed(b"\x1b[20t\x1b[21t");
        let r = replies(&mut g);
        assert_eq!(r, "\x1b]Lmy term\x1b\\\x1b]lmy term\x1b\\");
        // RIS keeps the renderer's cell geometry.
        g.feed(b"\x1bc\x1b[16t");
        assert_eq!(replies(&mut g), "\x1b[6;26;12t");
        // Clamped metrics: zero/huge reports stay sane.
        g.set_cell_pixel_size(0, usize::MAX);
        assert_eq!(g.cell_pixel_size(), (1, 512));
    }

    #[test]
    fn xtwinops_manipulation_and_unknown_queries_stay_silent() {
        let mut g = TermGrid::new(80, 24);
        // Manipulation (iconify/move/resize/raise/maximize,
        // title stack), position/screen queries the grid
        // cannot answer honestly, sub-parameter and private
        // forms: no reply, no state change, nothing printed.
        g.feed(b"\x1b[2t\x1b[3;100;100t\x1b[4;600;800t\x1b[5t\x1b[6t\x1b[8;40;120t\x1b[9;1t\x1b[22;2t\x1b[23;2t");
        g.feed(b"\x1b[13t\x1b[15t\x1b[19t\x1b[14;2t\x1b[?14t\x1b[>14t\x1b[99t");
        assert_eq!(replies(&mut g), "");
        assert_eq!((g.cols, g.rows), (80, 24));
        assert!(g.screen_text().iter().all(|l| l.is_empty()));
    }

    #[test]
    fn conpty_coord_and_shell_choice() {
        use super::conpty_helpers::{choose_shell, clamp_coord};
        assert_eq!(clamp_coord(80, 24), (80, 24));
        assert_eq!(clamp_coord(0, 0), (1, 1));
        assert_eq!(clamp_coord(usize::MAX, 40_000), (i16::MAX, i16::MAX));
        assert_eq!(choose_shell(None, |n| n == "pwsh.exe"), "pwsh.exe");
        assert_eq!(
            choose_shell(None, |n| n == "powershell.exe"),
            "powershell.exe"
        );
        assert_eq!(
            choose_shell(Some(r"C:\Windows\System32\cmd.exe"), |_| false),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(choose_shell(Some("  "), |_| false), "cmd.exe");
        assert_eq!(choose_shell(None, |_| false), "cmd.exe");
    }

    #[test]
    fn conpty_command_line_quoting() {
        use super::conpty_helpers::command_line_wide;
        let decode = |units: Vec<u16>| String::from_utf16(&units[..units.len() - 1]).unwrap();
        assert_eq!(decode(command_line_wide("cmd.exe")), "cmd.exe");
        assert_eq!(
            decode(command_line_wide(r"C:\Program Files\PowerShell\pwsh.exe")),
            r#""C:\Program Files\PowerShell\pwsh.exe""#
        );
        // Already-quoted paths are left alone; always NUL-terminated.
        let quoted = command_line_wide(r#""C:\Program Files\pwsh.exe""#);
        assert_eq!(decode(quoted.clone()), r#""C:\Program Files\pwsh.exe""#);
        assert_eq!(*quoted.last().unwrap(), 0);
    }

    #[test]
    fn conpty_env_block_sorted_with_term() {
        use super::conpty_helpers::build_env_block;
        let block = build_env_block([
            ("Path".to_string(), r"C:\Windows".to_string()),
            ("TERM".to_string(), "dumb".to_string()),
            ("bad=name".to_string(), "x".to_string()),
            ("".to_string(), "y".to_string()),
            ("APPDATA".to_string(), r"C:\Users\x".to_string()),
        ]);
        // Double-NUL terminated; decode entry by entry.
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
        let text = String::from_utf16(&block).unwrap();
        let entries: Vec<&str> = text.split('\0').filter(|e| !e.is_empty()).collect();
        assert_eq!(
            entries,
            vec![
                r"APPDATA=C:\Users\x",
                "COLORTERM=truecolor",
                r"Path=C:\Windows",
                "TERM=xterm-256color",
            ]
        );
    }

    /// Binary PPM (P6) fixture: self-describing, no encoder.
    fn ppm(w: usize, h: usize, rgb: [u8; 3]) -> Vec<u8> {
        let mut out = format!("P6\n{w} {h}\n255\n").into_bytes();
        for _ in 0..w * h {
            out.extend_from_slice(&rgb);
        }
        out
    }

    fn iterm2(args: &str, payload: &[u8]) -> Vec<u8> {
        format!("\x1b]1337;File={args}:{}\x07", b64(payload)).into_bytes()
    }

    #[test]
    fn iterm2_inline_image_cursor_and_terminators() {
        let mut g = TermGrid::new(40, 10);
        let img = ppm(4, 2, [255, 0, 0]);
        // BEL-terminated, name/size honored as metadata only.
        let args = format!("name={};size={};inline=1", b64(b"red.ppm"), img.len());
        g.feed(&iterm2(&args, &img));
        assert_eq!(g.image_count(), 1);
        let vis = g.visible_images(0);
        assert_eq!((vis[0].row, vis[0].col), (0, 0));
        assert_eq!((vis[0].image.width, vis[0].image.height), (4, 2));
        assert_eq!(vis[0].image.pixel(3, 1), Some(Color::rgb(255, 0, 0)));
        assert_eq!(
            (vis[0].disp_cols, vis[0].disp_rows),
            (None, None),
            "auto = native"
        );
        // Cursor moved to the line below the image.
        g.feed(b"caption");
        assert_eq!(g.screen_text()[1], "caption");
        // ST-terminated, split across feeds incl. inside the ST.
        let mut seq = format!("\x1b]1337;File=inline=1:{}\x1b\\", b64(&img)).into_bytes();
        let tail = seq.split_off(seq.len() - 1);
        g.feed(&seq);
        assert_eq!(g.image_count(), 1, "unterminated OSC not dispatched");
        g.feed(&tail);
        assert_eq!(g.image_count(), 2);
        // No reply is ever generated (protocol has none).
        assert_eq!(replies(&mut g), "");
    }

    #[test]
    fn iterm2_sizing_units_and_aspect() {
        let img = ppm(100, 50, [0, 255, 0]);
        let disp = |args: &str, cols: usize, rows: usize| {
            let mut g = TermGrid::new(cols, rows);
            g.feed(&iterm2(args, &img));
            let vis = g.visible_images(0);
            assert_eq!(vis.len(), 1, "{args}");
            (vis[0].disp_cols, vis[0].disp_rows, g.cursor_y)
        };
        // Cells: width=10 -> rows follow aspect (10*7.8*0.5/17 -> 3).
        assert_eq!(disp("inline=1;width=10", 40, 20), (Some(10), Some(3), 3));
        // Percent of grid: 50% of 40 cols = 20, rows 5.
        assert_eq!(disp("inline=1;width=50%", 40, 20), (Some(20), Some(5), 5));
        // Pixels: height=34px = 2 rows, cols follow aspect.
        assert_eq!(disp("inline=1;height=34px", 40, 20), (Some(9), Some(2), 2));
        // Both + preserveAspectRatio (default): fit inside 10x10.
        assert_eq!(
            disp("inline=1;width=10;height=10", 40, 20),
            (Some(10), Some(3), 3)
        );
        // Both + preserveAspectRatio=0: stretch exactly.
        assert_eq!(
            disp("inline=1;width=10;height=10;preserveAspectRatio=0", 40, 20),
            (Some(10), Some(10), 10)
        );
        // auto wider than the pane scales down to fit the line:
        // 100px = 13 native cols > 10-col grid.
        assert_eq!(
            disp("inline=1;width=auto;height=auto", 10, 20),
            (Some(10), Some(3), 3)
        );
        // Absurd requests clamp to the shared cell cap.
        let (c, r, _) = disp(
            "inline=1;width=99999;height=99999;preserveAspectRatio=0",
            40,
            20,
        );
        assert_eq!((c, r), (Some(MAX_KITTY_CELLS), Some(MAX_KITTY_CELLS)));
    }

    #[test]
    fn iterm2_download_and_malformed_dropped() {
        let img = ppm(2, 2, [0, 0, 255]);
        let mut g = TermGrid::new(40, 10);
        // Downloads (inline absent / 0) never display or write.
        g.feed(&iterm2(&format!("name={}", b64(b"../../evil.ppm")), &img));
        g.feed(&iterm2("inline=0", &img));
        // Malformed: bad base64, size mismatch, bad dimension,
        // corrupt image bytes, missing colon.
        g.feed(b"\x1b]1337;File=inline=1:!!!not-base64!!!\x07");
        g.feed(&iterm2("inline=1;size=999", &img));
        g.feed(&iterm2("inline=1;width=banana", &img));
        g.feed(&iterm2("inline=1", b"not an image"));
        g.feed(b"\x1b]1337;File=inline=1\x07");
        // PDF/SVG payloads must never reach those decoders.
        g.feed(&iterm2("inline=1", b"%PDF-1.4 fake"));
        g.feed(&iterm2(
            "inline=1",
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
        ));
        assert_eq!(g.image_count(), 0);
        assert_eq!(g.screen_text()[0], "", "payloads never print");
        // A traversal name with inline=1 still just displays.
        g.feed(&iterm2(
            &format!("name={};inline=1", b64(b"../../evil.ppm")),
            &img,
        ));
        assert_eq!(g.image_count(), 1);
    }

    #[test]
    fn iterm2_multipart_transfer() {
        let img = ppm(4, 4, [255, 255, 0]);
        let encoded = b64(&img);
        let (a, rest) = encoded.split_at(encoded.len() / 3);
        let (b, c) = rest.split_at(rest.len() / 2);
        let mut g = TermGrid::new(40, 10);
        // FilePart with no transfer in progress is ignored.
        g.feed(format!("\x1b]1337;FilePart={a}\x07").as_bytes());
        g.feed(b"\x1b]1337;FileEnd\x07");
        assert_eq!(g.image_count(), 0);
        g.feed(format!("\x1b]1337;MultipartFile=inline=1;width=8:{a}\x07").as_bytes());
        g.feed(format!("\x1b]1337;FilePart={b}\x07").as_bytes());
        assert_eq!(g.image_count(), 0, "not displayed before FileEnd");
        g.feed(format!("\x1b]1337;FilePart={c}\x07").as_bytes());
        g.feed(b"\x1b]1337;FileEnd\x07");
        assert_eq!(g.image_count(), 1);
        assert_eq!(g.visible_images(0)[0].disp_cols, Some(8));
        // CAN aborts a part and the whole transfer with it.
        g.feed(format!("\x1b]1337;MultipartFile=inline=1:{a}\x07").as_bytes());
        g.feed(b"\x1b]1337;FilePart=AAAA\x18");
        g.feed(b"\x1b]1337;FileEnd\x07");
        assert_eq!(g.image_count(), 1, "aborted transfer discarded");
        g.feed(b"ok");
        assert!(g.screen_text().join(" ").contains("ok"));
    }

    #[test]
    fn iterm2_header_caps_and_osc_limits() {
        // Header-declared dimensions are refused pre-decode for
        // every sniffed format (synthetic headers only).
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&4000u32.to_be_bytes());
        png.extend_from_slice(&4000u32.to_be_bytes());
        assert_eq!(raster_header_dims(&png), Some((4000, 4000)));
        assert!(decode_raster_capped(&png).is_none());
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&4000u16.to_le_bytes());
        gif.extend_from_slice(&4000u16.to_le_bytes());
        assert_eq!(raster_header_dims(&gif), Some((4000, 4000)));
        assert!(decode_raster_capped(&gif).is_none());
        // JPEG APP0 then SOF0 declaring 8000x8000.
        let mut jpg = vec![0xff, 0xd8, 0xff, 0xe0, 0, 16];
        jpg.extend_from_slice(&[0u8; 14]);
        jpg.extend_from_slice(&[0xff, 0xc0, 0, 17, 8]);
        jpg.extend_from_slice(&8000u16.to_be_bytes());
        jpg.extend_from_slice(&8000u16.to_be_bytes());
        jpg.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        assert_eq!(raster_header_dims(&jpg), Some((8000, 8000)));
        assert!(decode_raster_capped(&jpg).is_none());
        // WebP VP8X canvas 5000x10.
        let mut webp = b"RIFF\x1a\0\0\0WEBPVP8X\x0a\0\0\0".to_vec();
        webp.extend_from_slice(&[0, 0, 0, 0, 0x87, 0x13, 0, 9, 0, 0]);
        assert_eq!(raster_header_dims(&webp), Some((5000, 10)));
        assert!(decode_raster_capped(&webp).is_none());
        // Non-1337 OSC keeps the 512-byte cap (title truncated,
        // never grown by chunking); 1337 payloads far past 512
        // bytes arrive whole.
        let mut g = TermGrid::new(40, 10);
        let title = format!("\x1b]2;{}\x07", "x".repeat(2000));
        for chunk in title.as_bytes().chunks(100) {
            g.feed(chunk);
        }
        assert!(g.title.len() <= 512, "title cap {}", g.title.len());
        let big = ppm(60, 60, [10, 20, 30]);
        assert!(b64(&big).len() > 512);
        g.feed(&iterm2("inline=1", &big));
        assert_eq!(g.image_count(), 1);
    }

    #[test]
    fn iterm2_scrolls_alt_screen_and_erase() {
        let img = ppm(4, 40, [200, 100, 50]); // spans 3 rows native
        let mut g = TermGrid::new(20, 4);
        g.feed(&iterm2("inline=1", &img));
        assert_eq!(g.image_count(), 1);
        for i in 0..6 {
            g.feed(format!("line{i}\r\n").as_bytes());
        }
        assert!(g.visible_images(0).is_empty(), "scrolled off live screen");
        assert_eq!(g.visible_images(g.scrollback_len()).len(), 1);
        g.feed(b"\x1b[3J");
        assert_eq!(g.image_count(), 0, "ED 3 clears scrollback images");
        // Alt screen save/restore carries placements like sixel.
        let mut g2 = TermGrid::new(20, 6);
        g2.feed(&iterm2("inline=1", &img));
        g2.feed(b"\x1b[?1049h");
        assert_eq!(g2.image_count(), 0);
        g2.feed(b"\x1b[?1049l");
        assert_eq!(g2.image_count(), 1);
    }
}
