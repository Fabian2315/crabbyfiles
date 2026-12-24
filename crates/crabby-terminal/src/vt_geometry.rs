//! VT cursor / margin / origin geometry state machine (Leap-14).
//!
//! `mode_report.rs` tracks *which* DEC/ANSI modes are set and
//! `vt.rs` classifies sequences, but neither answers the question
//! a grid actually lives by: given a stream of cursor-addressing,
//! margin, origin-mode, save/restore and reset sequences, where
//! does the cursor end up, what is the active scroll region, and
//! which movements scroll instead of clamping? That geometry is
//! where terminal bugs hide — origin mode (DECOM, DECSET 6) makes
//! CUP relative to the margins, left/right margins (DECSLRM) only
//! bite when margin mode (DECSET 69) is on, a scroll region set
//! to a single line or inverted is ignored, DECSTR soft reset
//! homes the cursor and clears margins but leaves the alternate
//! screen and bracketed paste alone, and DECSCL conformance
//! level decides whether C1 controls are even recognised.
//!
//! This module is that pure state machine. Feed it parsed CSI /
//! ESC operations (or raw bytes via [`VtGeometry::feed`], a
//! bounded scanner for the geometry-relevant subset); it returns
//! an [`Outcome`] per operation saying what the grid must do
//! (move, scroll up/down N, erase region hint, ignore, …).
//! Nothing here renders or touches a PTY.
//!
//! Hostile-input discipline: dimensions and parameters are
//! clamped with checked/saturating arithmetic, parameter lists
//! are capped, unknown/private sequences are counted and ignored,
//! and [`summary`] is counts/geometry only — no payload text.

/// Largest grid dimension modelled (columns or rows).
pub const MAX_DIM: usize = 1024;
/// Largest CSI parameter value retained; larger saturates.
pub const MAX_PARAM: u32 = 65_535;
/// Max parameters in one CSI sequence considered.
pub const MAX_PARAMS: usize = 16;
/// Max bytes [`VtGeometry::feed`] examines per call.
pub const MAX_FEED_BYTES: usize = 256 * 1024;

/// DECSCL conformance level: `CSI 61 " p` (VT100) through
/// `CSI 65 " p` (VT5xx), plus the C1-transmission selector
/// (second parameter 0/1 = 7-bit / 8-bit controls).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Conformance {
    Vt100 = 61,
    Vt200 = 62,
    Vt300 = 63,
    Vt400 = 64,
    Vt500 = 65,
}

impl Conformance {
    pub fn from_param(p: u32) -> Option<Self> {
        Some(match p {
            61 => Self::Vt100,
            62 => Self::Vt200,
            63 => Self::Vt300,
            64 => Self::Vt400,
            65 => Self::Vt500,
            _ => return None,
        })
    }
    pub fn level(self) -> u32 {
        self as u32
    }
    /// Left/right margins and DECSLRM arrived with VT420.
    pub fn supports_lr_margins(self) -> bool {
        self >= Self::Vt400
    }
    /// DECOM origin mode exists from VT100 on.
    pub fn supports_origin(self) -> bool {
        true
    }
}

/// What the grid must do after one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing visible changed (mode set, ignored sequence).
    None,
    /// Cursor moved (new position is in the state).
    CursorMoved,
    /// Scroll the active region up by N lines (index at bottom).
    ScrollUp(usize),
    /// Scroll the active region down by N lines (reverse index).
    ScrollDown(usize),
    /// Margins/origin/conformance changed; repaint hints follow.
    GeometryChanged,
    /// Soft (DECSTR) or hard (RIS) reset applied.
    Reset { hard: bool },
    /// Sequence was well-formed but not geometry (counted).
    Ignored,
    /// Sequence was malformed / out of range (counted, no-op).
    Rejected,
}

/// Saved cursor (DECSC / SCO save). DEC saves origin + pending
/// wrap + charset-ish flags; SCO (CSI s) saves position only —
/// restoring an SCO save must not resurrect origin mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedCursor {
    pub col: usize,
    pub row: usize,
    pub origin_mode: bool,
    pub pending_wrap: bool,
    pub insert_mode: bool,
    pub dec_style: bool,
}

/// The geometry state. All coordinates are 0-based cells.
///
/// Fields are public for renderer/agent inspection, so a caller
/// can write values the constructor would never produce
/// (`cols = 0`, `scroll_bottom = usize::MAX`, inverted
/// margins). Every entry point therefore re-validates via
/// `sanitize` and the bound accessors clamp defensively:
/// corrupted fields degrade to a clamped geometry, never a
/// panic (Glint cross-review, Leap-14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtGeometry {
    pub cols: usize,
    pub rows: usize,
    pub col: usize,
    pub row: usize,
    /// Scroll region (DECSTBM), inclusive, 0-based.
    pub scroll_top: usize,
    pub scroll_bottom: usize,
    /// Left/right margins (DECSLRM), inclusive, 0-based. Only
    /// enforced while `margin_mode` (DECSET 69) is set.
    pub margin_left: usize,
    pub margin_right: usize,
    pub margin_mode: bool,
    /// DECOM: CUP/HVP are relative to the margin origin and the
    /// cursor is confined to the margin box.
    pub origin_mode: bool,
    /// DECAWM autowrap.
    pub autowrap: bool,
    /// Cursor is in the last column and the next printable wraps.
    pub pending_wrap: bool,
    /// IRM insert mode.
    pub insert_mode: bool,
    pub conformance: Conformance,
    /// DECSCL second parameter: true = 8-bit C1 controls sent.
    pub c1_8bit: bool,
    saved: Option<SavedCursor>,
    /// Tab stops, one bool per column (capped by MAX_DIM).
    tab_stops: Vec<bool>,
    pub ops_applied: u64,
    pub ops_ignored: u64,
    pub ops_rejected: u64,
    pub scrolls: u64,
}

fn clamp_dim(v: usize) -> usize {
    v.clamp(1, MAX_DIM)
}

impl VtGeometry {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = clamp_dim(cols);
        let rows = clamp_dim(rows);
        let mut g = Self {
            cols,
            rows,
            col: 0,
            row: 0,
            scroll_top: 0,
            scroll_bottom: rows - 1,
            margin_left: 0,
            margin_right: cols - 1,
            margin_mode: false,
            origin_mode: false,
            autowrap: true,
            pending_wrap: false,
            insert_mode: false,
            conformance: Conformance::Vt500,
            c1_8bit: false,
            saved: None,
            tab_stops: vec![false; cols],
            ops_applied: 0,
            ops_ignored: 0,
            ops_rejected: 0,
            scrolls: 0,
        };
        g.reset_tab_stops();
        g
    }

    fn reset_tab_stops(&mut self) {
        for (i, stop) in self.tab_stops.iter_mut().enumerate() {
            *stop = i % 8 == 0 && i != 0;
        }
    }

    /// Re-validate public fields a caller may have corrupted
    /// directly. Legitimate state is untouched; out-of-box
    /// values clamp into the screen, inverted region/margins
    /// reset to full screen (same policy as DECSTBM/DECSLRM
    /// rejecting an inverted range).
    fn sanitize(&mut self) {
        self.cols = clamp_dim(self.cols);
        self.rows = clamp_dim(self.rows);
        self.scroll_top = self.scroll_top.min(self.rows - 1);
        self.scroll_bottom = self.scroll_bottom.min(self.rows - 1);
        if self.scroll_bottom < self.scroll_top {
            self.scroll_top = 0;
            self.scroll_bottom = self.rows - 1;
        }
        self.margin_left = self.margin_left.min(self.cols - 1);
        self.margin_right = self.margin_right.min(self.cols - 1);
        if self.margin_right < self.margin_left {
            self.margin_left = 0;
            self.margin_right = self.cols - 1;
        }
        self.col = self.col.min(self.cols - 1);
        self.row = self.row.min(self.rows - 1);
        // Pending wrap is only meaningful at the right
        // margin with autowrap on; a forged flag elsewhere
        // wrapped/scrolled on the next printable (proof25).
        if self.pending_wrap && (!self.autowrap || self.col != self.h_bounds().1) {
            self.pending_wrap = false;
        }
        if self.tab_stops.len() != self.cols {
            self.tab_stops.resize(self.cols, false);
        }
    }

    /// Effective horizontal bounds for cursor confinement.
    /// Defensive against corrupted public fields: always
    /// returns an ordered pair inside the clamped screen, so
    /// `clamp(lo, hi)` callers can never see lo > hi.
    pub fn h_bounds(&self) -> (usize, usize) {
        let max = clamp_dim(self.cols) - 1;
        if self.margin_mode && self.conformance.supports_lr_margins() {
            let l = self.margin_left.min(max);
            let r = self.margin_right.min(max);
            (l.min(r), l.max(r))
        } else {
            (0, max)
        }
    }
    /// Effective vertical bounds (scroll region when origin mode).
    pub fn v_bounds(&self) -> (usize, usize) {
        let max = clamp_dim(self.rows) - 1;
        if self.origin_mode {
            let t = self.scroll_top.min(max);
            let b = self.scroll_bottom.min(max);
            (t.min(b), t.max(b))
        } else {
            (0, max)
        }
    }
    fn clamp_cursor(&mut self) {
        // Relative moves clamp to the screen; origin mode also
        // confines to the region. Margin confinement applies to
        // absolute addressing and printing, handled by callers
        // passing through clamp_cursor only in origin mode.
        if self.origin_mode {
            let (l, r) = self.h_bounds();
            let (t, b) = self.v_bounds();
            self.col = self.col.clamp(l, r);
            self.row = self.row.clamp(t, b);
        } else {
            self.col = self.col.min(clamp_dim(self.cols) - 1);
            self.row = self.row.min(clamp_dim(self.rows) - 1);
        }
    }
    fn home(&mut self) {
        if self.origin_mode {
            self.col = self.h_bounds().0;
            self.row = self.v_bounds().0;
        } else {
            self.col = 0;
            self.row = 0;
        }
        self.pending_wrap = false;
    }

    /// Resize: clamp everything into the new box. A scroll region
    /// that covered the whole old screen keeps covering the whole
    /// new screen (the common full-screen case); a partial region
    /// is clamped, and if it collapses it resets to full screen.
    pub fn resize(&mut self, cols: usize, rows: usize) -> Outcome {
        self.sanitize();
        let full_v = self.scroll_top == 0 && self.scroll_bottom.saturating_add(1) == self.rows;
        let full_h = self.margin_left == 0 && self.margin_right.saturating_add(1) == self.cols;
        self.cols = clamp_dim(cols);
        self.rows = clamp_dim(rows);
        if full_v {
            self.scroll_top = 0;
            self.scroll_bottom = self.rows - 1;
        } else {
            self.scroll_top = self.scroll_top.min(self.rows - 1);
            self.scroll_bottom = self.scroll_bottom.min(self.rows - 1);
            if self.scroll_bottom <= self.scroll_top {
                self.scroll_top = 0;
                self.scroll_bottom = self.rows - 1;
            }
        }
        if full_h {
            self.margin_left = 0;
            self.margin_right = self.cols - 1;
        } else {
            self.margin_left = self.margin_left.min(self.cols - 1);
            self.margin_right = self.margin_right.min(self.cols - 1);
            if self.margin_right <= self.margin_left {
                self.margin_left = 0;
                self.margin_right = self.cols - 1;
            }
        }
        self.tab_stops.resize(self.cols, false);
        self.pending_wrap = false;
        self.clamp_cursor();
        self.ops_applied = self.ops_applied.saturating_add(1);
        Outcome::GeometryChanged
    }

    /// DECSTR soft reset: insert/origin off, margins and scroll
    /// region to full screen, cursor home, autowrap on, tab stops
    /// kept, conformance kept. (Mode-level survivals such as
    /// bracketed paste live in `mode_report.rs`.)
    pub fn soft_reset(&mut self) -> Outcome {
        self.sanitize();
        self.insert_mode = false;
        self.origin_mode = false;
        self.margin_mode = false;
        self.scroll_top = 0;
        self.scroll_bottom = self.rows - 1;
        self.margin_left = 0;
        self.margin_right = self.cols - 1;
        self.autowrap = true;
        self.saved = None;
        self.home();
        Outcome::Reset { hard: false }
    }
    /// RIS hard reset: soft reset plus tab stops and conformance.
    pub fn hard_reset(&mut self) -> Outcome {
        self.soft_reset();
        self.conformance = Conformance::Vt500;
        self.c1_8bit = false;
        self.reset_tab_stops();
        Outcome::Reset { hard: true }
    }

    pub fn save_cursor(&mut self, dec_style: bool) {
        self.sanitize();
        self.saved = Some(SavedCursor {
            col: self.col,
            row: self.row,
            origin_mode: self.origin_mode,
            pending_wrap: self.pending_wrap,
            insert_mode: self.insert_mode,
            dec_style,
        });
    }
    pub fn restore_cursor(&mut self) -> Outcome {
        self.sanitize();
        match self.saved {
            Some(s) => {
                self.col = s.col.min(self.cols - 1);
                self.row = s.row.min(self.rows - 1);
                if s.dec_style {
                    self.origin_mode = s.origin_mode;
                    self.pending_wrap = s.pending_wrap;
                    self.insert_mode = s.insert_mode;
                } else {
                    self.pending_wrap = false;
                }
                self.clamp_cursor();
                Outcome::CursorMoved
            }
            None => {
                // DECRC with nothing saved homes (VT behaviour).
                self.home();
                Outcome::CursorMoved
            }
        }
    }

    /// Index (IND / LF at margin): move down or scroll region up.
    pub fn index(&mut self) -> Outcome {
        self.sanitize();
        self.pending_wrap = false;
        if self.row == self.scroll_bottom {
            self.scrolls = self.scrolls.saturating_add(1);
            Outcome::ScrollUp(1)
        } else if self.row + 1 < self.rows {
            self.row += 1;
            Outcome::CursorMoved
        } else {
            Outcome::None
        }
    }
    /// Reverse index (RI): move up or scroll region down.
    pub fn reverse_index(&mut self) -> Outcome {
        self.sanitize();
        self.pending_wrap = false;
        if self.row == self.scroll_top {
            self.scrolls = self.scrolls.saturating_add(1);
            Outcome::ScrollDown(1)
        } else if self.row > 0 {
            self.row -= 1;
            Outcome::CursorMoved
        } else {
            Outcome::None
        }
    }
    /// Next line (NEL): CR + index.
    pub fn next_line(&mut self) -> Outcome {
        self.sanitize();
        self.col = self.h_bounds().0;
        self.index()
    }
    /// Horizontal tab: next stop, clamped to the right margin.
    pub fn tab(&mut self, forward: bool) -> Outcome {
        self.sanitize();
        self.pending_wrap = false;
        let (l, r) = self.h_bounds();
        if forward {
            let mut c = self.col.saturating_add(1);
            while c < r && !self.tab_stops.get(c).copied().unwrap_or(false) {
                c += 1;
            }
            self.col = c.min(r);
        } else {
            let mut c = self.col;
            while c > l {
                c -= 1;
                if self.tab_stops.get(c).copied().unwrap_or(false) || c == l {
                    break;
                }
            }
            self.col = c.max(l);
        }
        Outcome::CursorMoved
    }
    /// Advance after printing `width` cells; returns scroll if the
    /// pending wrap fires at the bottom of the scroll region.
    pub fn print_advance(&mut self, width: usize) -> Outcome {
        self.sanitize();
        if width == 0 {
            // Combining mark: never moves the cursor and
            // never fires/clears pending wrap, as in
            // charset::PendingWrap (proof24; clamping to 1
            // advanced and set pending wrap).
            return Outcome::None;
        }
        if width > 2 {
            self.ops_rejected = self.ops_rejected.saturating_add(1);
            return Outcome::Rejected;
        }
        let (_, r) = self.h_bounds();
        // A wide char straddling the margin has not
        // printed: refuse with state unchanged (mirroring
        // PrintOutcome::DoesNotFit) instead of parking
        // silently where the caller reads success and the
        // next character wraps past it (proof24). Pending
        // wrap firing first puts it at the left margin,
        // where it fits unless the region is 1 cell wide.
        let start_col = if self.pending_wrap && self.autowrap {
            self.h_bounds().0
        } else {
            self.col
        };
        if start_col.saturating_add(width) > r.saturating_add(1) {
            self.ops_rejected = self.ops_rejected.saturating_add(1);
            return Outcome::Rejected;
        }
        let mut outcome = Outcome::CursorMoved;
        if self.pending_wrap && self.autowrap {
            self.col = self.h_bounds().0;
            outcome = self.index();
        }
        self.pending_wrap = false;
        if self.col.saturating_add(width) == r.saturating_add(1) {
            self.col = r;
            self.pending_wrap = self.autowrap;
        } else {
            self.col = self.col.saturating_add(width);
        }
        outcome
    }

    fn param(params: &[u32], idx: usize, default: u32) -> u32 {
        match params.get(idx) {
            Some(&0) | None => default,
            Some(&v) => v.min(MAX_PARAM),
        }
    }

    /// Apply one CSI sequence. `private` is `?`/`>`/`=`/`<` prefix
    /// if present; `intermediates` are bytes 0x20–0x2F.
    pub fn apply_csi(
        &mut self,
        private: Option<u8>,
        params: &[u32],
        intermediates: &[u8],
        final_byte: u8,
    ) -> Outcome {
        self.sanitize();
        // Over-cap parameter lists and extra parameters for
        // fixed-arity ops refuse whole instead of truncating
        // to a different request that still reports applied.
        let arity_ok = params.len() <= MAX_PARAMS
            && match (private, intermediates, final_byte) {
                (_, b"\"", b'p') => params.len() <= 2,
                (_, b"!", b'p') => params.is_empty(),
                (
                    None,
                    [],
                    b'A' | b'B' | b'e' | b'C' | b'a' | b'D' | b'E' | b'F' | b'G' | b'`' | b'd'
                    | b'g' | b'I' | b'Z' | b'S' | b'T' | b'u',
                ) => params.len() <= 1,
                (None, [], b'H' | b'f' | b'r' | b's') => params.len() <= 2,
                _ => true,
            };
        if !arity_ok {
            self.ops_rejected = self.ops_rejected.saturating_add(1);
            return Outcome::Rejected;
        }
        let outcome = self.apply_csi_inner(private, params, intermediates, final_byte);
        match outcome {
            Outcome::Ignored => self.ops_ignored = self.ops_ignored.saturating_add(1),
            Outcome::Rejected => self.ops_rejected = self.ops_rejected.saturating_add(1),
            _ => self.ops_applied = self.ops_applied.saturating_add(1),
        }
        outcome
    }

    fn apply_csi_inner(
        &mut self,
        private: Option<u8>,
        p: &[u32],
        inter: &[u8],
        fin: u8,
    ) -> Outcome {
        // DECSCL: CSI level ; c1 " p
        if inter == b"\"" && fin == b'p' && private.is_none() {
            return match Conformance::from_param(Self::param(p, 0, 0)) {
                Some(level) => {
                    self.conformance = level;
                    self.c1_8bit = Self::param(p, 1, 0) == 1;
                    // Lowering conformance drops LR margins.
                    if !level.supports_lr_margins() {
                        self.margin_mode = false;
                        self.margin_left = 0;
                        self.margin_right = self.cols - 1;
                    }
                    Outcome::GeometryChanged
                }
                None => Outcome::Rejected,
            };
        }
        // DECSTR: CSI ! p
        if inter == b"!" && fin == b'p' && private.is_none() {
            return self.soft_reset();
        }
        if !inter.is_empty() {
            return Outcome::Ignored;
        }
        let n = Self::param(p, 0, 1) as usize;
        match (private, fin) {
            (None, b'A') => {
                self.pending_wrap = false;
                self.row = self.row.saturating_sub(n);
                self.clamp_cursor();
                Outcome::CursorMoved
            }
            (None, b'B') | (None, b'e') => {
                self.pending_wrap = false;
                self.row = self.row.saturating_add(n).min(self.rows - 1);
                self.clamp_cursor();
                Outcome::CursorMoved
            }
            (None, b'C') | (None, b'a') => {
                self.pending_wrap = false;
                self.col = self.col.saturating_add(n).min(self.h_bounds().1);
                Outcome::CursorMoved
            }
            (None, b'D') => {
                self.pending_wrap = false;
                self.col = self
                    .col
                    .saturating_sub(n)
                    .max(self.h_bounds().0.min(self.col));
                Outcome::CursorMoved
            }
            (None, b'E') => {
                self.pending_wrap = false;
                self.col = self.h_bounds().0;
                self.row = self.row.saturating_add(n).min(self.rows - 1);
                Outcome::CursorMoved
            }
            (None, b'F') => {
                self.pending_wrap = false;
                self.col = self.h_bounds().0;
                self.row = self.row.saturating_sub(n);
                Outcome::CursorMoved
            }
            (None, b'G') | (None, b'`') => {
                self.pending_wrap = false;
                let base = if self.origin_mode {
                    self.h_bounds().0
                } else {
                    0
                };
                self.col = base.saturating_add(n - 1).min(self.h_bounds().1);
                Outcome::CursorMoved
            }
            (None, b'd') => {
                self.pending_wrap = false;
                let base = if self.origin_mode { self.scroll_top } else { 0 };
                self.row = base.saturating_add(n - 1).min(self.v_bounds().1);
                Outcome::CursorMoved
            }
            (None, b'H') | (None, b'f') => {
                let row = Self::param(p, 0, 1) as usize;
                let col = Self::param(p, 1, 1) as usize;
                let (rb, cb) = if self.origin_mode {
                    (self.scroll_top, self.h_bounds().0)
                } else {
                    (0, 0)
                };
                self.row = rb.saturating_add(row - 1).min(self.v_bounds().1);
                // Margin mode confines absolute addressing to the
                // margin box even without origin mode.
                let lo = if self.margin_mode || self.origin_mode {
                    self.h_bounds().0
                } else {
                    0
                };
                let hi = self.h_bounds().1;
                self.col = cb.saturating_add(col - 1).clamp(lo.min(hi), hi);
                self.pending_wrap = false;
                Outcome::CursorMoved
            }
            // DECSTBM scroll region; invalid/inverted/single = full.
            (None, b'r') => {
                let top = Self::param(p, 0, 1) as usize;
                let bottom = Self::param(p, 1, self.rows as u32) as usize;
                if top < bottom && bottom <= self.rows {
                    self.scroll_top = top - 1;
                    self.scroll_bottom = bottom - 1;
                } else {
                    self.scroll_top = 0;
                    self.scroll_bottom = self.rows - 1;
                }
                self.home();
                Outcome::GeometryChanged
            }
            // DECSLRM left/right margins (needs margin mode to bite,
            // but the values are stored regardless, as xterm does).
            (None, b's') if p.len() >= 2 || Self::param(p, 0, 0) > 0 && p.len() == 2 => {
                let left = Self::param(p, 0, 1) as usize;
                let right = Self::param(p, 1, self.cols as u32) as usize;
                if left < right && right <= self.cols {
                    self.margin_left = left - 1;
                    self.margin_right = right - 1;
                } else {
                    self.margin_left = 0;
                    self.margin_right = self.cols - 1;
                }
                self.home();
                Outcome::GeometryChanged
            }
            // SCO save cursor: CSI s with no params.
            (None, b's') => {
                self.save_cursor(false);
                Outcome::None
            }
            (None, b'u') => self.restore_cursor(),
            // Tab clear: CSI 0 g / 3 g.
            (None, b'g') => match Self::param(p, 0, 0) {
                0 => {
                    if let Some(s) = self.tab_stops.get_mut(self.col) {
                        *s = false;
                    }
                    Outcome::None
                }
                3 => {
                    self.tab_stops.iter_mut().for_each(|s| *s = false);
                    Outcome::None
                }
                _ => Outcome::Rejected,
            },
            (None, b'I') => {
                for _ in 0..n.min(64) {
                    self.tab(true);
                }
                Outcome::CursorMoved
            }
            (None, b'Z') => {
                for _ in 0..n.min(64) {
                    self.tab(false);
                }
                Outcome::CursorMoved
            }
            // SU / SD scroll region.
            (None, b'S') => {
                self.scrolls = self.scrolls.saturating_add(1);
                Outcome::ScrollUp(n.min(self.rows))
            }
            (None, b'T') if p.len() <= 1 => {
                self.scrolls = self.scrolls.saturating_add(1);
                Outcome::ScrollDown(n.min(self.rows))
            }
            // Mode set/reset geometry subset.
            (Some(b'?'), b'h') | (Some(b'?'), b'l') => {
                let set = fin == b'h';
                let mut changed = false;
                for &mode in p {
                    match mode {
                        6 => {
                            self.origin_mode = set;
                            changed = true;
                        }
                        7 => {
                            self.autowrap = set;
                            if !set {
                                self.pending_wrap = false;
                            }
                            changed = true;
                        }
                        69 => {
                            self.margin_mode = set && self.conformance.supports_lr_margins();
                            changed = true;
                        }
                        _ => {}
                    }
                }
                if changed {
                    if p.contains(&6) {
                        self.home();
                    }
                    self.clamp_cursor();
                    Outcome::GeometryChanged
                } else {
                    Outcome::Ignored
                }
            }
            (None, b'h') | (None, b'l') => {
                let set = fin == b'h';
                if p.contains(&4) {
                    self.insert_mode = set;
                    Outcome::None
                } else {
                    Outcome::Ignored
                }
            }
            _ => Outcome::Ignored,
        }
    }

    /// Apply one ESC sequence (final byte + intermediates).
    pub fn apply_esc(&mut self, intermediates: &[u8], final_byte: u8) -> Outcome {
        self.sanitize();
        let outcome = if !intermediates.is_empty() {
            Outcome::Ignored
        } else {
            match final_byte {
                b'7' => {
                    self.save_cursor(true);
                    Outcome::None
                }
                b'8' => self.restore_cursor(),
                b'D' => self.index(),
                b'E' => self.next_line(),
                b'M' => self.reverse_index(),
                b'H' => {
                    if let Some(s) = self.tab_stops.get_mut(self.col) {
                        *s = true;
                    }
                    Outcome::None
                }
                b'c' => self.hard_reset(),
                b'=' | b'>' => Outcome::None, // DECKPAM/DECKPNM
                _ => Outcome::Ignored,
            }
        };
        match outcome {
            Outcome::Ignored => self.ops_ignored = self.ops_ignored.saturating_add(1),
            Outcome::Rejected => self.ops_rejected = self.ops_rejected.saturating_add(1),
            _ => self.ops_applied = self.ops_applied.saturating_add(1),
        }
        outcome
    }

    /// Bounded byte scanner for the geometry subset: CSI, ESC,
    /// C0 (BS/HT/LF/VT/FF/CR), printables (advance by 1; wide
    /// handling is the grid's, via [`Self::print_advance`]).
    /// String sequences (OSC/DCS/APC/…) are skipped to their
    /// terminator so payload bytes never move the cursor.
    /// Returns the last outcome; counts accumulate in the state.
    pub fn feed(&mut self, bytes: &[u8]) -> Outcome {
        self.sanitize();
        // Truncation past the cap is signalled, never
        // silent (proof24): the prefix is applied, but the
        // outcome is Rejected and ops_rejected counts it,
        // so a caller chunking PTY output cannot desync
        // geometry believing the whole chunk landed.
        let truncated = bytes.len() > MAX_FEED_BYTES;
        let bytes = &bytes[..bytes.len().min(MAX_FEED_BYTES)];
        let mut i = 0usize;
        let mut last = Outcome::None;
        while i < bytes.len() {
            let b = bytes[i];
            match b {
                0x1B => {
                    if i + 1 >= bytes.len() {
                        self.ops_rejected = self.ops_rejected.saturating_add(1);
                        break;
                    }
                    match bytes[i + 1] {
                        b'[' => {
                            let (outcome, used) = self.feed_csi(&bytes[i + 2..]);
                            last = outcome;
                            i += 2 + used;
                        }
                        b']' | b'P' | b'_' | b'^' | b'X' => {
                            // Skip string to BEL (OSC) or ST.
                            let mut j = i + 2;
                            while j < bytes.len() {
                                if bytes[j] == 0x07 && bytes[i + 1] == b']' {
                                    j += 1;
                                    break;
                                }
                                if bytes[j] == 0x1B && j + 1 < bytes.len() && bytes[j + 1] == b'\\'
                                {
                                    j += 2;
                                    break;
                                }
                                if bytes[j] == 0x9C {
                                    j += 1;
                                    break;
                                }
                                // CAN/SUB abort the string;
                                // ESC-not-ST starts a new
                                // sequence. Skipping past them
                                // swallowed the following CSI
                                // whole (proof25; both shared
                                // scanners abort here).
                                if matches!(bytes[j], 0x18 | 0x1A) {
                                    j += 1;
                                    break;
                                }
                                if bytes[j] == 0x1B {
                                    break;
                                }
                                j += 1;
                            }
                            self.ops_ignored = self.ops_ignored.saturating_add(1);
                            i = j;
                        }
                        _ => {
                            let mut j = i + 1;
                            let mut inter = Vec::new();
                            while j < bytes.len()
                                && (0x20..=0x2F).contains(&bytes[j])
                                && inter.len() < 4
                            {
                                inter.push(bytes[j]);
                                j += 1;
                            }
                            if j < bytes.len()
                                && inter.len() >= 4
                                && (0x20..=0x2F).contains(&bytes[j])
                            {
                                // Intermediate overflow:
                                // consume the whole malformed
                                // sequence, never print its
                                // tail (proof25).
                                while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
                                    j += 1;
                                }
                                if j < bytes.len() && (0x30..=0x7E).contains(&bytes[j]) {
                                    j += 1;
                                }
                                self.ops_rejected = self.ops_rejected.saturating_add(1);
                                last = Outcome::Rejected;
                                i = j;
                            } else if j < bytes.len() {
                                last = self.apply_esc(&inter, bytes[j]);
                                i = j + 1;
                            } else {
                                self.ops_rejected = self.ops_rejected.saturating_add(1);
                                break;
                            }
                        }
                    }
                }
                b'\r' => {
                    self.col = self.h_bounds().0;
                    self.pending_wrap = false;
                    i += 1;
                }
                b'\n' | 0x0B | 0x0C => {
                    last = self.index();
                    i += 1;
                }
                b'\t' => {
                    last = self.tab(true);
                    i += 1;
                }
                0x08 => {
                    self.col = self.col.saturating_sub(1);
                    self.pending_wrap = false;
                    i += 1;
                }
                0x00..=0x1F | 0x7F => {
                    i += 1;
                }
                _ => {
                    // Printable run: count UTF-8 leading bytes only.
                    let mut width_cells = 0usize;
                    while i < bytes.len() && bytes[i] >= 0x20 && bytes[i] != 0x7F {
                        if bytes[i] & 0xC0 != 0x80 {
                            width_cells += 1;
                        }
                        i += 1;
                    }
                    // Every printable in the examined chunk
                    // advances (proof23): capping at
                    // MAX_DIM*4 silently lost the rest of
                    // the run. The chunk is already bounded
                    // by MAX_FEED_BYTES.
                    for _ in 0..width_cells {
                        last = self.print_advance(1);
                    }
                }
            }
        }
        if truncated {
            self.ops_rejected = self.ops_rejected.saturating_add(1);
            return Outcome::Rejected;
        }
        last
    }

    fn feed_csi(&mut self, rest: &[u8]) -> (Outcome, usize) {
        let mut i = 0usize;
        let private = if i < rest.len() && matches!(rest[i], b'?' | b'>' | b'=' | b'<') {
            let p = rest[i];
            i += 1;
            Some(p)
        } else {
            None
        };
        let mut params: Vec<u32> = Vec::new();
        let mut current: Option<u32> = None;
        let mut poisoned = false;
        // DEL is padding inside CSI (both scanners agree):
        // rejecting at it printed the rest as text (proof25).
        while i < rest.len() && rest[i] == 0x7F {
            i += 1;
        }
        while i < rest.len() && ((0x30..=0x3F).contains(&rest[i]) || rest[i] == 0x7F) {
            if rest[i] == 0x7F {
                i += 1;
                continue;
            }
            match rest[i] {
                b'0'..=b'9' => {
                    let v = current.unwrap_or(0);
                    current = Some(
                        v.saturating_mul(10)
                            .saturating_add((rest[i] - b'0') as u32)
                            .min(MAX_PARAM),
                    );
                }
                b';' => {
                    params.push(current.unwrap_or(0));
                    current = None;
                }
                // ':' sub-parameters and private-marker bytes
                // inside the parameter run poison it: skipping
                // them fused digits ("1<2" became 12) and
                // flattened sub-parameters into parameters.
                _ => poisoned = true,
            }
            i += 1;
            if i > 512 {
                // proof21: consume the rest of the sequence
                // (params, intermediates, final) before
                // refusing; returning mid-sequence resynced
                // the remaining digits/final as printable text.
                while i < rest.len() && ((0x30..=0x3F).contains(&rest[i]) || rest[i] == 0x7F) {
                    i += 1;
                }
                while i < rest.len() && ((0x20..=0x2F).contains(&rest[i]) || rest[i] == 0x7F) {
                    i += 1;
                }
                if i < rest.len() && (0x40..=0x7E).contains(&rest[i]) {
                    i += 1;
                }
                self.ops_rejected = self.ops_rejected.saturating_add(1);
                return (Outcome::Rejected, i);
            }
        }
        if current.is_some() || !params.is_empty() {
            params.push(current.unwrap_or(0));
        }
        if poisoned || params.len() > MAX_PARAMS {
            // Consume intermediates + final to resynchronise,
            // then refuse whole.
            while i < rest.len() && ((0x20..=0x2F).contains(&rest[i]) || rest[i] == 0x7F) {
                i += 1;
            }
            if i < rest.len() && (0x40..=0x7E).contains(&rest[i]) {
                i += 1;
            }
            self.ops_rejected = self.ops_rejected.saturating_add(1);
            return (Outcome::Rejected, i);
        }
        let mut inter = Vec::new();
        while i < rest.len() && ((0x20..=0x2F).contains(&rest[i]) || rest[i] == 0x7F) {
            if rest[i] != 0x7F {
                inter.push(rest[i]);
            }
            i += 1;
            if inter.len() > 4 {
                // Consume the rest of the sequence before
                // refusing: returning mid-sequence printed
                // the remaining intermediates/final (proof25).
                while i < rest.len() && ((0x20..=0x2F).contains(&rest[i]) || rest[i] == 0x7F) {
                    i += 1;
                }
                if i < rest.len() && (0x40..=0x7E).contains(&rest[i]) {
                    i += 1;
                }
                self.ops_rejected = self.ops_rejected.saturating_add(1);
                return (Outcome::Rejected, i);
            }
        }
        if i >= rest.len() || !(0x40..=0x7E).contains(&rest[i]) {
            self.ops_rejected = self.ops_rejected.saturating_add(1);
            return (Outcome::Rejected, i);
        }
        let fin = rest[i];
        (self.apply_csi(private, &params, &inter, fin), i + 1)
    }

    pub fn saved_cursor(&self) -> Option<SavedCursor> {
        self.saved
    }
    pub fn tab_stop_count(&self) -> usize {
        self.tab_stops.iter().filter(|s| **s).count()
    }
}

/// Counts/geometry-only summary; safe for logs and agent audit.
pub fn summary(g: &VtGeometry) -> String {
    format!(
        "vt geometry: {}x{} cursor=({},{}) region={}..{} margins={}..{} origin={} margin_mode={} autowrap={} pending_wrap={} insert={} conformance={} c1_8bit={} applied={} ignored={} rejected={} scrolls={}",
        g.cols, g.rows, g.col, g.row, g.scroll_top, g.scroll_bottom,
        g.margin_left, g.margin_right, g.origin_mode, g.margin_mode,
        g.autowrap, g.pending_wrap, g.insert_mode, g.conformance.level(),
        g.c1_8bit, g.ops_applied, g.ops_ignored, g.ops_rejected, g.scrolls
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_mode_makes_cup_relative() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b[5;20r"); // region rows 5..20 (1-based)
        assert_eq!((g.scroll_top, g.scroll_bottom), (4, 19));
        g.feed(b"\x1b[?6h\x1b[1;1H");
        assert_eq!((g.col, g.row), (0, 4));
        g.feed(b"\x1b[999;999H");
        assert_eq!((g.col, g.row), (79, 19), "confined to region");
        g.feed(b"\x1b[?6l\x1b[1;1H");
        assert_eq!((g.col, g.row), (0, 0));
    }

    #[test]
    fn lr_margins_need_margin_mode_and_conformance() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b[10;40s"); // DECSLRM stored, not yet enforced
        assert_eq!((g.margin_left, g.margin_right), (9, 39));
        g.feed(b"\x1b[1;1H");
        assert_eq!(g.col, 0);
        g.feed(b"\x1b[?69h\x1b[1;1H");
        assert_eq!(g.col, 9);
        g.feed(b"\x1b[999C");
        assert_eq!(g.col, 39);
        // VT100 conformance drops LR margins entirely.
        g.feed(b"\x1b[61\"p");
        assert_eq!(g.conformance, Conformance::Vt100);
        assert!(!g.margin_mode);
        assert_eq!((g.margin_left, g.margin_right), (0, 79));
        g.feed(b"\x1b[?69h");
        assert!(!g.margin_mode, "DECSET 69 refused below VT420");
    }

    #[test]
    fn decscl_levels_and_c1_selector() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b[64;1\"p");
        assert_eq!(g.conformance, Conformance::Vt400);
        assert!(g.c1_8bit);
        assert_eq!(g.feed(b"\x1b[99\"p"), Outcome::Rejected);
        assert_eq!(g.conformance, Conformance::Vt400, "unchanged");
    }

    #[test]
    fn invalid_scroll_region_resets_full_and_homes() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b[10;5r"); // inverted
        assert_eq!((g.scroll_top, g.scroll_bottom), (0, 23));
        g.feed(b"\x1b[7;7r"); // single line
        assert_eq!((g.scroll_top, g.scroll_bottom), (0, 23));
        g.feed(b"\x1b[3;10r\x1b[20;20H");
        assert_eq!(g.row, 19, "CUP outside region allowed w/o origin");
    }

    #[test]
    fn index_scrolls_only_at_region_bottom() {
        let mut g = VtGeometry::new(10, 5);
        g.feed(b"\x1b[2;4r\x1b[4;1H");
        assert_eq!(g.feed(b"\n"), Outcome::ScrollUp(1));
        assert_eq!(g.row, 3);
        g.feed(b"\x1b[5;1H"); // below region
        assert_eq!(g.feed(b"\n"), Outcome::None);
        g.feed(b"\x1b[2;1H");
        assert_eq!(g.feed(b"\x1bM"), Outcome::ScrollDown(1));
    }

    #[test]
    fn soft_vs_hard_reset() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b[5;20r\x1b[?6h\x1b[4h\x1b[62\"p\x1b[3g");
        assert_eq!(g.tab_stop_count(), 0);
        g.feed(b"\x1b[!p"); // DECSTR
        assert!(!g.origin_mode && !g.insert_mode);
        assert_eq!((g.scroll_top, g.scroll_bottom), (0, 23));
        assert_eq!(g.conformance, Conformance::Vt200, "DECSTR keeps level");
        assert_eq!(g.tab_stop_count(), 0, "DECSTR keeps tab stops");
        g.feed(b"\x1bc"); // RIS
        assert_eq!(g.conformance, Conformance::Vt500);
        assert!(g.tab_stop_count() > 0);
    }

    #[test]
    fn save_restore_dec_vs_sco() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b[?6h\x1b[5;10H\x1b7"); // DEC save w/ origin
        g.feed(b"\x1b[?6l\x1b[1;1H\x1b8");
        assert!(g.origin_mode, "DECRC restores origin");
        g.feed(b"\x1b[?6l\x1b[3;3H\x1b[s"); // SCO save
        g.feed(b"\x1b[?6h\x1b[1;1H\x1b[u");
        assert!(g.origin_mode, "SCO restore leaves origin alone");
        assert_eq!((g.col, g.row), (2, 2));
        let mut fresh = VtGeometry::new(80, 24);
        fresh.feed(b"\x1b[5;5H\x1b8");
        assert_eq!((fresh.col, fresh.row), (0, 0), "restore w/o save homes");
    }

    #[test]
    fn pending_wrap_and_autowrap_off() {
        let mut g = VtGeometry::new(4, 3);
        g.feed(b"abcd");
        assert!(g.pending_wrap);
        assert_eq!((g.col, g.row), (3, 0));
        g.feed(b"e");
        assert_eq!((g.col, g.row), (1, 1));
        let mut g2 = VtGeometry::new(4, 3);
        g2.feed(b"\x1b[?7labcdef");
        assert_eq!((g2.col, g2.row), (3, 0), "no wrap when DECAWM off");
        assert!(!g2.pending_wrap);
    }

    #[test]
    fn tabs_and_clear() {
        let mut g = VtGeometry::new(40, 5);
        g.feed(b"\t");
        assert_eq!(g.col, 8);
        g.feed(b"\x1b[Z");
        assert_eq!(g.col, 0);
        g.feed(b"\x1b[3g\t");
        assert_eq!(g.col, 39, "no stops: tab to margin");
        g.feed(b"\r\x1b[5G\x1bH\r\t");
        assert_eq!(g.col, 4, "HTS set a stop");
    }

    #[test]
    fn resize_keeps_full_region_full_clamps_partial() {
        let mut g = VtGeometry::new(80, 24);
        g.resize(120, 40);
        assert_eq!((g.scroll_bottom, g.margin_right), (39, 119));
        g.feed(b"\x1b[5;20r");
        g.resize(40, 10);
        assert_eq!((g.scroll_top, g.scroll_bottom), (4, 9));
        g.resize(40, 4); // region collapses -> full
        assert_eq!((g.scroll_top, g.scroll_bottom), (0, 3));
    }

    #[test]
    fn hostile_input_never_panics_or_escapes_box() {
        let mut g = VtGeometry::new(0, usize::MAX);
        assert_eq!((g.cols, g.rows), (1, MAX_DIM));
        let junk: &[u8] = b"\x1b[999999999;999999999H\x1b[;;;;;;;;;;;;;;;r\x1b]8;;http://x\x07hi\x1bPz$rg\x1b\\\x1b\x1b[?6;69;7h\xff\xfe\x1b[";
        g.feed(junk);
        assert!(g.col < g.cols && g.row < g.rows);
        assert!(g.ops_rejected >= 1);
        let big = vec![b'A'; MAX_FEED_BYTES * 2];
        g.feed(&big);
        assert!(g.col < g.cols && g.row < g.rows);
        assert!(!summary(&g).contains("http"), "summary leaks no payload");
    }

    #[test]
    fn corrupted_public_fields_never_panic() {
        // Regression (Glint cross-review): pub fields bypass
        // constructor invariants — cols=0 underflowed h_bounds,
        // scroll_bottom=usize::MAX overflowed resize, inverted
        // margins reached clamp(lo, hi) with lo > hi in CUP.
        let mut g = VtGeometry::new(80, 24);
        g.cols = 0;
        assert_eq!(g.h_bounds(), (0, 0));
        g.rows = 0;
        assert_eq!(g.v_bounds(), (0, 0));
        g.origin_mode = true;
        g.scroll_top = usize::MAX;
        g.scroll_bottom = usize::MAX;
        let (t, b) = g.v_bounds();
        assert!(t <= b);
        g.resize(80, 24);
        assert_eq!((g.cols, g.rows), (80, 24));
        assert!(g.scroll_bottom < g.rows && g.margin_right < g.cols);
        assert!(g.col < g.cols && g.row < g.rows);

        // Inverted margins + margin/origin mode + CUP.
        let mut g = VtGeometry::new(80, 24);
        g.margin_left = 60;
        g.margin_right = 10;
        g.margin_mode = true;
        let (l, r) = g.h_bounds();
        assert!(l <= r, "bounds always ordered");
        g.feed(b"\x1b[?6h\x1b[5;5H");
        assert!(g.col < g.cols && g.row < g.rows);
        // Inverted scroll region + origin CUP.
        g.scroll_top = 20;
        g.scroll_bottom = 3;
        g.feed(b"\x1b[1;1H");
        assert!(g.col < g.cols && g.row < g.rows);

        // Everything maximal, then every entry point.
        let mut g = VtGeometry::new(80, 24);
        g.cols = usize::MAX;
        g.rows = usize::MAX;
        g.col = usize::MAX;
        g.row = usize::MAX;
        g.scroll_bottom = usize::MAX;
        g.margin_right = usize::MAX;
        g.feed(b"hello\t\n\x1b[999;999H\x1b[?6;69h\x1b[1;1H");
        assert!(g.cols <= MAX_DIM && g.rows <= MAX_DIM);
        assert!(g.col < g.cols && g.row < g.rows);
        g.print_advance(2);
        g.tab(true);
        g.tab(false);
        g.index();
        g.reverse_index();
        g.next_line();
        g.save_cursor(true);
        g.restore_cursor();
        g.soft_reset();
        g.hard_reset();
        g.resize(0, 0);
        assert_eq!((g.cols, g.rows), (1, 1));
        assert!(g.col < g.cols && g.row < g.rows);
        let _ = summary(&g);
    }

    #[test]
    fn string_sequences_do_not_move_cursor() {
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b]0;title\x07ab");
        assert_eq!((g.col, g.row), (2, 0));
        // ESC-not-ST inside a string aborts it (both shared
        // scanners agree, proof25): the CSI after it is a
        // real sequence, not title text.
        let mut g = VtGeometry::new(80, 24);
        g.feed(b"\x1b]0;title with \x1b[5;5H inside\x07ab");
        assert_eq!((g.col, g.row), (13, 4));
    }
}
