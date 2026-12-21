//! Leap-17: six more terminal subsystems the crate did not have.
//!
//! Leap-15/16 covered copy mode, hints, rect ops, HTML export,
//! Win32 input, OSC 66, tab stops, query replies, resize/scheme
//! reports and legacy keys. What remained is the older DEC ring
//! that real programs (and tmux/screen passthrough) still emit,
//! each at most *named* by `capabilities.rs`/`mode_report.rs`/
//! `leap16::query_caps` (which answers "no printer / no UDKs /
//! no locator") but never modelled:
//!
//! - [`soft_font`] — DECDLD downloadable character sets (DRCS):
//!   `DCS Pfn;Pcn;Pe;Pcmw;Pw;Pt;Pcmh;Pcss { Dscs … ST` parse,
//!   sixel-band glyph decode, bounded font store, render plan.
//! - [`user_keys`] — DECUDK user-defined keys
//!   (`DCS Pc;Pl | Ky/St;… ST`): hex definition decode, lock
//!   semantics, and an expansion policy that treats a stored
//!   escape sequence as the input-injection risk it is.
//! - [`locator`] — DEC locator reporting: DECELR enable /
//!   one-shot (`CSI Ps;Pu ' z`), DECEFR filter rectangle
//!   (`CSI … ' {`), DECRQLP request (`CSI ' |`) and the
//!   `CSI Pe;Pb;Pr;Pc;Pp & w` report encode/decode.
//! - [`media_copy`] — DECMC media copy / printer control
//!   (`CSI Ps i`, `CSI ? Ps i`), DECPEX/DECPFF print extent
//!   and form-feed modes, autoprint and printer-controller
//!   stream diversion, and a bounded page planner.
//! - [`line_attrs`] — DECDWL/DECDHL/DECSWL line attributes
//!   (`ESC # 3/4/5/6`) with double-height pairing invariants,
//!   visual↔cell column mapping, and DECSCA character
//!   protection (`CSI Ps " q`) selective-erase planning.
//! - [`vt52`] — VT52 compatibility mode (DECANM reset):
//!   `ESC Y` direct cursor addressing, graphics charset,
//!   identify reply, chunk-split-safe incremental feeding.
//!   `vt_geometry.rs` starts at VT100; nothing spoke VT52.
//!
//! Hostile-input discipline, as everywhere in this crate:
//! every input is capped before allocation (pre-allocation is
//! always `min(claimed, cap)`, never a claimed length), forged
//! public-field structs are re-validated at every entry point,
//! products (glyphs×cells, lines×cols, rows×cols) are capped
//! as products — not just per dimension — arithmetic is
//! checked or saturating, scans are linear, nothing panics on
//! arbitrary bytes, retained state is bounded, and every
//! `summary` is counts/shape only: glyph bitmaps, key strings,
//! printed text and typed characters never appear in one.

use crate::leap16::{param_or, parse_csi_params};

pub mod soft_font {
    //! DECDLD soft-font (DRCS) download: parse, store, plan.
    //!
    //! Wire form (the subset modelled here):
    //! `DCS Pfn ; Pcn ; Pe ; Pcmw ; Pw ; Pt ; Pcmh ; Pcss { Dscs glyphs ST`
    //! where `Dscs` is a two-byte charset name (intermediate
    //! `0x20..=0x2F` + final `0x30..=0x7E`, e.g. ` @`), and
    //! glyphs are `;`-separated, each glyph `/`-separated
    //! sixel bands: characters `?`..=`~` encode six vertical
    //! pixels per column, least-significant bit at the top.
    //! `Pe`: 0 erase all glyphs in the font first, 1 erase
    //! only redefined codes, 2 erase all fonts. `Pcss`: 0 =
    //! 80-column charset, 1 = 132-column. `Pt`: 0 text cell,
    //! 1 full cell. Parameters outside the documented ranges
    //! are refused, never clamped into a different font.

    /// Largest accepted DCS payload, in bytes.
    pub const MAX_DCS_BYTES: usize = 64 * 1024;
    /// Most glyphs in one font definition.
    pub const MAX_GLYPHS: usize = 96;
    /// Widest glyph cell, in pixels.
    pub const MAX_WIDTH: u32 = 32;
    /// Tallest glyph cell, in pixels.
    pub const MAX_HEIGHT: u32 = 64;
    /// Product cap: glyphs × width × height pixels per font.
    pub const MAX_FONT_PIXELS: usize = 96 * 32 * 64;
    /// Most fonts retained in the store.
    pub const MAX_FONTS: usize = 8;
    /// Product cap on retained pixels across the store.
    pub const MAX_STORE_PIXELS: usize = 4 * MAX_FONT_PIXELS;
    /// Largest render scale factor per axis.
    pub const MAX_SCALE: u32 = 16;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EraseMode {
        /// Erase every glyph of this font before defining.
        AllInFont,
        /// Erase only the codes being redefined.
        RedefinedOnly,
        /// Erase all downloaded fonts.
        AllFonts,
    }

    impl EraseMode {
        pub fn from_param(v: u32) -> Option<EraseMode> {
            match v {
                0 => Some(EraseMode::AllInFont),
                1 => Some(EraseMode::RedefinedOnly),
                2 => Some(EraseMode::AllFonts),
                _ => None,
            }
        }
        pub fn param(self) -> u32 {
            match self {
                EraseMode::AllInFont => 0,
                EraseMode::RedefinedOnly => 1,
                EraseMode::AllFonts => 2,
            }
        }
        pub fn name(self) -> &'static str {
            match self {
                EraseMode::AllInFont => "all-in-font",
                EraseMode::RedefinedOnly => "redefined-only",
                EraseMode::AllFonts => "all-fonts",
            }
        }
    }

    /// One decoded glyph: row-major pixel masks, bit 0 = left.
    /// Fields are public, so every consumer re-validates: a
    /// forged glyph with `rows.len() != height` or bits beyond
    /// `width` is refused, never indexed into.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Glyph {
        /// Character code this glyph replaces (from `Pcn`+index).
        pub code: u32,
        pub width: u32,
        pub height: u32,
        pub rows: Vec<u32>,
    }

    impl Glyph {
        pub fn validate(&self) -> bool {
            if self.width == 0 || self.width > MAX_WIDTH {
                return false;
            }
            if self.height == 0 || self.height > MAX_HEIGHT {
                return false;
            }
            if self.code > 0x10_FFFF || self.rows.len() != self.height as usize {
                return false;
            }
            let mask: u32 = if self.width == 32 {
                u32::MAX
            } else {
                (1u32 << self.width) - 1
            };
            self.rows.iter().all(|r| r & !mask == 0)
        }

        /// Set-pixel count; 0 for a forged glyph.
        pub fn ink_pixels(&self) -> usize {
            if !self.validate() {
                return 0;
            }
            self.rows.iter().map(|r| r.count_ones() as usize).sum()
        }

        pub fn pixel(&self, x: u32, y: u32) -> bool {
            if !self.validate() || x >= self.width || y >= self.height {
                return false;
            }
            self.rows[y as usize] >> x & 1 == 1
        }
    }

    /// A whole downloaded font. Public fields; re-validated by
    /// [`FontDef::validate`] at every entry point.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FontDef {
        pub font_number: u32,
        pub first_code: u32,
        pub erase: EraseMode,
        pub width: u32,
        pub height: u32,
        /// True = full-cell matrix, false = text cell.
        pub full_cell: bool,
        /// True = 132-column charset size, false = 80.
        pub wide_charset: bool,
        /// Two-byte charset name (`Dscs`).
        pub name: [u8; 2],
        pub glyphs: Vec<Glyph>,
    }

    impl FontDef {
        pub fn validate(&self) -> bool {
            if self.font_number > 15 || self.first_code > 0x10_FFFF {
                return false;
            }
            if self.width == 0 || self.width > MAX_WIDTH {
                return false;
            }
            if self.height == 0 || self.height > MAX_HEIGHT {
                return false;
            }
            if !(0x20..=0x2F).contains(&self.name[0]) || !(0x30..=0x7E).contains(&self.name[1]) {
                return false;
            }
            if self.glyphs.len() > MAX_GLYPHS {
                return false;
            }
            // Product cap, checked without overflow.
            let pixels = self
                .glyphs
                .len()
                .checked_mul(self.width as usize)
                .and_then(|n| n.checked_mul(self.height as usize));
            match pixels {
                Some(n) if n <= MAX_FONT_PIXELS => {}
                _ => return false,
            }
            // Codes must be the consecutive run from first_code,
            // each glyph matching the font matrix. Linear scan;
            // duplicates are impossible under consecutiveness.
            for (i, g) in self.glyphs.iter().enumerate() {
                let expect = match self.first_code.checked_add(i as u32) {
                    Some(c) => c,
                    None => return false,
                };
                if g.code != expect || g.width != self.width || g.height != self.height {
                    return false;
                }
                if !g.validate() {
                    return false;
                }
            }
            true
        }

        pub fn pixels(&self) -> usize {
            if !self.validate() {
                return 0;
            }
            self.glyphs.len() * self.width as usize * self.height as usize
        }

        pub fn glyph(&self, code: u32) -> Option<&Glyph> {
            if !self.validate() {
                return None;
            }
            let idx = code.checked_sub(self.first_code)? as usize;
            self.glyphs.get(idx).filter(|g| g.code == code)
        }
    }

    fn parse_params(body: &[u8]) -> Option<Vec<u32>> {
        // At most 8 short decimal parameters; checked digits.
        let mut out = Vec::with_capacity(8);
        for slot in body.split(|b| *b == b';') {
            if out.len() >= 8 || slot.is_empty() || slot.len() > 7 {
                return None;
            }
            let mut v: u32 = 0;
            for d in slot {
                if !d.is_ascii_digit() {
                    return None;
                }
                v = v.checked_mul(10)?.checked_add(u32::from(d - b'0'))?;
            }
            out.push(v);
        }
        Some(out)
    }

    /// Parse one DECDLD DCS string (`ESC P … ESC \` or with a
    /// `0x9C` ST). Strict: any deviation is `None`.
    pub fn parse(bytes: &[u8]) -> Option<FontDef> {
        if bytes.len() < 8 || bytes.len() > MAX_DCS_BYTES {
            return None;
        }
        if bytes[0] != 0x1b || bytes[1] != b'P' {
            return None;
        }
        let body_end = if bytes.ends_with(b"\x1b\\") {
            bytes.len() - 2
        } else if bytes[bytes.len() - 1] == 0x9C {
            bytes.len() - 1
        } else {
            return None;
        };
        let inner = &bytes[2..body_end];
        // Header ends at the '{' final byte of the DCS intro.
        let brace = inner.iter().position(|b| *b == b'{')?;
        let params = parse_params(&inner[..brace])?;
        if params.len() != 8 {
            return None;
        }
        let (pfn, pcn, pe, pcmw, _pw, pt, pcmh, pcss) = (
            params[0], params[1], params[2], params[3], params[4], params[5], params[6], params[7],
        );
        if pfn > 15 || pcn > 0x10_FFFF || pt > 1 || pcss > 1 {
            return None;
        }
        if pcmw == 0 || pcmw > MAX_WIDTH || pcmh == 0 || pcmh > MAX_HEIGHT {
            return None;
        }
        let erase = EraseMode::from_param(pe)?;
        let rest = &inner[brace + 1..];
        if rest.len() < 2 {
            return None;
        }
        let name = [rest[0], rest[1]];
        if !(0x20..=0x2F).contains(&name[0]) || !(0x30..=0x7E).contains(&name[1]) {
            return None;
        }
        let glyph_text = &rest[2..];
        let bands_per_glyph = (pcmh as usize).div_ceil(6);
        // Product cap before any allocation sized by the input:
        // the byte cap already bounds glyph count, but refuse a
        // definition whose pixel product exceeds the cap even
        // if its encoding is short (e.g. empty glyph slots).
        let slots = if glyph_text.is_empty() {
            0
        } else {
            glyph_text.iter().filter(|b| **b == b';').count() + 1
        };
        if slots > MAX_GLYPHS {
            return None;
        }
        slots
            .checked_mul(pcmw as usize)?
            .checked_mul(pcmh as usize)
            .filter(|n| *n <= MAX_FONT_PIXELS)?;
        let mut glyphs: Vec<Glyph> = Vec::with_capacity(slots.min(MAX_GLYPHS));
        if slots > 0 {
            for (i, slot) in glyph_text.split(|b| *b == b';').enumerate() {
                let code = pcn.checked_add(i as u32)?;
                let mut rows = vec![0u32; pcmh as usize];
                if !slot.is_empty() {
                    let bands: Vec<&[u8]> = slot.split(|b| *b == b'/').collect();
                    if bands.len() > bands_per_glyph {
                        return None;
                    }
                    for (band, cols) in bands.iter().enumerate() {
                        if cols.len() > pcmw as usize {
                            return None;
                        }
                        for (x, ch) in cols.iter().enumerate() {
                            if !(0x3F..=0x7E).contains(ch) {
                                return None;
                            }
                            let bits = u32::from(ch - 0x3F);
                            for bit in 0..6u32 {
                                let y = band * 6 + bit as usize;
                                if y >= pcmh as usize {
                                    // Bits below the matrix must
                                    // be zero, not silently cut.
                                    if bits >> bit & 1 == 1 {
                                        return None;
                                    }
                                } else if bits >> bit & 1 == 1 {
                                    rows[y] |= 1u32 << x;
                                }
                            }
                        }
                    }
                }
                glyphs.push(Glyph {
                    code,
                    width: pcmw,
                    height: pcmh,
                    rows,
                });
            }
        }
        let font = FontDef {
            font_number: pfn,
            first_code: pcn,
            erase,
            width: pcmw,
            height: pcmh,
            full_cell: pt == 1,
            wide_charset: pcss == 1,
            name,
            glyphs,
        };
        font.validate().then_some(font)
    }

    /// Canonical re-encode. A forged font is refused.
    pub fn encode(font: &FontDef) -> Option<Vec<u8>> {
        if !font.validate() {
            return None;
        }
        let mut out = format!(
            "\x1bP{};{};{};{};0;{};{};{}{{",
            font.font_number,
            font.first_code,
            font.erase.param(),
            font.width,
            u32::from(font.full_cell),
            font.height,
            u32::from(font.wide_charset),
        )
        .into_bytes();
        out.extend_from_slice(&font.name);
        let bands = (font.height as usize).div_ceil(6);
        for (i, g) in font.glyphs.iter().enumerate() {
            if i > 0 {
                out.push(b';');
            }
            for band in 0..bands {
                if band > 0 {
                    out.push(b'/');
                }
                for x in 0..font.width {
                    let mut bits = 0u8;
                    for bit in 0..6usize {
                        let y = band * 6 + bit;
                        if y < font.height as usize && g.rows[y] >> x & 1 == 1 {
                            bits |= 1 << bit;
                        }
                    }
                    out.push(0x3F + bits);
                }
            }
        }
        out.extend_from_slice(b"\x1b\\");
        (out.len() <= MAX_DCS_BYTES).then_some(out)
    }

    /// Bounded store of downloaded fonts, keyed by name.
    #[derive(Debug, Default)]
    pub struct SoftFontStore {
        fonts: Vec<FontDef>,
        pub defined: u64,
        pub refused: u64,
        pub erased_fonts: u64,
    }

    impl SoftFontStore {
        pub fn new() -> SoftFontStore {
            SoftFontStore::default()
        }

        pub fn font_count(&self) -> usize {
            self.fonts.len()
        }

        pub fn total_pixels(&self) -> usize {
            self.fonts.iter().map(|f| f.pixels()).sum()
        }

        pub fn get(&self, name: [u8; 2]) -> Option<&FontDef> {
            self.fonts.iter().find(|f| f.name == name)
        }

        pub fn lookup(&self, name: [u8; 2], code: u32) -> Option<&Glyph> {
            self.get(name)?.glyph(code)
        }

        /// Apply one definition honouring its erase mode.
        /// Returns false (counting a refusal) for a forged or
        /// over-cap font; the store is unchanged on refusal
        /// except that `AllFonts` erasure is part of a valid
        /// definition and is applied before the cap check on
        /// the new font alone, which `validate` already bounds.
        pub fn define(&mut self, font: FontDef) -> bool {
            if !font.validate() {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            match font.erase {
                EraseMode::AllFonts => {
                    self.erased_fonts = self.erased_fonts.saturating_add(self.fonts.len() as u64);
                    self.fonts.clear();
                }
                EraseMode::AllInFont | EraseMode::RedefinedOnly => {}
            }
            // Merge for RedefinedOnly: keep old glyphs whose
            // codes are not redefined, if the matrix matches.
            let existing = self.fonts.iter().position(|f| f.name == font.name);
            let merged = match (font.erase, existing) {
                (EraseMode::RedefinedOnly, Some(idx)) => {
                    let old = &self.fonts[idx];
                    if old.width == font.width && old.height == font.height {
                        let mut glyphs: Vec<Glyph> = Vec::new();
                        let lo = old.first_code.min(font.first_code);
                        let hi = (old.first_code + old.glyphs.len() as u32)
                            .max(font.first_code + font.glyphs.len() as u32);
                        if (hi - lo) as usize > MAX_GLYPHS {
                            self.refused = self.refused.saturating_add(1);
                            return false;
                        }
                        for code in lo..hi {
                            let g = font
                                .glyph(code)
                                .or_else(|| old.glyph(code))
                                .cloned()
                                .unwrap_or(Glyph {
                                    code,
                                    width: font.width,
                                    height: font.height,
                                    rows: vec![0; font.height as usize],
                                });
                            glyphs.push(g);
                        }
                        Some(FontDef {
                            first_code: lo,
                            glyphs,
                            ..font.clone()
                        })
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let font = merged.unwrap_or(font);
            if !font.validate() {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            let others: usize = self
                .fonts
                .iter()
                .filter(|f| f.name != font.name)
                .map(|f| f.pixels())
                .sum();
            if others.saturating_add(font.pixels()) > MAX_STORE_PIXELS {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            match self.fonts.iter().position(|f| f.name == font.name) {
                Some(idx) => self.fonts[idx] = font,
                None => {
                    if self.fonts.len() >= MAX_FONTS {
                        self.refused = self.refused.saturating_add(1);
                        return false;
                    }
                    self.fonts.push(font);
                }
            }
            self.defined = self.defined.saturating_add(1);
            true
        }

        pub fn clear(&mut self) {
            self.erased_fonts = self.erased_fonts.saturating_add(self.fonts.len() as u64);
            self.fonts.clear();
        }
    }

    /// Scaled render size for one glyph, product-capped.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RenderPlan {
        pub out_width: u32,
        pub out_height: u32,
        pub out_pixels: usize,
    }

    pub fn plan_render(glyph: &Glyph, scale_x: u32, scale_y: u32) -> Option<RenderPlan> {
        if !glyph.validate() || scale_x == 0 || scale_y == 0 {
            return None;
        }
        if scale_x > MAX_SCALE || scale_y > MAX_SCALE {
            return None;
        }
        let out_width = glyph.width.checked_mul(scale_x)?;
        let out_height = glyph.height.checked_mul(scale_y)?;
        let out_pixels = (out_width as usize).checked_mul(out_height as usize)?;
        if out_pixels > MAX_FONT_PIXELS {
            return None;
        }
        Some(RenderPlan {
            out_width,
            out_height,
            out_pixels,
        })
    }

    /// Counts/shape only — never bitmap content.
    pub fn summary(store: &SoftFontStore) -> String {
        let glyphs: usize = store.fonts.iter().map(|f| f.glyphs.len()).sum();
        format!(
            "soft fonts: {} font(s), {} glyph(s), {} pixel(s), defined={}, refused={}, erased={}",
            store.font_count(),
            glyphs,
            store.total_pixels(),
            store.defined,
            store.refused,
            store.erased_fonts
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample() -> Vec<u8> {
            // 4x6 glyphs from code 33: '?'=blank, '~'=full column.
            b"\x1bP1;33;1;4;0;0;6;0{ @????;~~~~\x1b\\".to_vec()
        }

        #[test]
        fn parse_decode_encode_round_trip() {
            let font = parse(&sample()).unwrap();
            assert_eq!(font.glyphs.len(), 2);
            assert_eq!(font.glyph(33).unwrap().ink_pixels(), 0);
            assert_eq!(font.glyph(34).unwrap().ink_pixels(), 24);
            assert!(font.glyph(34).unwrap().pixel(3, 5));
            assert_eq!(parse(&encode(&font).unwrap()).unwrap(), font);
        }

        #[test]
        fn multi_band_and_below_matrix_bits() {
            // Height 8: two bands; second band bit 2+ is below
            // the matrix and must be refused if set.
            let ok = b"\x1bP0;65;0;2;0;1;8;1{ @~~/BB\x1b\\";
            let font = parse(ok).unwrap();
            assert_eq!(font.glyph(65).unwrap().ink_pixels(), 16);
            let bad = b"\x1bP0;65;0;2;0;1;8;1{ @~~/~~~\x1b\\";
            assert!(parse(bad).is_none(), "column beyond width");
            let below = b"\x1bP0;65;0;1;0;1;8;1{ @~/\x7e\x1b\\";
            assert!(parse(below).is_none(), "ink below matrix");
        }

        #[test]
        fn hostile_headers_refused() {
            assert!(parse(b"\x1bP99;33;1;4;0;0;6;0{ @????\x1b\\").is_none());
            assert!(parse(b"\x1bP1;33;9;4;0;0;6;0{ @????\x1b\\").is_none());
            assert!(parse(b"\x1bP1;33;1;0;0;0;6;0{ @????\x1b\\").is_none());
            assert!(parse(b"\x1bP1;33;1;4;0;0;65;0{ @????\x1b\\").is_none());
            assert!(parse(b"\x1bP1;33;1;4;0;0;6{ @????\x1b\\").is_none());
            // A short column run is legal (rest blank).
            assert!(parse(b"\x1bP1;33;1;4;0;0;6;0{ @?\x1b\\").is_some());
            // Oversized payload refused before scanning glyphs.
            let mut huge = b"\x1bP1;33;1;4;0;0;6;0{ @".to_vec();
            huge.resize(MAX_DCS_BYTES + 1, b'?');
            assert!(parse(&huge).is_none());
            // Many empty slots: product/count cap, not allocation.
            let mut slots = b"\x1bP1;33;1;32;0;0;64;0{ @".to_vec();
            slots.extend(std::iter::repeat(b';').take(500));
            slots.extend_from_slice(b"\x1b\\");
            assert!(parse(&slots).is_none());
        }

        #[test]
        fn forged_font_and_glyph_refused_everywhere() {
            let mut font = parse(&sample()).unwrap();
            font.glyphs[0].rows = vec![u32::MAX]; // wrong len + bits
            assert!(!font.validate());
            assert!(encode(&font).is_none());
            assert_eq!(font.pixels(), 0);
            let mut store = SoftFontStore::new();
            assert!(!store.define(font));
            assert_eq!(store.refused, 1);
            let forged = Glyph {
                code: 65,
                width: 32,
                height: 64,
                rows: vec![0; 3],
            };
            assert_eq!(forged.ink_pixels(), 0);
            assert!(!forged.pixel(0, 0));
            assert!(plan_render(&forged, 1, 1).is_none());
        }

        #[test]
        fn store_erase_modes_and_merge() {
            let mut store = SoftFontStore::new();
            assert!(store.define(parse(&sample()).unwrap()));
            // Redefine code 34 only; 33 survives the merge.
            let patch = parse(b"\x1bP1;34;1;4;0;0;6;0{ @????\x1b\\").unwrap();
            assert!(store.define(patch));
            let font = store.get([b' ', b'@']).unwrap();
            assert_eq!(font.glyphs.len(), 2);
            assert_eq!(font.glyph(34).unwrap().ink_pixels(), 0);
            // AllFonts erases everything else.
            let other = parse(b"\x1bP2;65;2;4;0;0;6;0{ A????\x1b\\").unwrap();
            assert!(store.define(other));
            assert_eq!(store.font_count(), 1);
            assert!(store.get([b' ', b'@']).is_none());
            assert!(summary(&store).contains("soft fonts: 1"));
        }

        #[test]
        fn store_font_cap() {
            let mut store = SoftFontStore::new();
            for i in 0..MAX_FONTS {
                let wire = format!(
                    "\x1bP{i};65;1;1;0;0;1;0{{ {}?\x1b\\",
                    (b'A' + i as u8) as char
                );
                assert!(store.define(parse(wire.as_bytes()).unwrap()));
            }
            let extra = parse(b"\x1bP0;65;1;1;0;0;1;0{ Z?\x1b\\").unwrap();
            assert!(!store.define(extra));
        }

        #[test]
        fn render_plan_product_cap() {
            let font = parse(&sample()).unwrap();
            let g = font.glyph(34).unwrap();
            assert_eq!(plan_render(g, 2, 3).unwrap().out_pixels, 8 * 18);
            assert!(plan_render(g, 0, 1).is_none());
            assert!(plan_render(g, MAX_SCALE + 1, 1).is_none());
        }
    }
}

pub mod user_keys {
    //! DECUDK user-defined keys: definition, lock, expansion.
    //!
    //! Wire form: `DCS Pc ; Pl | Ky1 / St1 ; Ky2 / St2 … ST`
    //! where `Pc` 0 clears all existing definitions before
    //! defining, 1 defines only; `Pl` 0 locks the keys against
    //! further redefinition, 1 leaves them unlocked; `Ky` is a
    //! DEC key number (11–34, the F-key range with its historic
    //! gaps) and `St` is the key's byte string in hex.
    //!
    //! A user-defined key is stored input: pressing it injects
    //! bytes exactly as if typed. A definition containing ESC
    //! or other C0 controls can drive the *shell* (or, via a
    //! nested terminal, escape it), so expansion is policy-
    //! gated: plain text expands freely, control-bearing
    //! strings need explicit opt-in, and definitions are
    //! size-capped per key and in total.

    /// Largest accepted DCS payload, in bytes.
    pub const MAX_DCS_BYTES: usize = 16 * 1024;
    /// Most bytes one key definition may expand to.
    pub const MAX_KEY_BYTES: usize = 64;
    /// Most keys defined at once (the DEC F-key range size).
    pub const MAX_KEYS: usize = 20;
    /// Product cap on total retained expansion bytes.
    pub const MAX_TOTAL_BYTES: usize = MAX_KEYS * MAX_KEY_BYTES;

    /// DEC key numbers that exist: F1–F20 with historic gaps
    /// (no 16, 22, 27, 30).
    pub const KEY_NUMBERS: [u32; 20] = [
        11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 23, 24, 25, 26, 28, 29, 31, 32, 33, 34,
    ];

    pub fn is_key_number(ky: u32) -> bool {
        KEY_NUMBERS.contains(&ky)
    }

    /// `F1`..=`F20` for a DEC key number.
    pub fn key_name(ky: u32) -> Option<&'static str> {
        Some(match ky {
            11 => "F1",
            12 => "F2",
            13 => "F3",
            14 => "F4",
            15 => "F5",
            17 => "F6",
            18 => "F7",
            19 => "F8",
            20 => "F9",
            21 => "F10",
            23 => "F11",
            24 => "F12",
            25 => "F13",
            26 => "F14",
            28 => "F15",
            29 => "F16",
            31 => "F17",
            32 => "F18",
            33 => "F19",
            34 => "F20",
            _ => return None,
        })
    }

    /// One key definition. Public fields; re-validated at
    /// every entry point (a forged 1 MiB expansion or a
    /// non-existent key number is refused, never stored).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Definition {
        pub key: u32,
        pub bytes: Vec<u8>,
    }

    impl Definition {
        pub fn validate(&self) -> bool {
            is_key_number(self.key) && !self.bytes.is_empty() && self.bytes.len() <= MAX_KEY_BYTES
        }

        /// True if the expansion carries ESC/C0/DEL or C1 bytes
        /// (0x80..=0x9F: single-byte CSI/OSC introducers) — the
        /// input-injection shape.
        pub fn has_controls(&self) -> bool {
            self.bytes
                .iter()
                .any(|b| *b < 0x20 || *b == 0x7F || (0x80..=0x9F).contains(b))
        }
    }

    /// A parsed DECUDK string.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UdkRequest {
        /// `Pc == 0`: clear all definitions first.
        pub clear_first: bool,
        /// `Pl == 0`: lock after defining.
        pub lock: bool,
        pub definitions: Vec<Definition>,
    }

    impl UdkRequest {
        pub fn validate(&self) -> bool {
            if self.definitions.len() > MAX_KEYS {
                return false;
            }
            let total: usize = self.definitions.iter().map(|d| d.bytes.len()).sum();
            if total > MAX_TOTAL_BYTES {
                return false;
            }
            // No duplicate key in one request (linear: ≤20).
            for (i, d) in self.definitions.iter().enumerate() {
                if !d.validate() {
                    return false;
                }
                if self.definitions[..i].iter().any(|o| o.key == d.key) {
                    return false;
                }
            }
            true
        }
    }

    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn parse_small(body: &[u8]) -> Option<u32> {
        if body.is_empty() || body.len() > 3 {
            return None;
        }
        let mut v: u32 = 0;
        for d in body {
            if !d.is_ascii_digit() {
                return None;
            }
            v = v.checked_mul(10)?.checked_add(u32::from(d - b'0'))?;
        }
        Some(v)
    }

    /// Parse one DECUDK DCS string. Strict: unknown key
    /// numbers, odd/oversized hex, duplicates and bad framing
    /// are all `None`.
    pub fn parse(bytes: &[u8]) -> Option<UdkRequest> {
        if bytes.len() < 8 || bytes.len() > MAX_DCS_BYTES {
            return None;
        }
        if bytes[0] != 0x1b || bytes[1] != b'P' {
            return None;
        }
        let body_end = if bytes.ends_with(b"\x1b\\") {
            bytes.len() - 2
        } else if bytes[bytes.len() - 1] == 0x9C {
            bytes.len() - 1
        } else {
            return None;
        };
        let inner = &bytes[2..body_end];
        let bar = inner.iter().position(|b| *b == b'|')?;
        let mut head = inner[..bar].split(|b| *b == b';');
        let pc = parse_small(head.next()?)?;
        let pl = parse_small(head.next()?)?;
        if head.next().is_some() || pc > 1 || pl > 1 {
            return None;
        }
        let rest = &inner[bar + 1..];
        let mut definitions: Vec<Definition> = Vec::new();
        if !rest.is_empty() {
            for slot in rest.split(|b| *b == b';') {
                if definitions.len() >= MAX_KEYS {
                    return None;
                }
                let slash = slot.iter().position(|b| *b == b'/')?;
                let key = parse_small(&slot[..slash])?;
                if !is_key_number(key) {
                    return None;
                }
                let hex = &slot[slash + 1..];
                if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > MAX_KEY_BYTES * 2 {
                    return None;
                }
                // Allocation sized by the already-capped hex.
                let mut decoded = Vec::with_capacity((hex.len() / 2).min(MAX_KEY_BYTES));
                let mut i = 0;
                while i < hex.len() {
                    decoded.push((hex_val(hex[i])? << 4) | hex_val(hex[i + 1])?);
                    i += 2;
                }
                definitions.push(Definition {
                    key,
                    bytes: decoded,
                });
            }
        }
        let req = UdkRequest {
            clear_first: pc == 0,
            lock: pl == 0,
            definitions,
        };
        req.validate().then_some(req)
    }

    /// Canonical re-encode (uppercase hex). Forged requests
    /// are refused.
    pub fn encode(req: &UdkRequest) -> Option<Vec<u8>> {
        if !req.validate() {
            return None;
        }
        let mut out = format!(
            "\x1bP{};{}|",
            u32::from(!req.clear_first),
            u32::from(!req.lock)
        )
        .into_bytes();
        for (i, d) in req.definitions.iter().enumerate() {
            if i > 0 {
                out.push(b';');
            }
            out.extend_from_slice(format!("{}/", d.key).as_bytes());
            for b in &d.bytes {
                out.extend_from_slice(format!("{b:02X}").as_bytes());
            }
        }
        out.extend_from_slice(b"\x1b\\");
        (out.len() <= MAX_DCS_BYTES).then_some(out)
    }

    /// How much trust an expansion gets.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ExpandPolicy {
        /// Only printable/UTF-8 text expands; control-bearing
        /// definitions are refused.
        TextOnly,
        /// Control-bearing definitions expand too (the user
        /// explicitly opted in to stored-input macros).
        AllowControls,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ExpandOutcome {
        Bytes(Vec<u8>),
        /// Key has no definition.
        Undefined,
        /// Definition carries controls the policy refuses.
        RefusedControls,
    }

    /// The live UDK table with its lock.
    #[derive(Debug, Default)]
    pub struct UserKeys {
        defs: Vec<Definition>,
        locked: bool,
        pub applied: u64,
        pub refused_locked: u64,
        pub refused_invalid: u64,
        pub expansions: u64,
        pub refused_expansions: u64,
    }

    impl UserKeys {
        pub fn new() -> UserKeys {
            UserKeys::default()
        }

        pub fn is_locked(&self) -> bool {
            self.locked
        }

        pub fn len(&self) -> usize {
            self.defs.len()
        }

        pub fn is_empty(&self) -> bool {
            self.defs.is_empty()
        }

        pub fn get(&self, key: u32) -> Option<&Definition> {
            self.defs.iter().find(|d| d.key == key)
        }

        pub fn total_bytes(&self) -> usize {
            self.defs.iter().map(|d| d.bytes.len()).sum()
        }

        /// Host-side unlock (user action in settings, never
        /// something the byte stream can do once locked —
        /// that asymmetry is the point of the lock).
        pub fn unlock(&mut self) {
            self.locked = false;
        }

        /// Apply a DECUDK request. While locked, stream-side
        /// redefinition is refused whole (counted), including
        /// a request that would clear first.
        pub fn apply(&mut self, req: &UdkRequest) -> bool {
            if !req.validate() {
                self.refused_invalid = self.refused_invalid.saturating_add(1);
                return false;
            }
            if self.locked {
                self.refused_locked = self.refused_locked.saturating_add(1);
                return false;
            }
            if req.clear_first {
                self.defs.clear();
            }
            for d in &req.definitions {
                match self.defs.iter_mut().find(|o| o.key == d.key) {
                    Some(slot) => *slot = d.clone(),
                    None => self.defs.push(d.clone()),
                }
            }
            // Keep a stable key order for summaries/encode.
            self.defs.sort_by_key(|d| d.key);
            if req.lock {
                self.locked = true;
            }
            self.applied = self.applied.saturating_add(1);
            true
        }

        pub fn expand(&mut self, key: u32, policy: ExpandPolicy) -> ExpandOutcome {
            let Some(def) = self.get(key).cloned() else {
                return ExpandOutcome::Undefined;
            };
            if !def.validate() {
                // Unreachable through apply(); defence in depth.
                self.refused_expansions = self.refused_expansions.saturating_add(1);
                return ExpandOutcome::RefusedControls;
            }
            if def.has_controls() && policy == ExpandPolicy::TextOnly {
                self.refused_expansions = self.refused_expansions.saturating_add(1);
                return ExpandOutcome::RefusedControls;
            }
            self.expansions = self.expansions.saturating_add(1);
            ExpandOutcome::Bytes(def.bytes.clone())
        }
    }

    /// Counts/shape only — never the stored strings.
    pub fn summary(keys: &UserKeys) -> String {
        let control_bearing = keys.defs.iter().filter(|d| d.has_controls()).count();
        format!(
            "user keys: {} defined ({} control-bearing), {} byte(s), locked={}, applied={}, refused_locked={}, expansions={}, refused_expansions={}",
            keys.len(),
            control_bearing,
            keys.total_bytes(),
            keys.locked,
            keys.applied,
            keys.refused_locked,
            keys.expansions,
            keys.refused_expansions
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_encode_round_trip() {
            // F6 (17) = "ls\r", F7 (18) = ESC [ A.
            let wire = b"\x1bP0;1|17/6C730D;18/1B5B41\x1b\\";
            let req = parse(wire).unwrap();
            assert!(req.clear_first && !req.lock);
            assert_eq!(req.definitions[0].bytes, b"ls\r");
            assert!(req.definitions[1].has_controls());
            assert_eq!(parse(&encode(&req).unwrap()).unwrap(), req);
            assert_eq!(key_name(17), Some("F6"));
            assert_eq!(key_name(34), Some("F20"));
            assert_eq!(key_name(16), None);
        }

        #[test]
        fn hostile_definitions_refused() {
            assert!(parse(b"\x1bP0;1|16/41\x1b\\").is_none(), "gap key");
            assert!(parse(b"\x1bP0;1|17/4\x1b\\").is_none(), "odd hex");
            assert!(parse(b"\x1bP0;1|17/ZZ\x1b\\").is_none(), "bad hex");
            assert!(parse(b"\x1bP0;1|17/\x1b\\").is_none(), "empty");
            assert!(parse(b"\x1bP2;1|17/41\x1b\\").is_none(), "Pc range");
            assert!(parse(b"\x1bP0;1|17/41;17/42\x1b\\").is_none(), "dup");
            let mut big = b"\x1bP0;1|17/".to_vec();
            big.extend(std::iter::repeat(b'4').take((MAX_KEY_BYTES + 1) * 2));
            big.extend_from_slice(b"\x1b\\");
            assert!(parse(&big).is_none(), "per-key cap");
            let mut huge = b"\x1bP0;1|17/".to_vec();
            huge.resize(MAX_DCS_BYTES + 1, b'4');
            assert!(parse(&huge).is_none(), "payload cap");
        }

        #[test]
        fn lock_blocks_stream_redefinition() {
            let mut keys = UserKeys::new();
            assert!(keys.apply(&parse(b"\x1bP0;0|17/6C73\x1b\\").unwrap()));
            assert!(keys.is_locked());
            assert!(!keys.apply(&parse(b"\x1bP0;1|17/726D\x1b\\").unwrap()));
            assert_eq!(keys.refused_locked, 1);
            assert_eq!(keys.get(17).unwrap().bytes, b"ls");
            keys.unlock();
            assert!(keys.apply(&parse(b"\x1bP1;1|17/726D\x1b\\").unwrap()));
            assert_eq!(keys.get(17).unwrap().bytes, b"rm");
        }

        #[test]
        fn expansion_policy_gates_controls() {
            let mut keys = UserKeys::new();
            assert!(keys.apply(&parse(b"\x1bP0;1|17/6C73;18/1B5B41\x1b\\").unwrap()));
            assert_eq!(
                keys.expand(17, ExpandPolicy::TextOnly),
                ExpandOutcome::Bytes(b"ls".to_vec())
            );
            assert_eq!(
                keys.expand(18, ExpandPolicy::TextOnly),
                ExpandOutcome::RefusedControls
            );
            assert_eq!(
                keys.expand(18, ExpandPolicy::AllowControls),
                ExpandOutcome::Bytes(b"\x1b[A".to_vec())
            );
            assert_eq!(
                keys.expand(19, ExpandPolicy::AllowControls),
                ExpandOutcome::Undefined
            );
            assert!(summary(&keys).contains("user keys: 2"));
        }

        #[test]
        fn forged_request_refused() {
            let forged = UdkRequest {
                clear_first: true,
                lock: false,
                definitions: vec![Definition {
                    key: 17,
                    bytes: vec![b'A'; MAX_KEY_BYTES + 1],
                }],
            };
            assert!(!forged.validate());
            assert!(encode(&forged).is_none());
            let mut keys = UserKeys::new();
            assert!(!keys.apply(&forged));
            assert_eq!(keys.refused_invalid, 1);
            assert!(keys.is_empty());
        }

        #[test]
        fn clear_first_and_replace() {
            let mut keys = UserKeys::new();
            assert!(keys.apply(&parse(b"\x1bP0;1|17/41;18/42\x1b\\").unwrap()));
            assert!(keys.apply(&parse(b"\x1bP1;1|17/43\x1b\\").unwrap()));
            assert_eq!(keys.len(), 2);
            assert_eq!(keys.get(17).unwrap().bytes, b"C");
            assert!(keys.apply(&parse(b"\x1bP0;1|19/44\x1b\\").unwrap()));
            assert_eq!(keys.len(), 1);
            assert!(keys.get(17).is_none());
        }
    }
}

pub mod locator {
    //! DEC locator (mouse-as-locator) reporting.
    //!
    //! The pre-xterm mouse: a program enables the locator with
    //! DECELR (`CSI Ps ; Pu ' z`: Ps 0/2 disable, 1 enable,
    //! 2 one-shot in some references — here 0 disable,
    //! 1 enable, 2 one-shot; Pu 0/2 character cells,
    //! 1 pixels), confines reports with a DECEFR filter
    //! rectangle (`CSI Pt ; Pl ; Pb ; Pr ' {`), polls with
    //! DECRQLP (`CSI ' |`), and receives reports as
    //! `CSI Pe ; Pb ; Pr ; Pc ; Pp & w`. `input.rs` models
    //! xterm mouse modes; the DEC locator dialect — still
    //! emitted by VT525-era software and tmux passthrough —
    //! had no model, and `leap16::query_caps` could only
    //! answer "no locator" to its DSR.
    //!
    //! Filter-rectangle semantics are the subtle part: while
    //! the pointer is inside the rectangle, motion reports are
    //! suppressed; the report that matters is event 10,
    //! "locator outside filter rectangle", fired once on exit.

    use super::{param_or, parse_csi_params};

    /// Largest coordinate (row/col/page) accepted.
    pub const MAX_COORD: u32 = 100_000;
    /// Product cap on a filter rectangle's area.
    pub const MAX_RECT_AREA: u64 = 100_000_000;
    /// Most bytes one feed scans.
    pub const MAX_FEED_BYTES: usize = 256 * 1024;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Units {
        Cells,
        Pixels,
    }

    impl Units {
        pub fn name(self) -> &'static str {
            match self {
                Units::Cells => "cells",
                Units::Pixels => "pixels",
            }
        }
    }

    /// Button-state bits in a report's `Pb` parameter.
    pub mod buttons {
        pub const RIGHT: u32 = 1;
        pub const MIDDLE: u32 = 2;
        pub const LEFT: u32 = 4;
        pub const M4: u32 = 8;
        pub const KNOWN_MASK: u32 = 0x0F;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Event {
        Unavailable,
        Requested,
        LeftDown,
        LeftUp,
        MiddleDown,
        MiddleUp,
        RightDown,
        RightUp,
        M4Down,
        M4Up,
        OutsideFilter,
    }

    impl Event {
        pub fn code(self) -> u32 {
            match self {
                Event::Unavailable => 0,
                Event::Requested => 1,
                Event::LeftDown => 2,
                Event::LeftUp => 3,
                Event::MiddleDown => 4,
                Event::MiddleUp => 5,
                Event::RightDown => 6,
                Event::RightUp => 7,
                Event::M4Down => 8,
                Event::M4Up => 9,
                Event::OutsideFilter => 10,
            }
        }
        pub fn from_code(v: u32) -> Option<Event> {
            Some(match v {
                0 => Event::Unavailable,
                1 => Event::Requested,
                2 => Event::LeftDown,
                3 => Event::LeftUp,
                4 => Event::MiddleDown,
                5 => Event::MiddleUp,
                6 => Event::RightDown,
                7 => Event::RightUp,
                8 => Event::M4Down,
                9 => Event::M4Up,
                10 => Event::OutsideFilter,
                _ => return None,
            })
        }
        pub fn is_button(self) -> bool {
            matches!(
                self,
                Event::LeftDown
                    | Event::LeftUp
                    | Event::MiddleDown
                    | Event::MiddleUp
                    | Event::RightDown
                    | Event::RightUp
                    | Event::M4Down
                    | Event::M4Up
            )
        }
    }

    /// One locator report. Public fields; re-validated before
    /// encoding (a forged coordinate is refused, not emitted
    /// into a program's input stream).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Report {
        pub event: Event,
        pub buttons: u32,
        pub row: u32,
        pub col: u32,
        pub page: u32,
    }

    impl Report {
        pub fn validate(&self) -> bool {
            self.buttons & !buttons::KNOWN_MASK == 0
                && self.row <= MAX_COORD
                && self.col <= MAX_COORD
                && self.page <= MAX_COORD
        }
    }

    pub fn encode_report(report: &Report) -> Option<Vec<u8>> {
        if !report.validate() {
            return None;
        }
        Some(
            format!(
                "\x1b[{};{};{};{};{}&w",
                report.event.code(),
                report.buttons,
                report.row,
                report.col,
                report.page
            )
            .into_bytes(),
        )
    }

    /// Decode `CSI Pe ; Pb ; Pr ; Pc ; Pp & w`.
    pub fn decode_report(bytes: &[u8]) -> Option<Report> {
        // '&' is an intermediate byte, so the shared CSI
        // parser (params + final) cannot take it directly:
        // strip it after checking the framing ourselves.
        if bytes.len() < 5 || !bytes.ends_with(b"&w") {
            return None;
        }
        let mut stripped = bytes[..bytes.len() - 2].to_vec();
        stripped.push(b'w');
        let params = parse_csi_params(&stripped, None, b'w', 5, MAX_COORD)?;
        if params.len() != 5 {
            return None;
        }
        let report = Report {
            event: Event::from_code(param_or(&params, 0, u32::MAX))?,
            buttons: param_or(&params, 1, u32::MAX),
            row: param_or(&params, 2, u32::MAX),
            col: param_or(&params, 3, u32::MAX),
            page: param_or(&params, 4, u32::MAX),
        };
        // Empty slots decode to MAX_COORD+ sentinel via
        // param_or above only when > MAX_COORD; empty slot
        // gives u32::MAX which validate() refuses. But
        // parse_csi_params caps values at MAX_COORD, so an
        // explicit huge value is already refused.
        report.validate().then_some(report)
    }

    /// DECEFR filter rectangle, 1-based inclusive. Public
    /// fields; validated (ordered, capped area as a product)
    /// before it can suppress anything.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FilterRect {
        pub top: u32,
        pub left: u32,
        pub bottom: u32,
        pub right: u32,
    }

    impl FilterRect {
        pub fn validate(&self) -> bool {
            if self.top == 0 || self.left == 0 {
                return false;
            }
            if self.bottom < self.top || self.right < self.left {
                return false;
            }
            if self.bottom > MAX_COORD || self.right > MAX_COORD {
                return false;
            }
            let h = u64::from(self.bottom - self.top + 1);
            let w = u64::from(self.right - self.left + 1);
            h.checked_mul(w).is_some_and(|a| a <= MAX_RECT_AREA)
        }

        pub fn contains(&self, row: u32, col: u32) -> bool {
            self.validate()
                && row >= self.top
                && row <= self.bottom
                && col >= self.left
                && col <= self.right
        }
    }

    /// Commands a program sends the locator.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Command {
        Disable,
        Enable {
            units: Units,
            one_shot: bool,
        },
        SetFilter(FilterRect),
        /// DECRQLP: report current position now.
        RequestPosition,
    }

    /// Parse one locator command sequence, if it is one.
    pub fn parse_command(bytes: &[u8]) -> Option<Command> {
        if bytes.len() < 4 || bytes.len() > 64 {
            return None;
        }
        // CSI … ' z / ' { / ' |  — apostrophe intermediate.
        if bytes[0] != 0x1b || bytes[1] != b'[' {
            return None;
        }
        let final_byte = *bytes.last()?;
        if !matches!(final_byte, b'z' | b'{' | b'|') {
            return None;
        }
        if bytes[bytes.len() - 2] != b'\'' {
            return None;
        }
        let mut stripped = bytes[..bytes.len() - 2].to_vec();
        stripped.push(final_byte);
        let params = parse_csi_params(&stripped, None, final_byte, 4, MAX_COORD)?;
        match final_byte {
            b'z' => {
                let ps = param_or(&params, 0, 0);
                let pu = param_or(&params, 1, 0);
                let units = match pu {
                    0 | 2 => Units::Cells,
                    1 => Units::Pixels,
                    _ => return None,
                };
                match ps {
                    0 => Some(Command::Disable),
                    1 => Some(Command::Enable {
                        units,
                        one_shot: false,
                    }),
                    2 => Some(Command::Enable {
                        units,
                        one_shot: true,
                    }),
                    _ => None,
                }
            }
            b'{' => {
                if params.len() != 4 {
                    return None;
                }
                let rect = FilterRect {
                    top: param_or(&params, 0, 0),
                    left: param_or(&params, 1, 0),
                    bottom: param_or(&params, 2, 0),
                    right: param_or(&params, 3, 0),
                };
                rect.validate().then_some(Command::SetFilter(rect))
            }
            b'|' => {
                if params.is_empty() || params == [None] {
                    Some(Command::RequestPosition)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Live locator state.
    #[derive(Debug, Default)]
    pub struct Locator {
        enabled: bool,
        one_shot: bool,
        units: Option<Units>,
        filter: Option<FilterRect>,
        inside_filter: bool,
        buttons: u32,
        row: u32,
        col: u32,
        pub commands: u64,
        pub reports: u64,
        pub suppressed: u64,
        pub rejected: u64,
    }

    impl Locator {
        pub fn new() -> Locator {
            Locator::default()
        }

        pub fn is_enabled(&self) -> bool {
            self.enabled
        }

        pub fn units(&self) -> Option<Units> {
            self.units
        }

        pub fn apply(&mut self, cmd: Command) -> Option<Report> {
            self.commands = self.commands.saturating_add(1);
            match cmd {
                Command::Disable => {
                    self.enabled = false;
                    self.one_shot = false;
                    self.filter = None;
                    self.inside_filter = false;
                    None
                }
                Command::Enable { units, one_shot } => {
                    self.enabled = true;
                    self.one_shot = one_shot;
                    self.units = Some(units);
                    None
                }
                Command::SetFilter(rect) => {
                    if !rect.validate() {
                        self.rejected = self.rejected.saturating_add(1);
                        return None;
                    }
                    self.inside_filter = rect.contains(self.row, self.col);
                    self.filter = Some(rect);
                    None
                }
                Command::RequestPosition => {
                    if !self.enabled {
                        return Some(Report {
                            event: Event::Unavailable,
                            buttons: 0,
                            row: 0,
                            col: 0,
                            page: 0,
                        });
                    }
                    self.reports = self.reports.saturating_add(1);
                    Some(Report {
                        event: Event::Requested,
                        buttons: self.buttons,
                        row: self.row,
                        col: self.col,
                        page: 0,
                    })
                }
            }
        }

        /// Feed raw bytes, applying any locator commands found.
        /// Linear scan; returns reports to send back (position
        /// requests). Non-locator bytes are skipped, not kept.
        pub fn feed(&mut self, bytes: &[u8]) -> Vec<Report> {
            let mut out = Vec::new();
            let scan = &bytes[..bytes.len().min(MAX_FEED_BYTES)];
            let mut i = 0;
            while i + 3 < scan.len() {
                if scan[i] == 0x1b && scan[i + 1] == b'[' {
                    // Find the sequence end within a small cap.
                    let limit = (i + 40).min(scan.len());
                    let mut j = i + 2;
                    while j < limit && (0x30..=0x3F).contains(&scan[j]) {
                        j += 1;
                    }
                    let mut k = j;
                    while k < limit && (0x20..=0x2F).contains(&scan[k]) {
                        k += 1;
                    }
                    if k < limit && (0x40..=0x7E).contains(&scan[k]) {
                        if let Some(cmd) = parse_command(&scan[i..=k]) {
                            if let Some(report) = self.apply(cmd) {
                                out.push(report);
                            }
                        }
                        i = k + 1;
                        continue;
                    }
                }
                i += 1;
            }
            out
        }

        /// Pointer moved / button changed. `event` is the
        /// button transition, or `None` for plain motion.
        /// Returns the report to emit, if any: motion inside
        /// the filter rectangle is suppressed, leaving it
        /// fires `OutsideFilter` once, button events always
        /// report, and a one-shot enable disarms after its
        /// first report.
        pub fn pointer(&mut self, row: u32, col: u32, event: Option<Event>) -> Option<Report> {
            if row > MAX_COORD || col > MAX_COORD {
                self.rejected = self.rejected.saturating_add(1);
                return None;
            }
            if let Some(ev) = event {
                if !ev.is_button() {
                    self.rejected = self.rejected.saturating_add(1);
                    return None;
                }
                let bit = match ev {
                    Event::LeftDown | Event::LeftUp => buttons::LEFT,
                    Event::MiddleDown | Event::MiddleUp => buttons::MIDDLE,
                    Event::RightDown | Event::RightUp => buttons::RIGHT,
                    _ => buttons::M4,
                };
                if matches!(
                    ev,
                    Event::LeftDown | Event::MiddleDown | Event::RightDown | Event::M4Down
                ) {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
            }
            self.row = row;
            self.col = col;
            if !self.enabled {
                return None;
            }
            let inside = self.filter.is_some_and(|rect| rect.contains(row, col));
            let report_event = match event {
                Some(ev) => ev,
                None => {
                    if inside {
                        self.inside_filter = true;
                        self.suppressed = self.suppressed.saturating_add(1);
                        return None;
                    }
                    if self.inside_filter {
                        self.inside_filter = false;
                        Event::OutsideFilter
                    } else if self.filter.is_some() {
                        // Motion outside with no prior inside:
                        // still outside; report once per exit
                        // only, so suppress repeats.
                        self.suppressed = self.suppressed.saturating_add(1);
                        return None;
                    } else {
                        // No filter: motion itself is not a
                        // DEC locator report; buttons/requests
                        // are. Suppress.
                        self.suppressed = self.suppressed.saturating_add(1);
                        return None;
                    }
                }
            };
            self.inside_filter = inside;
            self.reports = self.reports.saturating_add(1);
            if self.one_shot {
                self.enabled = false;
                self.one_shot = false;
            }
            Some(Report {
                event: report_event,
                buttons: self.buttons,
                row,
                col,
                page: 0,
            })
        }
    }

    pub fn summary(loc: &Locator) -> String {
        format!(
            "locator: enabled={}, units={}, filter={}, commands={}, reports={}, suppressed={}, rejected={}",
            loc.enabled,
            loc.units.map(|u| u.name()).unwrap_or("none"),
            loc.filter.is_some(),
            loc.commands,
            loc.reports,
            loc.suppressed,
            loc.rejected
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn command_parse() {
            assert_eq!(
                parse_command(b"\x1b[1;1'z"),
                Some(Command::Enable {
                    units: Units::Pixels,
                    one_shot: false
                })
            );
            assert_eq!(
                parse_command(b"\x1b[2'z"),
                Some(Command::Enable {
                    units: Units::Cells,
                    one_shot: true
                })
            );
            assert_eq!(parse_command(b"\x1b[0'z"), Some(Command::Disable));
            assert_eq!(parse_command(b"\x1b[9'z"), None);
            assert_eq!(parse_command(b"\x1b[1;9'z"), None);
            assert_eq!(parse_command(b"\x1b['|"), Some(Command::RequestPosition));
            assert_eq!(
                parse_command(b"\x1b[2;3;10;40'{"),
                Some(Command::SetFilter(FilterRect {
                    top: 2,
                    left: 3,
                    bottom: 10,
                    right: 40
                }))
            );
            assert_eq!(parse_command(b"\x1b[10;3;2;40'{"), None, "inverted");
            assert_eq!(parse_command(b"\x1b[0;0;2;40'{"), None, "zero-based");
        }

        #[test]
        fn report_round_trip_and_forged() {
            let report = Report {
                event: Event::LeftDown,
                buttons: buttons::LEFT,
                row: 12,
                col: 40,
                page: 0,
            };
            let wire = encode_report(&report).unwrap();
            assert_eq!(wire, b"\x1b[2;4;12;40;0&w");
            assert_eq!(decode_report(&wire), Some(report));
            assert!(decode_report(b"\x1b[99;0;1;1;0&w").is_none());
            assert!(decode_report(b"\x1b[2;16;1;1;0&w").is_none(), "button bits");
            assert!(decode_report(b"\x1b[2;;1;1;0&w").is_none(), "empty slot");
            let forged = Report {
                row: u32::MAX,
                ..report
            };
            assert!(encode_report(&forged).is_none());
        }

        #[test]
        fn filter_rectangle_exit_fires_once() {
            let mut loc = Locator::new();
            loc.apply(Command::Enable {
                units: Units::Cells,
                one_shot: false,
            });
            loc.apply(Command::SetFilter(FilterRect {
                top: 2,
                left: 2,
                bottom: 5,
                right: 5,
            }));
            assert!(loc.pointer(3, 3, None).is_none());
            assert!(loc.pointer(4, 4, None).is_none());
            let exit = loc.pointer(9, 9, None).unwrap();
            assert_eq!(exit.event, Event::OutsideFilter);
            assert!(loc.pointer(10, 10, None).is_none(), "no repeat");
            // Buttons report even inside the rectangle.
            let click = loc.pointer(3, 3, Some(Event::LeftDown)).unwrap();
            assert_eq!(click.buttons, buttons::LEFT);
            let release = loc.pointer(3, 3, Some(Event::LeftUp)).unwrap();
            assert_eq!(release.buttons, 0);
        }

        #[test]
        fn one_shot_and_unavailable() {
            let mut loc = Locator::new();
            let unavailable = loc.apply(Command::RequestPosition).unwrap();
            assert_eq!(unavailable.event, Event::Unavailable);
            loc.apply(Command::Enable {
                units: Units::Cells,
                one_shot: true,
            });
            assert!(loc.pointer(1, 1, Some(Event::RightDown)).is_some());
            assert!(!loc.is_enabled(), "one-shot disarmed");
            assert!(loc.pointer(1, 1, Some(Event::RightUp)).is_none());
        }

        #[test]
        fn feed_finds_commands_in_noise() {
            let mut loc = Locator::new();
            let reports = loc.feed(b"hello \x1b[1;0'z world \x1b['| bye");
            assert!(loc.is_enabled());
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].event, Event::Requested);
            // Hostile: endless CSI introducers stay linear.
            let noise = vec![0x1b; MAX_FEED_BYTES];
            assert!(loc.feed(&noise).is_empty());
            assert!(summary(&loc).contains("locator:"));
        }

        #[test]
        fn forged_rect_and_coords_rejected() {
            let mut loc = Locator::new();
            loc.apply(Command::Enable {
                units: Units::Cells,
                one_shot: false,
            });
            loc.apply(Command::SetFilter(FilterRect {
                top: 1,
                left: 1,
                bottom: MAX_COORD,
                right: MAX_COORD,
            }));
            assert_eq!(loc.rejected, 1, "area product cap");
            assert!(loc.pointer(u32::MAX, 1, None).is_none());
            assert!(loc.pointer(1, 1, Some(Event::Requested)).is_none());
        }
    }
}

pub mod media_copy {
    //! DECMC media copy: printer control, autoprint, paging.
    //!
    //! `CSI Ps i` / `CSI ? Ps i` is how a program prints: the
    //! composed display, one line, or — with printer-controller
    //! mode — diverts the whole output stream to a printer
    //! until told to stop. Autoprint (`CSI ? 5 i`) prints each
    //! line as the cursor leaves it. DECPEX (`CSI ? 19 h/l`)
    //! chooses full-display vs scrolling-region extent and
    //! DECPFF (`CSI ? 18 h/l`) whether a form feed follows.
    //! `leap16::query_caps` answers the printer-status DSR
    //! with "no printer"; this is the model that would let it
    //! answer honestly, plus the page planner a print path
    //! needs: sanitise (a printed escape is still an escape
    //! to the printer), expand tabs, wrap/truncate to the
    //! paper, paginate — all under product caps, because
    //! "print the 100k-line scrollback" is a real request a
    //! hostile program can make.

    use super::{param_or, parse_csi_params};

    /// Most lines one print job plans.
    pub const MAX_JOB_LINES: usize = 100_000;
    /// Widest paper, in columns.
    pub const MAX_COLS: u32 = 1_000;
    /// Most lines per page.
    pub const MAX_LINES_PER_PAGE: u32 = 500;
    /// Product cap: planned output characters per job.
    pub const MAX_JOB_CHARS: usize = 4 * 1024 * 1024;
    /// Most bytes retained while printer-controller diverts.
    pub const MAX_DIVERT_BYTES: usize = 1024 * 1024;
    /// Tab stop width used by the planner.
    pub const TAB_WIDTH: usize = 8;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MediaCommand {
        /// `CSI 0 i` — print the composed display.
        PrintDisplay,
        /// `CSI ? 1 i` — print the cursor line.
        PrintLine,
        /// `CSI ? 10 i` — print composed display (DEC).
        PrintComposed,
        /// `CSI ? 11 i` — print all pages.
        PrintAllPages,
        /// `CSI ? 5 i` / `CSI ? 4 i`.
        AutoPrint(bool),
        /// `CSI 5 i` / `CSI 4 i` — divert stream to printer.
        PrinterController(bool),
    }

    impl MediaCommand {
        pub fn name(self) -> &'static str {
            match self {
                MediaCommand::PrintDisplay => "print-display",
                MediaCommand::PrintLine => "print-line",
                MediaCommand::PrintComposed => "print-composed",
                MediaCommand::PrintAllPages => "print-all-pages",
                MediaCommand::AutoPrint(true) => "autoprint-on",
                MediaCommand::AutoPrint(false) => "autoprint-off",
                MediaCommand::PrinterController(true) => "printer-controller-on",
                MediaCommand::PrinterController(false) => "printer-controller-off",
            }
        }
    }

    /// Parse one `CSI … i` media-copy sequence.
    pub fn parse_command(bytes: &[u8]) -> Option<MediaCommand> {
        let private = bytes.get(2) == Some(&b'?');
        let params =
            parse_csi_params(bytes, if private { Some(b'?') } else { None }, b'i', 1, 100)?;
        let ps = param_or(&params, 0, 0);
        match (private, ps) {
            (false, 0) => Some(MediaCommand::PrintDisplay),
            (false, 4) => Some(MediaCommand::PrinterController(false)),
            (false, 5) => Some(MediaCommand::PrinterController(true)),
            (true, 1) => Some(MediaCommand::PrintLine),
            (true, 4) => Some(MediaCommand::AutoPrint(false)),
            (true, 5) => Some(MediaCommand::AutoPrint(true)),
            (true, 10) => Some(MediaCommand::PrintComposed),
            (true, 11) => Some(MediaCommand::PrintAllPages),
            _ => None,
        }
    }

    /// Print extent (DECPEX).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum Extent {
        #[default]
        ScrollingRegion,
        FullDisplay,
    }

    /// Printer configuration. Public fields; validated before
    /// planning (a forged 10^9-column page is refused).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PrintConfig {
        pub cols: u32,
        pub lines_per_page: u32,
        pub extent: Extent,
        /// DECPFF: form feed after each page/job.
        pub form_feed: bool,
        /// Wrap long lines instead of truncating them.
        pub wrap: bool,
    }

    impl Default for PrintConfig {
        fn default() -> Self {
            PrintConfig {
                cols: 80,
                lines_per_page: 60,
                extent: Extent::ScrollingRegion,
                form_feed: true,
                wrap: false,
            }
        }
    }

    impl PrintConfig {
        pub fn validate(&self) -> bool {
            self.cols > 0
                && self.cols <= MAX_COLS
                && self.lines_per_page > 0
                && self.lines_per_page <= MAX_LINES_PER_PAGE
        }
    }

    /// One planned page: sanitised lines, ready to emit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Page {
        pub lines: Vec<String>,
        pub form_feed_after: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct JobPlan {
        pub pages: Vec<Page>,
        pub input_lines: usize,
        pub output_lines: usize,
        pub output_chars: usize,
        /// Control characters stripped during sanitisation.
        pub stripped_controls: usize,
        /// Lines dropped by the job caps.
        pub dropped_lines: usize,
        /// True when any cap cut the job short.
        pub truncated: bool,
    }

    /// Sanitise one line for paper: strip C0/C1/DEL (a raw
    /// ESC in printed text is a printer command), expand tabs
    /// to the next stop. Returns (text, stripped count).
    /// Linear in the line; output bounded by input + tab
    /// expansion, itself bounded by `max_out` characters.
    fn sanitize(line: &str, max_out: usize) -> (String, usize, bool) {
        let mut out = String::new();
        let mut stripped = 0usize;
        let mut col = 0usize;
        // Scan cap as well as output cap: a megabyte of
        // controls (or the same huge line repeated) must not
        // be walked whole to produce a bounded page, and
        // the caller must not chars().count() it either
        // (proof 12).
        let scan_cap = max_out.saturating_add(8192);
        let mut scanned = 0usize;
        let mut truncated = false;
        for ch in line.chars() {
            if col >= max_out || scanned >= scan_cap {
                truncated = true;
                break;
            }
            scanned += 1;
            match ch {
                '\t' => {
                    let advance = TAB_WIDTH - (col % TAB_WIDTH);
                    let take = advance.min(max_out - col);
                    for _ in 0..take {
                        out.push(' ');
                    }
                    col += take;
                }
                c if (c as u32) < 0x20 || (0x7F..=0x9F).contains(&(c as u32)) => {
                    stripped += 1;
                }
                c => {
                    out.push(c);
                    col += 1;
                }
            }
        }
        (out, stripped, truncated)
    }

    /// Plan a print job over `lines` (already extent-selected
    /// by the caller for display/region printing). Caps are
    /// products: lines × cols and total output characters,
    /// checked as the plan grows — never pre-allocated from
    /// the input's claimed size.
    pub fn plan_job(config: &PrintConfig, lines: &[&str]) -> Option<JobPlan> {
        if !config.validate() {
            return None;
        }
        let cols = config.cols as usize;
        let per_page = config.lines_per_page as usize;
        let mut plan = JobPlan {
            pages: Vec::new(),
            input_lines: lines.len().min(MAX_JOB_LINES),
            output_lines: 0,
            output_chars: 0,
            stripped_controls: 0,
            dropped_lines: lines.len().saturating_sub(MAX_JOB_LINES),
            truncated: lines.len() > MAX_JOB_LINES,
        };
        let mut current: Vec<String> = Vec::new();
        'outer: for line in lines.iter().take(MAX_JOB_LINES) {
            // With wrap, one input line may become several
            // output lines; without, it truncates at cols.
            // Sanitise at most cols (truncate) or a bounded
            // multiple (wrap) characters — never the whole of
            // a hostile megabyte line.
            let budget = if config.wrap {
                cols.saturating_mul(64).min(MAX_JOB_CHARS)
            } else {
                cols
            };
            let (text, stripped, line_truncated) = sanitize(line, budget);
            plan.stripped_controls = plan.stripped_controls.saturating_add(stripped);
            if line_truncated {
                plan.truncated = true;
            }
            let mut pieces: Vec<String> = Vec::new();
            if config.wrap && text.chars().count() > cols {
                let mut rest = text.as_str();
                while !rest.is_empty() {
                    let cut = rest
                        .char_indices()
                        .nth(cols)
                        .map(|(i, _)| i)
                        .unwrap_or(rest.len());
                    pieces.push(rest[..cut].to_string());
                    rest = &rest[cut..];
                }
            } else {
                pieces.push(text);
            }
            for piece in pieces {
                let piece_chars = piece.chars().count();
                if plan
                    .output_chars
                    .checked_add(piece_chars)
                    .is_none_or(|n| n > MAX_JOB_CHARS)
                {
                    plan.truncated = true;
                    plan.dropped_lines += 1;
                    break 'outer;
                }
                plan.output_chars += piece_chars;
                plan.output_lines += 1;
                current.push(piece);
                if current.len() >= per_page {
                    plan.pages.push(Page {
                        lines: std::mem::take(&mut current),
                        form_feed_after: config.form_feed,
                    });
                }
            }
        }
        if !current.is_empty() {
            plan.pages.push(Page {
                lines: current,
                form_feed_after: config.form_feed,
            });
        }
        Some(plan)
    }

    /// Select the lines an extent covers from a display
    /// snapshot: full display, or the scrolling region
    /// `top..=bottom` (1-based, clamped to the snapshot —
    /// clamping *coordinates into an existing grid* is safe;
    /// it cannot invent lines).
    pub fn extent_lines<'a>(
        display: &[&'a str],
        extent: Extent,
        region: Option<(usize, usize)>,
    ) -> Vec<&'a str> {
        let take = display.len().min(MAX_JOB_LINES);
        let display = &display[..take];
        match (extent, region) {
            (Extent::FullDisplay, _) => display.to_vec(),
            // Unknown region must not widen to full display.
            (Extent::ScrollingRegion, None) => Vec::new(),
            (Extent::ScrollingRegion, Some((top, bottom))) => {
                if top == 0 || bottom < top || top > display.len() {
                    return Vec::new();
                }
                let end = bottom.min(display.len());
                display[top - 1..end].to_vec()
            }
        }
    }

    /// Live media-copy state: autoprint, printer-controller
    /// diversion with a bounded buffer, DECPEX/DECPFF modes.
    #[derive(Debug, Default)]
    pub struct MediaCopy {
        pub autoprint: bool,
        pub controller: bool,
        pub extent: Extent,
        pub form_feed: bool,
        diverted: Vec<u8>,
        pub diverted_dropped: u64,
        pub jobs_requested: u64,
        pub autoprint_lines: u64,
    }

    impl MediaCopy {
        pub fn new() -> MediaCopy {
            MediaCopy {
                form_feed: true,
                ..MediaCopy::default()
            }
        }

        pub fn config(&self, cols: u32, lines_per_page: u32, wrap: bool) -> PrintConfig {
            PrintConfig {
                cols,
                lines_per_page,
                extent: self.extent,
                form_feed: self.form_feed,
                wrap,
            }
        }

        /// Apply a mode command; print requests are counted
        /// and returned for the caller to plan.
        pub fn apply(&mut self, cmd: MediaCommand) -> Option<MediaCommand> {
            match cmd {
                MediaCommand::AutoPrint(on) => {
                    self.autoprint = on;
                    None
                }
                MediaCommand::PrinterController(on) => {
                    self.controller = on;
                    None
                }
                print => {
                    self.jobs_requested = self.jobs_requested.saturating_add(1);
                    Some(print)
                }
            }
        }

        /// DECPEX / DECPFF private-mode changes (`CSI ? 19 h`
        /// etc.), as booleans the mode tracker resolved.
        pub fn set_decpex(&mut self, full_display: bool) {
            self.extent = if full_display {
                Extent::FullDisplay
            } else {
                Extent::ScrollingRegion
            };
        }

        pub fn set_decpff(&mut self, form_feed: bool) {
            self.form_feed = form_feed;
        }

        /// While printer-controller mode is on, output bytes
        /// divert here instead of the screen. Retention is
        /// capped; overflow is counted, never stored.
        /// Returns bytes accepted into the buffer.
        pub fn divert(&mut self, bytes: &[u8]) -> usize {
            if !self.controller {
                return 0;
            }
            let room = MAX_DIVERT_BYTES.saturating_sub(self.diverted.len());
            let take = room.min(bytes.len());
            self.diverted.extend_from_slice(&bytes[..take]);
            self.diverted_dropped = self
                .diverted_dropped
                .saturating_add((bytes.len() - take) as u64);
            take
        }

        /// Drain the diverted buffer (print it / discard it).
        pub fn take_diverted(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.diverted)
        }

        pub fn diverted_len(&self) -> usize {
            self.diverted.len()
        }

        /// Autoprint hook: the cursor left `line`. Returns a
        /// one-line job plan when autoprint is on.
        pub fn line_completed(&mut self, config: &PrintConfig, line: &str) -> Option<JobPlan> {
            if !self.autoprint {
                return None;
            }
            self.autoprint_lines = self.autoprint_lines.saturating_add(1);
            plan_job(config, &[line])
        }
    }

    /// Counts/shape only — never printed text.
    pub fn summary(media: &MediaCopy) -> String {
        format!(
            "media copy: autoprint={}, controller={}, extent={}, form_feed={}, diverted={} byte(s) ({} dropped), jobs={}, autoprint_lines={}",
            media.autoprint,
            media.controller,
            match media.extent {
                Extent::FullDisplay => "full-display",
                Extent::ScrollingRegion => "scrolling-region",
            },
            media.form_feed,
            media.diverted_len(),
            media.diverted_dropped,
            media.jobs_requested,
            media.autoprint_lines
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn command_parse() {
            assert_eq!(parse_command(b"\x1b[0i"), Some(MediaCommand::PrintDisplay));
            assert_eq!(parse_command(b"\x1b[i"), Some(MediaCommand::PrintDisplay));
            assert_eq!(parse_command(b"\x1b[?1i"), Some(MediaCommand::PrintLine));
            assert_eq!(
                parse_command(b"\x1b[?5i"),
                Some(MediaCommand::AutoPrint(true))
            );
            assert_eq!(
                parse_command(b"\x1b[5i"),
                Some(MediaCommand::PrinterController(true))
            );
            assert_eq!(parse_command(b"\x1b[?99i"), None);
            assert_eq!(parse_command(b"\x1b[1;2i"), None);
        }

        #[test]
        fn plan_sanitises_wraps_and_paginates() {
            let config = PrintConfig {
                cols: 10,
                lines_per_page: 2,
                wrap: true,
                ..PrintConfig::default()
            };
            let lines = ["hello\tworld", "esc\x1b[31mred", "third"];
            let plan = plan_job(&config, &lines).unwrap();
            assert_eq!(plan.stripped_controls, 1);
            assert!(plan.pages.len() >= 2);
            assert!(plan.pages.iter().all(|p| p.form_feed_after));
            let flat: Vec<&str> = plan
                .pages
                .iter()
                .flat_map(|p| p.lines.iter().map(|s| s.as_str()))
                .collect();
            assert!(flat.iter().all(|l| !l.contains('\x1b')));
            assert!(flat.iter().all(|l| l.chars().count() <= 10));
        }

        #[test]
        fn truncate_mode_and_forged_config() {
            let config = PrintConfig {
                cols: 4,
                ..PrintConfig::default()
            };
            let plan = plan_job(&config, &["abcdefgh"]).unwrap();
            assert_eq!(plan.pages[0].lines[0], "abcd");
            assert!(plan.truncated);
            let forged = PrintConfig {
                cols: u32::MAX,
                ..PrintConfig::default()
            };
            assert!(plan_job(&forged, &["x"]).is_none());
            let forged = PrintConfig {
                lines_per_page: 0,
                ..PrintConfig::default()
            };
            assert!(plan_job(&forged, &["x"]).is_none());
        }

        #[test]
        fn hostile_job_caps_are_products() {
            // 100k lines of 1000 cols would be 100M chars;
            // the character product cap cuts it, and planning
            // stays linear in what it actually emits.
            let config = PrintConfig {
                cols: MAX_COLS,
                lines_per_page: MAX_LINES_PER_PAGE,
                ..PrintConfig::default()
            };
            let line = "x".repeat(1000);
            let lines: Vec<&str> = vec![line.as_str(); MAX_JOB_LINES];
            let plan = plan_job(&config, &lines).unwrap();
            assert!(plan.output_chars <= MAX_JOB_CHARS);
            assert!(plan.truncated);
            // A single megabyte line truncates at cols without
            // sanitising the whole thing into the plan.
            let huge = "y".repeat(1_000_000);
            let plan = plan_job(&PrintConfig::default(), &[huge.as_str()]).unwrap();
            assert_eq!(plan.output_chars, 80);
        }

        #[test]
        fn extent_selection() {
            let display = ["a", "b", "c", "d"];
            assert_eq!(
                extent_lines(&display, Extent::ScrollingRegion, Some((2, 3))),
                vec!["b", "c"]
            );
            assert_eq!(
                extent_lines(&display, Extent::FullDisplay, Some((2, 3))),
                vec!["a", "b", "c", "d"]
            );
            assert!(extent_lines(&display, Extent::ScrollingRegion, Some((9, 12))).is_empty());
            assert!(extent_lines(&display, Extent::ScrollingRegion, Some((0, 2))).is_empty());
        }

        #[test]
        fn controller_diversion_is_bounded() {
            let mut media = MediaCopy::new();
            assert_eq!(media.divert(b"screen"), 0);
            media.apply(MediaCommand::PrinterController(true));
            assert_eq!(media.divert(b"to printer"), 10);
            let flood = vec![b'x'; MAX_DIVERT_BYTES];
            media.divert(&flood);
            assert_eq!(media.diverted_len(), MAX_DIVERT_BYTES);
            assert!(media.diverted_dropped > 0);
            assert_eq!(media.take_diverted().len(), MAX_DIVERT_BYTES);
            assert_eq!(media.diverted_len(), 0);
        }

        #[test]
        fn autoprint_and_modes() {
            let mut media = MediaCopy::new();
            let config = media.config(80, 60, false);
            assert!(media.line_completed(&config, "secret line").is_none());
            media.apply(MediaCommand::AutoPrint(true));
            media.set_decpex(true);
            media.set_decpff(false);
            let plan = media.line_completed(&config, "secret line").unwrap();
            assert_eq!(plan.output_lines, 1);
            assert!(!summary(&media).contains("secret"));
            assert!(summary(&media).contains("full-display"));
        }
    }
}

pub mod line_attrs {
    //! Line attributes (DECDWL/DECDHL/DECSWL) + DECSCA.
    //!
    //! `ESC # 3/4/5/6` makes the cursor line double-height
    //! top/bottom, single-width, or double-width. The grid
    //! consequences are where implementations go wrong: a
    //! double-width line holds half the cells, a double-height
    //! pair must stay paired across scroll/resize (an orphan
    //! bottom half renders garbage), and cursor columns map
    //! differently in visual vs cell space. `vt_geometry.rs`
    //! models margins/origin; `leap15::rect_ops` honours
    //! protected cells for selective erase but nothing could
    //! *set* protection — DECSCA (`CSI Ps " q`) is that half.
    //! This module is the state machine + mapping + erase
    //! planner for both.

    use super::{param_or, parse_csi_params};

    /// Most rows tracked.
    pub const MAX_ROWS: usize = 1_000;
    /// Most columns tracked.
    pub const MAX_COLS: usize = 1_000;
    /// Product cap: rows × cols cells.
    pub const MAX_CELLS: usize = 250_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum LineAttr {
        #[default]
        Single,
        DoubleWidth,
        DoubleTop,
        DoubleBottom,
    }

    impl LineAttr {
        pub fn name(self) -> &'static str {
            match self {
                LineAttr::Single => "single",
                LineAttr::DoubleWidth => "double-width",
                LineAttr::DoubleTop => "double-top",
                LineAttr::DoubleBottom => "double-bottom",
            }
        }
        pub fn is_double_width(self) -> bool {
            self != LineAttr::Single
        }
        /// `ESC # Ps` digit for this attribute.
        pub fn esc_digit(self) -> u8 {
            match self {
                LineAttr::DoubleTop => b'3',
                LineAttr::DoubleBottom => b'4',
                LineAttr::Single => b'5',
                LineAttr::DoubleWidth => b'6',
            }
        }
        pub fn from_esc_digit(d: u8) -> Option<LineAttr> {
            Some(match d {
                b'3' => LineAttr::DoubleTop,
                b'4' => LineAttr::DoubleBottom,
                b'5' => LineAttr::Single,
                b'6' => LineAttr::DoubleWidth,
                _ => return None,
            })
        }
    }

    /// Parse `ESC # 3` … `ESC # 6`.
    pub fn parse_esc(bytes: &[u8]) -> Option<LineAttr> {
        if bytes.len() == 3 && bytes[0] == 0x1b && bytes[1] == b'#' {
            LineAttr::from_esc_digit(bytes[2])
        } else {
            None
        }
    }

    pub fn encode_esc(attr: LineAttr) -> [u8; 3] {
        [0x1b, b'#', attr.esc_digit()]
    }

    /// DECSCA character protection for newly written cells.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum Protection {
        /// Erasable by selective erase (Ps 0 or 2).
        #[default]
        Erasable,
        /// Protected (Ps 1): selective erase leaves it.
        Protected,
    }

    /// Parse `CSI Ps " q` (DECSCA).
    pub fn parse_decsca(bytes: &[u8]) -> Option<Protection> {
        if !bytes.ends_with(b"\"q") {
            return None;
        }
        let mut stripped = bytes[..bytes.len() - 2].to_vec();
        stripped.push(b'q');
        let params = parse_csi_params(&stripped, None, b'q', 1, 100)?;
        match param_or(&params, 0, 0) {
            0 | 2 => Some(Protection::Erasable),
            1 => Some(Protection::Protected),
            _ => None,
        }
    }

    /// Per-row attribute state for one screen.
    #[derive(Debug, Clone)]
    pub struct LineAttrs {
        rows: Vec<LineAttr>,
        cols: usize,
        pub protection: Protection,
        pub applied: u64,
        pub refused: u64,
    }

    impl LineAttrs {
        /// `None` when the geometry exceeds the caps — the
        /// product rows×cols is capped, not just each axis.
        pub fn new(rows: usize, cols: usize) -> Option<LineAttrs> {
            if rows == 0 || cols == 0 || rows > MAX_ROWS || cols > MAX_COLS {
                return None;
            }
            rows.checked_mul(cols).filter(|n| *n <= MAX_CELLS)?;
            Some(LineAttrs {
                rows: vec![LineAttr::Single; rows],
                cols,
                protection: Protection::Erasable,
                applied: 0,
                refused: 0,
            })
        }

        pub fn rows(&self) -> usize {
            self.rows.len()
        }

        pub fn cols(&self) -> usize {
            self.cols
        }

        pub fn get(&self, row: usize) -> Option<LineAttr> {
            self.rows.get(row).copied()
        }

        /// Cells that fit on `row` (half on double-width).
        pub fn effective_cols(&self, row: usize) -> Option<usize> {
            let attr = self.get(row)?;
            Some(if attr.is_double_width() {
                (self.cols / 2).max(1)
            } else {
                self.cols
            })
        }

        /// Set one row's attribute, maintaining the pairing
        /// invariant: a DoubleTop is always immediately
        /// followed by its DoubleBottom and vice versa.
        /// Setting a top on the last row, or breaking a pair
        /// by overwriting one half, repairs the other half to
        /// Single (the DEC behaviour) rather than leaving an
        /// orphan. Returns false only for an out-of-range row.
        pub fn set(&mut self, row: usize, attr: LineAttr) -> bool {
            if row >= self.rows.len() {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            // Repair any pair this row currently belongs to.
            match self.rows[row] {
                LineAttr::DoubleTop if row + 1 < self.rows.len() => {
                    if self.rows[row + 1] == LineAttr::DoubleBottom {
                        self.rows[row + 1] = LineAttr::Single;
                    }
                }
                LineAttr::DoubleBottom if row > 0 => {
                    if self.rows[row - 1] == LineAttr::DoubleTop {
                        self.rows[row - 1] = LineAttr::Single;
                    }
                }
                _ => {}
            }
            match attr {
                LineAttr::DoubleTop => {
                    if row + 1 >= self.rows.len() {
                        // No room for the bottom half.
                        self.rows[row] = LineAttr::Single;
                        self.refused = self.refused.saturating_add(1);
                        return false;
                    }
                    // The row below may itself head a pair.
                    if self.rows[row + 1] == LineAttr::DoubleTop
                        && row + 2 < self.rows.len()
                        && self.rows[row + 2] == LineAttr::DoubleBottom
                    {
                        self.rows[row + 2] = LineAttr::Single;
                    }
                    self.rows[row] = LineAttr::DoubleTop;
                    self.rows[row + 1] = LineAttr::DoubleBottom;
                }
                LineAttr::DoubleBottom => {
                    if row == 0 {
                        self.rows[row] = LineAttr::Single;
                        self.refused = self.refused.saturating_add(1);
                        return false;
                    }
                    if self.rows[row - 1] == LineAttr::DoubleBottom
                        && row >= 2
                        && self.rows[row - 2] == LineAttr::DoubleTop
                    {
                        self.rows[row - 2] = LineAttr::Single;
                    }
                    self.rows[row - 1] = LineAttr::DoubleTop;
                    self.rows[row] = LineAttr::DoubleBottom;
                }
                other => self.rows[row] = other,
            }
            self.applied = self.applied.saturating_add(1);
            true
        }

        /// The pairing invariant, checkable after any op.
        pub fn invariant_holds(&self) -> bool {
            let mut i = 0;
            while i < self.rows.len() {
                match self.rows[i] {
                    LineAttr::DoubleTop => {
                        if self.rows.get(i + 1) != Some(&LineAttr::DoubleBottom) {
                            return false;
                        }
                        i += 2;
                    }
                    LineAttr::DoubleBottom => return false,
                    _ => i += 1,
                }
            }
            true
        }

        /// Scroll the attribute rows with the text: `n` lines
        /// up (content moves up, blank Single rows enter at
        /// the bottom) or down. A pair split by the scroll
        /// boundary is repaired to Single halves. Linear.
        pub fn scroll(&mut self, n: i32) {
            let rows = self.rows.len();
            if rows == 0 || n == 0 {
                return;
            }
            let shift = (n.unsigned_abs() as usize).min(rows);
            if n > 0 {
                self.rows.rotate_left(shift);
                for r in &mut self.rows[rows - shift..] {
                    *r = LineAttr::Single;
                }
            } else {
                self.rows.rotate_right(shift);
                for r in &mut self.rows[..shift] {
                    *r = LineAttr::Single;
                }
            }
            self.repair_pairs();
        }

        fn repair_pairs(&mut self) {
            let mut i = 0;
            while i < self.rows.len() {
                match self.rows[i] {
                    LineAttr::DoubleTop
                        if self.rows.get(i + 1) == Some(&LineAttr::DoubleBottom) =>
                    {
                        i += 2;
                    }
                    LineAttr::DoubleTop | LineAttr::DoubleBottom => {
                        self.rows[i] = LineAttr::Single;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
        }

        /// Resize, preserving attributes that still fit and
        /// repairing a pair cut by the new bottom edge.
        pub fn resize(&mut self, rows: usize, cols: usize) -> bool {
            if rows == 0 || cols == 0 || rows > MAX_ROWS || cols > MAX_COLS {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            if rows.checked_mul(cols).is_none_or(|n| n > MAX_CELLS) {
                self.refused = self.refused.saturating_add(1);
                return false;
            }
            self.rows.resize(rows, LineAttr::Single);
            self.cols = cols;
            self.repair_pairs();
            true
        }

        pub fn reset(&mut self) {
            for r in &mut self.rows {
                *r = LineAttr::Single;
            }
            self.protection = Protection::Erasable;
        }

        /// Visual column (in single-width cells) → cell index
        /// on `row`. `None` past the row's effective width.
        pub fn visual_to_cell(&self, row: usize, visual_col: usize) -> Option<usize> {
            let attr = self.get(row)?;
            let cell = if attr.is_double_width() {
                visual_col / 2
            } else {
                visual_col
            };
            (cell < self.effective_cols(row)?).then_some(cell)
        }

        /// Cell index → visual column of its left edge.
        pub fn cell_to_visual(&self, row: usize, cell: usize) -> Option<usize> {
            let attr = self.get(row)?;
            if cell >= self.effective_cols(row)? {
                return None;
            }
            Some(if attr.is_double_width() {
                cell.checked_mul(2)?
            } else {
                cell
            })
        }

        pub fn double_rows(&self) -> usize {
            self.rows.iter().filter(|r| r.is_double_width()).count()
        }
    }

    /// Selective-erase plan over a protection grid.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ErasePlan {
        /// Cells selective erase would clear.
        pub erasable: usize,
        /// Protected cells it must leave.
        pub protected: usize,
        /// Per-row erasable counts (for damage planning).
        pub per_row: Vec<usize>,
    }

    /// Plan DECSEL/DECSERA over `protected` (row-major,
    /// `rows`×`cols`). A forged shape — slice length not
    /// exactly the product, or over the product cap — is
    /// refused whole. Linear in the grid.
    pub fn plan_selective_erase(protected: &[bool], rows: usize, cols: usize) -> Option<ErasePlan> {
        if rows == 0 || cols == 0 || rows > MAX_ROWS || cols > MAX_COLS {
            return None;
        }
        let cells = rows.checked_mul(cols)?;
        if cells > MAX_CELLS || protected.len() != cells {
            return None;
        }
        let mut per_row = Vec::with_capacity(rows.min(MAX_ROWS));
        let mut erasable = 0usize;
        for r in 0..rows {
            let row = &protected[r * cols..(r + 1) * cols];
            let count = row.iter().filter(|p| !**p).count();
            erasable += count;
            per_row.push(count);
        }
        Some(ErasePlan {
            erasable,
            protected: cells - erasable,
            per_row,
        })
    }

    pub fn summary(attrs: &LineAttrs) -> String {
        format!(
            "line attrs: {}x{}, {} double row(s), protection={}, applied={}, refused={}",
            attrs.rows(),
            attrs.cols(),
            attrs.double_rows(),
            match attrs.protection {
                Protection::Erasable => "erasable",
                Protection::Protected => "protected",
            },
            attrs.applied,
            attrs.refused
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn esc_and_decsca_parse() {
            assert_eq!(parse_esc(b"\x1b#3"), Some(LineAttr::DoubleTop));
            assert_eq!(parse_esc(b"\x1b#6"), Some(LineAttr::DoubleWidth));
            assert_eq!(parse_esc(b"\x1b#8"), None);
            assert_eq!(parse_esc(b"\x1b#"), None);
            assert_eq!(encode_esc(LineAttr::DoubleBottom), *b"\x1b#4");
            assert_eq!(parse_decsca(b"\x1b[1\"q"), Some(Protection::Protected));
            assert_eq!(parse_decsca(b"\x1b[0\"q"), Some(Protection::Erasable));
            assert_eq!(parse_decsca(b"\x1b[2\"q"), Some(Protection::Erasable));
            assert_eq!(parse_decsca(b"\x1b[9\"q"), None);
        }

        #[test]
        fn pairing_invariant_under_ops() {
            let mut attrs = LineAttrs::new(6, 80).unwrap();
            assert!(attrs.set(1, LineAttr::DoubleTop));
            assert_eq!(attrs.get(2), Some(LineAttr::DoubleBottom));
            assert!(attrs.invariant_holds());
            // Overwrite the bottom half: top repairs to Single.
            assert!(attrs.set(2, LineAttr::DoubleWidth));
            assert_eq!(attrs.get(1), Some(LineAttr::Single));
            assert!(attrs.invariant_holds());
            // Set bottom directly: top is created above.
            assert!(attrs.set(4, LineAttr::DoubleBottom));
            assert_eq!(attrs.get(3), Some(LineAttr::DoubleTop));
            assert!(attrs.invariant_holds());
            // Edges refuse rather than orphan.
            assert!(!attrs.set(5, LineAttr::DoubleTop));
            assert!(!attrs.set(0, LineAttr::DoubleBottom));
            assert!(!attrs.set(99, LineAttr::Single));
            assert!(attrs.invariant_holds());
        }

        #[test]
        fn scroll_and_resize_repair_pairs() {
            let mut attrs = LineAttrs::new(4, 80).unwrap();
            attrs.set(0, LineAttr::DoubleTop);
            attrs.scroll(1); // bottom half scrolls to row 0
            assert!(attrs.invariant_holds());
            assert_eq!(attrs.double_rows(), 0);
            attrs.set(2, LineAttr::DoubleTop);
            assert!(attrs.resize(3, 40)); // cuts the bottom half
            assert!(attrs.invariant_holds());
            assert_eq!(attrs.get(2), Some(LineAttr::Single));
            assert!(!attrs.resize(0, 40));
            assert!(!attrs.resize(MAX_ROWS, MAX_COLS), "product cap");
        }

        #[test]
        fn geometry_caps_are_products() {
            assert!(LineAttrs::new(MAX_ROWS, MAX_COLS).is_none());
            assert!(LineAttrs::new(0, 80).is_none());
            assert!(LineAttrs::new(24, 0).is_none());
            assert!(LineAttrs::new(24, 80).is_some());
        }

        #[test]
        fn column_mapping() {
            let mut attrs = LineAttrs::new(4, 81).unwrap();
            attrs.set(0, LineAttr::DoubleWidth);
            assert_eq!(attrs.effective_cols(0), Some(40));
            assert_eq!(attrs.effective_cols(1), Some(81));
            assert_eq!(attrs.visual_to_cell(0, 79), Some(39));
            assert_eq!(attrs.visual_to_cell(0, 80), None);
            assert_eq!(attrs.cell_to_visual(0, 39), Some(78));
            assert_eq!(attrs.cell_to_visual(0, 40), None);
            assert_eq!(attrs.visual_to_cell(1, 80), Some(80));
            assert_eq!(attrs.visual_to_cell(99, 0), None);
        }

        #[test]
        fn selective_erase_plan_and_forged_shape() {
            let grid = [true, false, false, true, true, false];
            let plan = plan_selective_erase(&grid, 2, 3).unwrap();
            assert_eq!(plan.erasable, 3);
            assert_eq!(plan.protected, 3);
            assert_eq!(plan.per_row, vec![2, 1]);
            assert!(plan_selective_erase(&grid, 3, 3).is_none(), "length");
            assert!(plan_selective_erase(&grid, usize::MAX, 2).is_none());
            let huge = vec![false; MAX_CELLS + 1];
            assert!(plan_selective_erase(&huge, MAX_ROWS, MAX_COLS).is_none());
        }
    }
}

pub mod vt52 {
    //! VT52 compatibility mode.
    //!
    //! Resetting DECANM (`CSI ? 2 l`) drops a VT100-class
    //! terminal into VT52 mode: no CSI at all, cursor
    //! addressing as `ESC Y row col` with coordinates biased
    //! by 32, `ESC F`/`ESC G` graphics charset, `ESC Z`
    //! identify (answered `ESC / Z`), `ESC <` back to ANSI.
    //! Old software, boot loaders and some embedded consoles
    //! still speak it; `vt_geometry.rs` starts at VT100 and
    //! nothing in the crate could follow a stream into or out
    //! of VT52 mode. This is the incremental state machine:
    //! chunk-split safe (a sequence split across feeds is
    //! held in a ≤3-byte pending buffer), linear, and text
    //! is counted, never retained.

    /// Largest screen dimension coordinates may address.
    pub const MAX_DIM: u32 = 1_000;
    /// Most events one feed returns.
    pub const MAX_EVENTS: usize = 65_536;
    /// Most bytes one feed scans.
    pub const MAX_FEED_BYTES: usize = 256 * 1024;
    /// Identify reply: `ESC / Z` (a VT52).
    pub const IDENTIFY_REPLY: &[u8] = b"\x1b/Z";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Event {
        /// Printable/graphic byte run length (content dropped).
        Text(usize),
        CursorUp,
        CursorDown,
        CursorRight,
        CursorLeft,
        CursorHome,
        /// `ESC Y`: 1-based row/col, already un-biased.
        CursorTo {
            row: u32,
            col: u32,
        },
        ReverseLineFeed,
        EraseToEndOfScreen,
        EraseToEndOfLine,
        GraphicsCharset(bool),
        KeypadApplication(bool),
        /// `ESC Z`: caller should send [`IDENTIFY_REPLY`].
        Identify,
        /// `ESC <`: leaving VT52 for ANSI mode.
        ExitToAnsi,
        /// `ESC 1` / `ESC 2`: graphics-mode on/off variants.
        GraphicsMode(bool),
    }

    impl Event {
        pub fn name(self) -> &'static str {
            match self {
                Event::Text(_) => "text",
                Event::CursorUp => "cursor-up",
                Event::CursorDown => "cursor-down",
                Event::CursorRight => "cursor-right",
                Event::CursorLeft => "cursor-left",
                Event::CursorHome => "cursor-home",
                Event::CursorTo { .. } => "cursor-to",
                Event::ReverseLineFeed => "reverse-line-feed",
                Event::EraseToEndOfScreen => "erase-to-end-of-screen",
                Event::EraseToEndOfLine => "erase-to-end-of-line",
                Event::GraphicsCharset(_) => "graphics-charset",
                Event::KeypadApplication(_) => "keypad-application",
                Event::Identify => "identify",
                Event::ExitToAnsi => "exit-to-ansi",
                Event::GraphicsMode(_) => "graphics-mode",
            }
        }
    }

    /// Screen geometry coordinates are validated against.
    /// Public fields; a forged geometry is refused by
    /// [`Vt52::new`] returning `None` via `validate`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Geometry {
        pub rows: u32,
        pub cols: u32,
    }

    impl Default for Geometry {
        fn default() -> Self {
            Geometry { rows: 24, cols: 80 }
        }
    }

    impl Geometry {
        pub fn validate(&self) -> bool {
            self.rows > 0 && self.rows <= MAX_DIM && self.cols > 0 && self.cols <= MAX_DIM
        }
    }

    /// Encode `ESC Y row col` (1-based). Out-of-range or
    /// forged geometry is refused — coordinates above 255
    /// cannot be represented in the biased-byte form at all.
    pub fn encode_cursor_to(geometry: &Geometry, row: u32, col: u32) -> Option<[u8; 4]> {
        if !geometry.validate() || row == 0 || col == 0 {
            return None;
        }
        if row > geometry.rows || col > geometry.cols {
            return None;
        }
        let r = u8::try_from(row.checked_add(31)?).ok()?;
        let c = u8::try_from(col.checked_add(31)?).ok()?;
        Some([0x1b, b'Y', r, c])
    }

    /// Does this byte string reset DECANM (`CSI ? 2 l`),
    /// entering VT52 mode? Other private modes in the same
    /// sequence do not count.
    pub fn enters_vt52(bytes: &[u8]) -> bool {
        if bytes.len() < 5 || bytes.len() > 64 {
            return false;
        }
        if !bytes.starts_with(b"\x1b[?") || !bytes.ends_with(b"l") {
            return false;
        }
        bytes[3..bytes.len() - 1]
            .split(|b| *b == b';')
            .any(|slot| slot == b"2")
    }

    /// Incremental VT52 state.
    #[derive(Debug)]
    pub struct Vt52 {
        geometry: Geometry,
        active: bool,
        graphics_charset: bool,
        keypad_application: bool,
        /// Partial escape sequence held across feeds (≤3).
        pending: Vec<u8>,
        pub events: u64,
        pub text_bytes: u64,
        pub rejected: u64,
        pub dropped_events: u64,
    }

    impl Vt52 {
        pub fn new(geometry: Geometry) -> Option<Vt52> {
            if !geometry.validate() {
                return None;
            }
            Some(Vt52 {
                geometry,
                active: false,
                graphics_charset: false,
                keypad_application: false,
                pending: Vec::new(),
                events: 0,
                text_bytes: 0,
                rejected: 0,
                dropped_events: 0,
            })
        }

        pub fn is_active(&self) -> bool {
            self.active
        }

        pub fn graphics_charset(&self) -> bool {
            self.graphics_charset
        }

        pub fn keypad_application(&self) -> bool {
            self.keypad_application
        }

        /// Enter VT52 mode (DECANM reset observed upstream).
        pub fn enter(&mut self) {
            self.active = true;
            self.pending.clear();
        }

        fn push(&mut self, out: &mut Vec<Event>, event: Event) {
            if out.len() >= MAX_EVENTS {
                self.dropped_events = self.dropped_events.saturating_add(1);
                return;
            }
            self.events = self.events.saturating_add(1);
            out.push(event);
        }

        /// Feed bytes while in VT52 mode. When inactive, the
        /// bytes are ignored except that a DECANM reset in
        /// them activates the mode (so a caller can feed the
        /// whole stream unconditionally). Returns events in
        /// order; text runs are coalesced counts.
        pub fn feed(&mut self, bytes: &[u8]) -> Vec<Event> {
            let mut out = Vec::new();
            let scan = &bytes[..bytes.len().min(MAX_FEED_BYTES)];
            if !self.active {
                // Look for CSI ? … 2 … l in this chunk.
                let mut i = 0;
                while i + 4 < scan.len() {
                    if scan[i] == 0x1b && scan[i + 1] == b'[' {
                        let limit = (i + 40).min(scan.len());
                        let mut j = i + 2;
                        while j < limit && (0x30..=0x3F).contains(&scan[j]) {
                            j += 1;
                        }
                        if j < limit && scan[j] == b'l' && enters_vt52(&scan[i..=j]) {
                            self.enter();
                            // Continue feeding the remainder
                            // as VT52 bytes.
                            let rest = self.feed(&scan[j + 1..]);
                            out.extend(rest);
                            return out;
                        }
                        i = j.max(i + 1);
                    } else {
                        i += 1;
                    }
                }
                return out;
            }
            // Reassemble with any pending partial sequence.
            // Pending is ≤3 bytes, so this copy is bounded by
            // the feed cap, not by attacker claims.
            let mut buf: Vec<u8> = Vec::with_capacity(
                self.pending
                    .len()
                    .saturating_add(scan.len())
                    .min(MAX_FEED_BYTES + 3),
            );
            buf.extend_from_slice(&self.pending);
            buf.extend_from_slice(scan);
            self.pending.clear();
            let mut i = 0;
            let mut text_run = 0usize;
            while i < buf.len() {
                if buf[i] != 0x1b {
                    // Graphic/control byte: count, don't keep.
                    // C0 controls other than the usual few are
                    // still just counted here; the grid layer
                    // owns their execution.
                    text_run += 1;
                    self.text_bytes = self.text_bytes.saturating_add(1);
                    i += 1;
                    continue;
                }
                if text_run > 0 {
                    self.push(&mut out, Event::Text(text_run));
                    text_run = 0;
                }
                if i + 1 >= buf.len() {
                    self.pending = buf[i..].to_vec();
                    break;
                }
                let cmd = buf[i + 1];
                if cmd == b'Y' {
                    if i + 3 >= buf.len() {
                        self.pending = buf[i..].to_vec();
                        break;
                    }
                    let row = u32::from(buf[i + 2]).saturating_sub(31);
                    let col = u32::from(buf[i + 3]).saturating_sub(31);
                    if buf[i + 2] < 32
                        || buf[i + 3] < 32
                        || row > self.geometry.rows
                        || col > self.geometry.cols
                        || row == 0
                        || col == 0
                    {
                        self.rejected = self.rejected.saturating_add(1);
                    } else {
                        self.push(&mut out, Event::CursorTo { row, col });
                    }
                    i += 4;
                    continue;
                }
                let event = match cmd {
                    b'A' => Some(Event::CursorUp),
                    b'B' => Some(Event::CursorDown),
                    b'C' => Some(Event::CursorRight),
                    b'D' => Some(Event::CursorLeft),
                    b'H' => Some(Event::CursorHome),
                    b'I' => Some(Event::ReverseLineFeed),
                    b'J' => Some(Event::EraseToEndOfScreen),
                    b'K' => Some(Event::EraseToEndOfLine),
                    b'F' => {
                        self.graphics_charset = true;
                        Some(Event::GraphicsCharset(true))
                    }
                    b'G' => {
                        self.graphics_charset = false;
                        Some(Event::GraphicsCharset(false))
                    }
                    b'=' => {
                        self.keypad_application = true;
                        Some(Event::KeypadApplication(true))
                    }
                    b'>' => {
                        self.keypad_application = false;
                        Some(Event::KeypadApplication(false))
                    }
                    b'Z' => Some(Event::Identify),
                    b'1' => Some(Event::GraphicsMode(true)),
                    b'2' => Some(Event::GraphicsMode(false)),
                    b'<' => Some(Event::ExitToAnsi),
                    _ => None,
                };
                match event {
                    Some(Event::ExitToAnsi) => {
                        self.push(&mut out, Event::ExitToAnsi);
                        self.active = false;
                        self.graphics_charset = false;
                        self.keypad_application = false;
                        // Remaining bytes are ANSI; stop here
                        // so the caller re-routes them. They
                        // are not consumed as VT52 text.
                        return out;
                    }
                    Some(ev) => self.push(&mut out, ev),
                    None => {
                        self.rejected = self.rejected.saturating_add(1);
                    }
                }
                i += 2;
            }
            if text_run > 0 {
                self.push(&mut out, Event::Text(text_run));
            }
            out
        }
    }

    /// Counts/shape only — never typed text.
    pub fn summary(vt: &Vt52) -> String {
        format!(
            "vt52: active={}, graphics={}, keypad_app={}, events={}, text_bytes={}, rejected={}, dropped={}",
            vt.active,
            vt.graphics_charset,
            vt.keypad_application,
            vt.events,
            vt.text_bytes,
            vt.rejected,
            vt.dropped_events
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn active() -> Vt52 {
            let mut vt = Vt52::new(Geometry::default()).unwrap();
            vt.enter();
            vt
        }

        #[test]
        fn decanm_entry_and_exit() {
            assert!(enters_vt52(b"\x1b[?2l"));
            assert!(enters_vt52(b"\x1b[?25;2l"));
            assert!(!enters_vt52(b"\x1b[?2h"));
            assert!(!enters_vt52(b"\x1b[?12l"));
            let mut vt = Vt52::new(Geometry::default()).unwrap();
            let events = vt.feed(b"ansi \x1b[?2l\x1bHhi");
            assert!(vt.is_active());
            assert_eq!(events, vec![Event::CursorHome, Event::Text(2)]);
            let events = vt.feed(b"\x1b<ansi again");
            assert_eq!(events, vec![Event::ExitToAnsi]);
            assert!(!vt.is_active());
        }

        #[test]
        fn cursor_addressing_biased_bytes() {
            let mut vt = active();
            // Row 1 col 1 = space space; row 24 col 80.
            let events = vt.feed(b"\x1bY  \x1bY7\x6f");
            assert_eq!(
                events,
                vec![
                    Event::CursorTo { row: 1, col: 1 },
                    Event::CursorTo { row: 24, col: 80 },
                ]
            );
            let geo = Geometry::default();
            assert_eq!(encode_cursor_to(&geo, 24, 80), Some(*b"\x1bY7\x6f"));
            assert!(encode_cursor_to(&geo, 25, 1).is_none());
            assert!(encode_cursor_to(&geo, 0, 1).is_none());
            // Out-of-screen and control-byte coordinates reject.
            assert!(vt.feed(b"\x1bY\x7f\x7f").is_empty());
            assert!(vt.feed(b"\x1bY\x01\x20").is_empty());
            assert_eq!(vt.rejected, 2);
        }

        #[test]
        fn chunk_split_invariance() {
            let whole = b"ab\x1bY!\"\x1bFcd\x1bZ";
            let mut one = active();
            let all = one.feed(whole);
            let mut two = active();
            let mut split = Vec::new();
            for byte in whole {
                split.extend(two.feed(&[*byte]));
            }
            // Text runs may split at feed boundaries; the
            // non-text event sequence must be identical.
            let strip = |evs: &[Event]| {
                evs.iter()
                    .copied()
                    .filter(|e| !matches!(e, Event::Text(_)))
                    .collect::<Vec<_>>()
            };
            assert_eq!(strip(&all), strip(&split));
            assert_eq!(one.text_bytes, two.text_bytes);
        }

        #[test]
        fn charset_keypad_identify() {
            let mut vt = active();
            let events = vt.feed(b"\x1bF\x1b=\x1bZ\x1bG\x1b>");
            assert_eq!(
                events,
                vec![
                    Event::GraphicsCharset(true),
                    Event::KeypadApplication(true),
                    Event::Identify,
                    Event::GraphicsCharset(false),
                    Event::KeypadApplication(false),
                ]
            );
            assert_eq!(IDENTIFY_REPLY, b"\x1b/Z");
            assert!(!summary(&vt).contains("secret"));
        }

        #[test]
        fn hostile_feeds_stay_bounded() {
            let mut vt = active();
            // Escape flood: unknown commands counted, no panic.
            let flood = b"\x1b\x1b".repeat(10_000);
            let _ = vt.feed(&flood);
            // Text flood: one coalesced run, capped scan.
            let text = vec![b'x'; MAX_FEED_BYTES * 2];
            let events = vt.feed(&text);
            assert_eq!(events, vec![Event::Text(MAX_FEED_BYTES)]);
            // Forged geometry refused.
            assert!(Vt52::new(Geometry { rows: 0, cols: 80 }).is_none());
            assert!(Vt52::new(Geometry {
                rows: u32::MAX,
                cols: 80
            })
            .is_none());
            let forged = Geometry {
                rows: u32::MAX,
                cols: u32::MAX,
            };
            assert!(encode_cursor_to(&forged, 1, 1).is_none());
        }

        #[test]
        fn inactive_ignores_vt52_bytes() {
            let mut vt = Vt52::new(Geometry::default()).unwrap();
            assert!(vt.feed(b"\x1bH\x1bY  ").is_empty());
            assert!(!vt.is_active());
        }
    }
}

#[cfg(test)]
mod cross_module_tests {
    //! The six subsystems compose the way a VT525-era session
    //! would use them: a soft font downloads, a user key is
    //! defined and pressed, the locator reports, the screen
    //! prints, a double-width heading is set, and the stream
    //! drops into VT52 and back.

    use super::*;

    #[test]
    fn one_legacy_session_across_subsystems() {
        let mut fonts = soft_font::SoftFontStore::new();
        let font = soft_font::parse(b"\x1bP1;33;1;4;0;0;6;0{ @????;~~~~\x1b\\").unwrap();
        assert!(fonts.define(font));
        assert!(fonts.lookup([b' ', b'@'], 34).is_some());

        let mut keys = user_keys::UserKeys::new();
        assert!(keys.apply(&user_keys::parse(b"\x1bP0;0|17/6C73\x1b\\").unwrap()));
        assert!(keys.is_locked());
        assert_eq!(
            keys.expand(17, user_keys::ExpandPolicy::TextOnly),
            user_keys::ExpandOutcome::Bytes(b"ls".to_vec())
        );

        let mut loc = locator::Locator::new();
        loc.feed(b"\x1b[1;0'z");
        let report = loc.pointer(3, 4, Some(locator::Event::LeftDown)).unwrap();
        assert_eq!(
            locator::decode_report(&locator::encode_report(&report).unwrap()),
            Some(report)
        );

        let mut media = media_copy::MediaCopy::new();
        media.apply(media_copy::MediaCommand::AutoPrint(true));
        let config = media.config(80, 60, false);
        assert!(media.line_completed(&config, "build ok").is_some());

        let mut attrs = line_attrs::LineAttrs::new(24, 80).unwrap();
        assert!(attrs.set(0, line_attrs::LineAttr::DoubleWidth));
        assert_eq!(attrs.effective_cols(0), Some(40));
        attrs.protection = line_attrs::parse_decsca(b"\x1b[1\"q").unwrap();
        assert_eq!(attrs.protection, line_attrs::Protection::Protected);

        let mut vt = vt52::Vt52::new(vt52::Geometry::default()).unwrap();
        let events = vt.feed(b"\x1b[?2l\x1bH\x1b<");
        assert_eq!(
            events,
            vec![vt52::Event::CursorHome, vt52::Event::ExitToAnsi]
        );
    }

    #[test]
    fn summaries_never_carry_payload() {
        let mut keys = user_keys::UserKeys::new();
        keys.apply(&user_keys::parse(b"\x1bP0;1|17/68756E74657232\x1b\\").unwrap());
        assert!(!user_keys::summary(&keys).contains("hunter2"));
        let mut media = media_copy::MediaCopy::new();
        media.apply(media_copy::MediaCommand::PrinterController(true));
        media.divert(b"hunter2");
        assert!(!media_copy::summary(&media).contains("hunter2"));
    }
}
